"""
HızlıAktar - Dosya tarama, bütünlük doğrulama ve ilerleme takibi.

Buradaki iki kritik fikir:

**1. Blok bazlı özetler (kaldığı yerden devam).**
Dosyanın tamamı için SHA-256 hesaplarız ama ayrıca her 4 MiB için ayrı bir
SHA-256 tutarız. Aktarım yarıda kesilirse alıcıda yarım bir ``.hzpart``
dosyası kalır. Yeniden bağlanıldığında alıcı bu yarım dosyanın bloklarını
göndericinin blok özetleriyle karşılaştırır; ilk bozuk bloğa kadarki kısım
*kanıtlanmış olarak* doğrudur ve aktarım tam oradan devam eder. "Boyut aynıysa
devam et" gibi tahmine dayalı bir yaklaşım kullanılmaz.

**2. Yol temizliği (güvenlik).**
Karşı taraf dosya adlarını kendi belirler. ``..\\..\\Windows\\system32\\x.dll``
gibi bir ad gönderebilir. :func:`sanitize_rel` ve :func:`safe_join` bu tür
"dizin dışına çıkma" (path traversal) denemelerini engeller.
"""

from __future__ import annotations

import dataclasses
import hashlib
import pathlib
import threading
import time
from collections import deque
from typing import Deque, Iterable, List, Optional, Tuple

from .protocol import BLOCK_SIZE, CHUNK_SIZE

#: Windows'ta dosya adında kullanılamayan karakterler
_ILLEGAL = set('<>:"|?*/\\') | {chr(i) for i in range(32)}
#: Windows'un ayırdığı aygıt adları
_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}

#: Yarım dosyalar için uzantı
PART_SUFFIX = ".hzpart"


@dataclasses.dataclass
class FileEntry:
    """Gönderilecek tek bir dosya."""

    path: pathlib.Path
    rel: str
    size: int


# ---------------------------------------------------------------------------
# Yol güvenliği
# ---------------------------------------------------------------------------

def sanitize_rel(rel: str) -> str:
    """Karşı taraftan gelen göreli yolu güvenli hale getirir.

    - ``\\`` ayırıcıları ``/`` yapılır (Windows <-> Linux uyumu)
    - ``..`` bileşeni reddedilir
    - sürücü harfi, yasak karakterler ve ayrılmış adlar etkisizleştirilir
    """
    if not isinstance(rel, str) or not rel.strip():
        raise ValueError("boş dosya adı")
    parts: List[str] = []
    for raw in rel.replace("\\", "/").split("/"):
        if raw in ("", "."):
            continue
        if raw == "..":
            raise ValueError("güvenli olmayan dosya yolu: '..' içeriyor")
        cleaned = "".join("_" if ch in _ILLEGAL else ch for ch in raw).rstrip(" .")
        if not cleaned:
            cleaned = "_"
        if cleaned.split(".")[0].upper() in _RESERVED:
            cleaned = "_" + cleaned
        parts.append(cleaned[:200])
    if not parts:
        raise ValueError("geçersiz dosya yolu")
    return "/".join(parts)


def safe_join(root: pathlib.Path, rel: str) -> pathlib.Path:
    """``rel`` yolunu ``root`` altında çözer; dışına taşarsa hata verir."""
    root = pathlib.Path(root).resolve()
    target = (root / sanitize_rel(rel)).resolve()
    if target != root and root not in target.parents:
        raise ValueError("hedef klasörün dışına yazma girişimi engellendi")
    return target


def unique_path(path: pathlib.Path, taken: "frozenset[str] | set[str]" = frozenset()) -> pathlib.Path:
    """Dosya varsa ``ad (2).uzanti`` biçiminde boş bir ad bulur.

    ``taken``: diskte henüz oluşmamış ama başka bir bağlantı tarafından
    ayrılmış adlar. Paralel akışlarda iki dosyanın aynı ada yazmasını önler.
    """
    if not path.exists() and str(path) not in taken:
        return path
    stem, suffix, parent = path.stem, path.suffix, path.parent
    for index in range(2, 10_000):
        candidate = parent / f"{stem} ({index}){suffix}"
        if not candidate.exists() and str(candidate) not in taken:
            return candidate
    raise OSError("benzersiz dosya adı bulunamadı")  # pragma: no cover


def part_path(target: pathlib.Path) -> pathlib.Path:
    """Hedef dosyanın yarım (``.hzpart``) karşılığı."""
    return target.with_name(target.name + PART_SUFFIX)


# ---------------------------------------------------------------------------
# Tarama
# ---------------------------------------------------------------------------

def scan_paths(paths: Iterable[str | pathlib.Path]) -> List[FileEntry]:
    """Dosya/klasör listesini düz bir :class:`FileEntry` listesine çevirir.

    Klasörler özyinelemeli taranır ve klasör adı göreli yolun başına eklenir;
    böylece karşı tarafta aynı ağaç yapısı yeniden kurulur.
    """
    entries: List[FileEntry] = []
    seen: set[str] = set()

    def add(path: pathlib.Path, rel: str) -> None:
        rel = sanitize_rel(rel)
        if rel in seen:
            return
        seen.add(rel)
        entries.append(FileEntry(path, rel, path.stat().st_size))

    for raw in paths:
        path = pathlib.Path(raw).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"bulunamadı: {path}")
        if path.is_dir():
            base = path.resolve()
            root = base.name or "klasor"
            for child in sorted(base.rglob("*")):
                if child.is_symlink() or not child.is_file():
                    continue
                add(child, f"{root}/{child.relative_to(base).as_posix()}")
        elif path.is_file():
            add(path.resolve(), path.name)
    return entries


# ---------------------------------------------------------------------------
# Bütünlük
# ---------------------------------------------------------------------------

def hash_file(
    path: pathlib.Path, block_size: int = BLOCK_SIZE
) -> Tuple[str, List[str], int]:
    """Dosyayı tek okuma geçişinde özetler.

    Döner: ``(tam_sha256, [blok_sha256...], okunan_bayt)``
    """
    full = hashlib.sha256()
    blocks: List[str] = []
    block = hashlib.sha256()
    in_block = 0
    total = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            full.update(chunk)
            view = memoryview(chunk)
            while view:
                take = view[: block_size - in_block]
                block.update(take)
                in_block += len(take)
                view = view[len(take) :]
                if in_block == block_size:
                    blocks.append(block.hexdigest())
                    block = hashlib.sha256()
                    in_block = 0
    if in_block or total == 0:
        blocks.append(block.hexdigest())
    return full.hexdigest(), blocks, total


def verify_prefix(
    path: pathlib.Path,
    block_hashes: List[str],
    available: int,
    total_size: int,
    block_size: int = BLOCK_SIZE,
) -> Tuple[int, "hashlib._Hash"]:
    """Yarım dosyanın doğrulanmış ön ek uzunluğunu bulur.

    ``available`` kadar baytı olan dosyada, gönderenin blok özetleriyle
    birebir uyuşan en uzun ön eki arar.

    Döner: ``(dogrulanan_bayt, o_on_ekin_sha256_nesnesi)``. İkinci değer
    aktarıma devam ederken tam dosya özetini hesaplamaya kaldığı yerden
    devam etmek için kullanılır.
    """
    full = hashlib.sha256()
    good = 0
    with open(path, "rb") as handle:
        for index, expected in enumerate(block_hashes):
            start = index * block_size
            end = min(start + block_size, total_size)
            if end > available or end <= start:
                break  # bu blok henüz tamamlanmamış, doğrulanamaz
            handle.seek(start)
            buf = handle.read(end - start)
            if len(buf) != end - start:
                break
            if hashlib.sha256(buf).hexdigest() != expected:
                break  # bozuk blok: güvenli kısım burada bitiyor
            full.update(buf)
            good = end
    return good, full


# ---------------------------------------------------------------------------
# İlerleme
# ---------------------------------------------------------------------------

class Progress:
    """İş parçacığı güvenli ilerleme/hız sayacı.

    Hız, son ~3 saniyelik örneklerden hesaplanır; anlık dalgalanmalara karşı
    sabit, yine de ağdaki değişime hızlı tepki veren bir değer verir.
    """

    def __init__(self, total_bytes: int = 0, total_files: int = 0) -> None:
        self.total_bytes = total_bytes
        self.total_files = total_files
        self.done_bytes = 0
        self.done_files = 0
        self.skipped_files = 0
        self.started = time.monotonic()
        self.finished: Optional[float] = None
        self.current_file = ""
        self._lock = threading.Lock()
        self._samples: Deque[Tuple[float, int]] = deque(maxlen=64)
        self._samples.append((self.started, 0))

    def add_total(self, nbytes: int, nfiles: int) -> None:
        with self._lock:
            self.total_bytes += nbytes
            self.total_files += nfiles

    def add(self, nbytes: int) -> None:
        now = time.monotonic()
        with self._lock:
            self.done_bytes += nbytes
            self._samples.append((now, self.done_bytes))
            while len(self._samples) > 2 and now - self._samples[0][0] > 3.0:
                self._samples.popleft()

    def file_done(self, skipped: bool = False) -> None:
        with self._lock:
            self.done_files += 1
            if skipped:
                self.skipped_files += 1

    def set_current(self, name: str) -> None:
        with self._lock:
            self.current_file = name

    def done(self) -> None:
        with self._lock:
            self.finished = time.monotonic()

    def rate(self) -> float:
        """Saniyede bayt."""
        with self._lock:
            if len(self._samples) < 2:
                return 0.0
            (t0, b0), (t1, b1) = self._samples[0], self._samples[-1]
            span = t1 - t0
            return (b1 - b0) / span if span > 0 else 0.0

    def snapshot(self) -> dict:
        rate = self.rate()
        with self._lock:
            remaining = max(0, self.total_bytes - self.done_bytes)
            elapsed = (self.finished or time.monotonic()) - self.started
            return {
                "done_bytes": self.done_bytes,
                "total_bytes": self.total_bytes,
                "done_files": self.done_files,
                "total_files": self.total_files,
                "skipped_files": self.skipped_files,
                "current_file": self.current_file,
                "rate": rate,
                "eta": remaining / rate if rate > 1 else None,
                "elapsed": elapsed,
                "ratio": (self.done_bytes / self.total_bytes) if self.total_bytes else 1.0,
            }


# ---------------------------------------------------------------------------
# Biçimlendirme
# ---------------------------------------------------------------------------

def human_bytes(n: float) -> str:
    """1536 -> '1.5 KB'"""
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"  # pragma: no cover


def human_rate(bps: float) -> str:
    return f"{human_bytes(bps)}/s"


def human_time(seconds: Optional[float]) -> str:
    """Saniyeyi 'mm:ss' / 'hh:mm:ss' biçimine çevirir."""
    if seconds is None or seconds != seconds or seconds < 0:
        return "--:--"
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours:d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"
