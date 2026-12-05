"""
HızlıAktar - Gönderici taraf (istemci).

Hız için üç teknik kullanılır:

1. **Ham bayt aktarımı.** Dosya içeriği JSON/base64'e çevrilmez; 1 MiB'lık
   parçalar ``readinto`` ile önceden ayrılmış tek bir tampona okunup doğrudan
   sokete yazılır. Böylece parça başına ek bellek kopyası oluşmaz.

2. **Paralel akışlar (``--akis N``).** Dosyalar N ayrı TCP bağlantısına
   dağıtılır. Wi-Fi'de tek TCP bağlantısı paket kaybı yüzünden pencereyi
   küçültür; birden fazla bağlantı hattı daha iyi doldurur. Çok sayıda küçük
   dosyada da el sıkışma/disk gecikmesi örtüşerek toplam süre kısalır.
   Dosyalar "en büyüğü en boş akışa" kuralıyla (greedy) dağıtılır.

3. **Gereksiz işten kaçınma.** Özet (SHA-256) normalde aktarım *sırasında*
   hesaplanır, önceden ayrı bir okuma geçişi yapılmaz. Blok özetleri yalnızca
   alıcı "bu dosyanın yarısı/aynısı bende var" dediğinde, yalnızca o dosyalar
   için hesaplanır.
"""

from __future__ import annotations

import dataclasses
import hashlib
import platform
import socket
import threading
import uuid
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import crypto
from .discovery import default_device_name
from .protocol import (
    BLOCK_SIZE,
    CHUNK_SIZE,
    DEFAULT_TCP_PORT,
    PROTOCOL_VERSION,
    MsgType,
    ProtocolError,
    RemoteError,
    recv_control,
    send_control,
    send_frame,
    tune_socket,
)
from .transfer import FileEntry, Progress, hash_file, human_bytes, scan_paths

EventCallback = Callable[[str, Dict[str, Any]], None]


@dataclasses.dataclass
class SendResult:
    """Aktarım özeti."""

    sent: List[str] = dataclasses.field(default_factory=list)
    skipped: List[str] = dataclasses.field(default_factory=list)
    failed: List[str] = dataclasses.field(default_factory=list)
    bytes_sent: int = 0
    seconds: float = 0.0
    dest: str = ""
    device: str = ""
    encrypted: bool = False

    @property
    def ok(self) -> bool:
        return not self.failed

    def summary(self) -> str:
        parts = [f"{len(self.sent)} dosya gönderildi ({human_bytes(self.bytes_sent)})"]
        if self.skipped:
            parts.append(f"{len(self.skipped)} atlandı")
        if self.failed:
            parts.append(f"{len(self.failed)} BAŞARISIZ")
        if self.seconds > 0 and self.bytes_sent:
            parts.append(f"ortalama {human_bytes(self.bytes_sent / self.seconds)}/s")
        return ", ".join(parts)


def balance_buckets(entries: Sequence[FileEntry], streams: int) -> List[List[FileEntry]]:
    """Dosyaları akışlara dengeli dağıtır (büyükten küçüğe, en boş kovaya)."""
    streams = max(1, min(streams, len(entries) or 1))
    buckets: List[List[FileEntry]] = [[] for _ in range(streams)]
    loads = [0] * streams
    for entry in sorted(entries, key=lambda e: e.size, reverse=True):
        index = loads.index(min(loads))
        buckets[index].append(entry)
        loads[index] += max(entry.size, 1)
    return [bucket for bucket in buckets if bucket]


class Sender:
    """Dosyaları bir alıcıya gönderir."""

    def __init__(
        self,
        host: str,
        port: int = DEFAULT_TCP_PORT,
        pin: Optional[str] = None,
        encrypt: bool = False,
        streams: int = 1,
        name: Optional[str] = None,
        on_event: Optional[EventCallback] = None,
        timeout: float = 30.0,
        retries: int = 1,
    ) -> None:
        self.host = host
        self.port = port
        self.pin = pin or None
        self.encrypt = encrypt
        self.streams = max(1, streams)
        self.name = name or default_device_name()
        self.on_event = on_event
        self.timeout = timeout
        self.retries = max(0, retries)

        self.progress = Progress()
        self.session_id = uuid.uuid4().hex
        self.result = SendResult()
        self._lock = threading.Lock()
        self._accepted = threading.Event()
        self._fatal: Optional[BaseException] = None

    # ------------------------------------------------------------------

    def _emit(self, kind: str, **info: Any) -> None:
        if self.on_event:
            try:
                self.on_event(kind, info)
            except Exception:  # pragma: no cover
                pass

    # ------------------------------------------------------------------
    # Ana giriş noktası
    # ------------------------------------------------------------------

    def send(self, paths: Sequence[str]) -> SendResult:
        """Verilen dosya/klasörleri gönderir."""
        entries = scan_paths(paths)
        if not entries:
            raise ValueError("gönderilecek dosya bulunamadı")

        total = sum(entry.size for entry in entries)
        self.progress = Progress(total, len(entries))
        self.result = SendResult()
        self._emit("start", file_count=len(entries), total_bytes=total, host=self.host, port=self.port)

        buckets = balance_buckets(entries, self.streams)

        # İlk akış tek başına başlar: onay/PIN hatası varsa diğerlerini
        # boşuna bağlamayalım. Onay gelince kalan akışlar devreye girer.
        first = threading.Thread(target=self._worker, args=(0, buckets[0]), daemon=True)
        first.start()

        rest: List[threading.Thread] = []
        if len(buckets) > 1:
            if self._accepted.wait(self.timeout + 15) and self._fatal is None:
                for index, bucket in enumerate(buckets[1:], start=1):
                    thread = threading.Thread(target=self._worker, args=(index, bucket), daemon=True)
                    thread.start()
                    rest.append(thread)

        first.join()
        for thread in rest:
            thread.join()

        self.progress.done()
        snapshot = self.progress.snapshot()
        self.result.seconds = snapshot["elapsed"]
        self.result.bytes_sent = self.progress.done_bytes
        self.progress.set_current("")

        if self._fatal is not None:
            raise self._fatal

        self._emit("done", **snapshot, result=self.result)
        return self.result

    # ------------------------------------------------------------------
    # Bağlantı ve el sıkışma
    # ------------------------------------------------------------------

    def _connect(self):
        """Bağlanır, kimlik doğrular ve (varsa) şifreleyici kurar.

        El sıkışmanın herhangi bir adımı başarısız olursa soket kapatılır;
        aksi halde PIN hatası gibi durumlarda açık soket sızar.
        """
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            return self._handshake(sock)
        except BaseException:
            try:
                sock.close()
            except OSError:  # pragma: no cover
                pass
            raise

    def _handshake(self, sock: socket.socket):
        tune_socket(sock)
        sock.settimeout(max(self.timeout, 300.0))

        send_control(
            sock,
            MsgType.HELLO,
            {
                "version": PROTOCOL_VERSION,
                "device": self.name,
                "platform": platform.system(),
                "session": self.session_id,
            },
        )
        _, challenge = recv_control(sock, MsgType.CHALLENGE)
        nonce = str(challenge.get("nonce", ""))
        if not nonce:
            raise ProtocolError("alıcı geçerli bir nonce göndermedi")

        auth_payload: Dict[str, Any] = {}
        key: Optional[bytes] = None
        if challenge.get("auth"):
            if not self.pin:
                raise RemoteError("alıcı PIN istiyor; --pin ile PIN girin", "auth")
            key = crypto.derive_key(self.pin)
            auth_payload["proof"] = crypto.make_proof(key, nonce, b"client")

        if self.encrypt:
            if not crypto.AES_AVAILABLE:
                raise RemoteError("şifreleme için 'cryptography' paketi gerekli (pip install cryptography)", "crypto")
            if not challenge.get("encryption"):
                raise RemoteError("alıcı şifrelemeyi desteklemiyor", "crypto")
            if key is None:
                raise RemoteError("şifreleme için PIN zorunludur (--pin)", "crypto")
            auth_payload["encrypt"] = True

        send_control(sock, MsgType.AUTH, auth_payload)
        _, auth_ok = recv_control(sock, MsgType.AUTH_OK)

        if key is not None and challenge.get("auth"):
            # Karşılıklı doğrulama: alıcı gerçekten PIN'i biliyor mu?
            if not crypto.check_proof(key, nonce, b"server", auth_ok.get("proof", "")):
                raise RemoteError("alıcı doğrulanamadı (PIN uyuşmuyor ya da araya giren var)", "auth")

        cipher: Optional[crypto.StreamCipher] = None
        if auth_ok.get("encrypt"):
            if key is None:
                raise RemoteError("alıcı şifreleme istedi ama ortak anahtar yok", "crypto")
            cipher = crypto.StreamCipher(crypto.session_key(key, nonce))
        elif self.encrypt:
            raise RemoteError("şifreleme istendi ama alıcı kabul etmedi", "crypto")

        with self._lock:
            self.result.dest = str(auth_ok.get("dest") or "")
            self.result.device = str(challenge.get("device") or self.host)
            self.result.encrypted = cipher is not None
        return sock, cipher

    # ------------------------------------------------------------------
    # Akış işçisi
    # ------------------------------------------------------------------

    def _worker(self, stream_index: int, bucket: List[FileEntry]) -> None:
        remaining = list(bucket)
        attempt = 0
        while remaining and attempt <= self.retries:
            attempt += 1
            try:
                remaining = self._run_stream(stream_index, remaining)
            except (RemoteError, ProtocolError) as exc:
                self._emit("error", stream=stream_index, message=str(exc))
                with self._lock:
                    if self._fatal is None:
                        self._fatal = exc
                self._accepted.set()  # bekleyen diğer akışları serbest bırak
                return
            except (OSError, socket.timeout) as exc:
                self._emit("retry" if attempt <= self.retries else "error", stream=stream_index, message=str(exc))
                if attempt > self.retries:
                    with self._lock:
                        if self._fatal is None:
                            self._fatal = exc
                    self._accepted.set()
                    return
        if remaining:
            with self._lock:
                self.result.failed.extend(entry.rel for entry in remaining)

    def _run_stream(self, stream_index: int, bucket: List[FileEntry]) -> List[FileEntry]:
        """Tek bir bağlantı üzerinde bir grup dosyayı gönderir.

        Döner: gönderilemeyen (yeniden denenecek) dosyalar.
        """
        sock, cipher = self._connect()
        try:
            self._emit("connected", stream=stream_index, device=self.result.device, encrypted=cipher is not None)

            send_control(
                sock,
                MsgType.MANIFEST,
                {
                    "session": self.session_id,
                    "stream": stream_index,
                    "count": len(bucket),
                    "total": sum(entry.size for entry in bucket),
                    "files": [{"rel": entry.rel, "size": entry.size} for entry in bucket],
                },
            )
            _, plan = recv_control(sock, MsgType.PLAN)
            if not plan.get("accept"):
                raise RemoteError(str(plan.get("reason") or "alıcı aktarımı reddetti"), "rejected")
            self._accepted.set()

            # Alıcının istediği dosyalar için blok özetleri hesapla
            known_hashes: Dict[int, str] = {}
            need = plan.get("need_hashes") or []
            block_size = int(plan.get("block_size") or BLOCK_SIZE)
            for raw_index in need:
                index = int(raw_index)
                entry = bucket[index]
                self._emit("hashing", stream=stream_index, rel=entry.rel, size=entry.size)
                digest, blocks, _ = hash_file(entry.path, block_size)
                known_hashes[index] = digest
                send_control(
                    sock,
                    MsgType.BLOCK_HASHES,
                    {"index": index, "sha256": digest, "blocks": blocks, "block_size": block_size},
                )

            _, resume = recv_control(sock, MsgType.RESUME)
            offsets = {int(k): int(v) for k, v in (resume.get("offsets") or {}).items()}
            skip = {int(i) for i in (resume.get("skip") or [])}

            buffer = bytearray(CHUNK_SIZE)
            view = memoryview(buffer)
            pending: List[FileEntry] = []

            for index, entry in enumerate(bucket):
                if index in skip:
                    self.progress.add(entry.size)
                    self.progress.file_done(skipped=True)
                    with self._lock:
                        self.result.skipped.append(entry.rel)
                    self._emit("file-skipped", stream=stream_index, rel=entry.rel, size=entry.size)
                    continue

                offset = offsets.get(index, 0)
                if offset:
                    self.progress.add(offset)
                    self._emit("file-resume", stream=stream_index, rel=entry.rel, offset=offset, size=entry.size)

                ok = self._send_one(sock, stream_index, index, entry, offset, known_hashes.get(index), cipher, view)
                if not ok and offset:
                    # Devam denemesi başarısız oldu: baştan bir kez daha dene.
                    self.progress.add(-offset)
                    ok = self._send_one(
                        sock, stream_index, index, entry, 0, known_hashes.get(index), cipher, view
                    )
                if ok:
                    with self._lock:
                        self.result.sent.append(entry.rel)
                    self.progress.file_done()
                else:
                    pending.append(entry)

            send_control(sock, MsgType.DONE, {"session": self.session_id})
            send_control(sock, MsgType.BYE, {})
            return pending
        finally:
            try:
                sock.close()
            except OSError:  # pragma: no cover
                pass

    def _send_one(
        self,
        sock: socket.socket,
        stream_index: int,
        index: int,
        entry: FileEntry,
        offset: int,
        known_digest: Optional[str],
        cipher: Optional[crypto.StreamCipher],
        view: memoryview,
    ) -> bool:
        """Tek dosyayı gönderir ve alıcının doğrulama sonucunu döner."""
        self.progress.set_current(entry.rel)
        self._emit("file-start", stream=stream_index, rel=entry.rel, size=entry.size, offset=offset)

        # Devam ediyorsak tam dosya özetini akış sırasında hesaplayamayız;
        # bu durumda özet zaten blok hesaplama aşamasında bulunmuştur.
        hasher = None if (offset and known_digest) else hashlib.sha256()
        sent = 0

        send_control(sock, MsgType.FILE_START, {"index": index, "offset": offset, "rel": entry.rel})
        with open(entry.path, "rb") as handle:
            if offset:
                handle.seek(offset)
            while True:
                count = handle.readinto(view)
                if not count:
                    break
                chunk = view[:count]
                if hasher is not None:
                    hasher.update(chunk)
                if cipher is not None:
                    send_frame(sock, MsgType.DATA_ENC, cipher.seal(bytes(chunk)))
                else:
                    send_frame(sock, MsgType.DATA, chunk)
                sent += count
                self.progress.add(count)

        digest = known_digest if hasher is None else hasher.hexdigest()
        send_control(
            sock,
            MsgType.FILE_END,
            {"index": index, "sha256": digest, "bytes": sent, "offset": offset},
        )
        _, verdict = recv_control(sock, MsgType.FILE_OK)
        ok = bool(verdict.get("ok"))
        if ok:
            self._emit("file-done", stream=stream_index, rel=entry.rel, size=entry.size)
        else:
            self.progress.add(-sent)
            self._emit(
                "file-failed",
                stream=stream_index,
                rel=entry.rel,
                reason=str(verdict.get("reason") or "doğrulama başarısız"),
            )
        return ok


def send_files(
    host: str,
    paths: Sequence[str],
    port: int = DEFAULT_TCP_PORT,
    pin: Optional[str] = None,
    encrypt: bool = False,
    streams: int = 1,
    on_event: Optional[EventCallback] = None,
    name: Optional[str] = None,
) -> SendResult:
    """Kısayol: bir Sender kurup gönderir."""
    sender = Sender(host, port=port, pin=pin, encrypt=encrypt, streams=streams, on_event=on_event, name=name)
    return sender.send(paths)
