"""
HızlıAktar - Alıcı taraf (sunucu).

Çalışma mantığı:

1. TCP portunu dinler, aynı anda UDP keşif yanıtlayıcısını çalıştırır.
2. Her bağlantı ayrı bir iş parçacığında işlenir (paralel akış desteği).
3. El sıkışma: HELLO -> CHALLENGE -> AUTH -> AUTH_OK (PIN varsa HMAC ile
   karşılıklı doğrulama).
4. MANIFEST gelir, kullanıcı onayı alınır, PLAN gönderilir.
5. Yarım/aynı dosyalar için blok özetleri istenir, RESUME ile her dosyanın
   başlangıç konumu bildirilir.
6. Dosyalar ``.hzpart`` olarak yazılır, SHA-256 doğrulanır ve ancak doğruysa
   ``os.replace`` ile asıl ada taşınır. Bu sayede klasörde asla yarım ya da
   bozuk bir dosya "tamam" gibi görünmez.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import pathlib
import platform
import socket
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import crypto
from .discovery import DiscoveryResponder, default_device_name
from .protocol import (
    BLOCK_SIZE,
    CHUNK_SIZE,
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
    PROTOCOL_VERSION,
    MsgType,
    ProtocolError,
    RemoteError,
    recv_control,
    recv_exact,
    recv_header,
    recv_into_exact,
    send_control,
    send_error,
    set_address_reuse,
    tune_socket,
)
from .transfer import (
    Progress,
    part_path,
    safe_join,
    sanitize_rel,
    unique_path,
    verify_prefix,
)

#: Olay geri çağrısı: (tür, bilgi)
EventCallback = Callable[[str, Dict[str, Any]], None]
#: Onay geri çağrısı: bilgi -> (kabul, gerekçe)
ApproveCallback = Callable[[Dict[str, Any]], Tuple[bool, str]]


@dataclasses.dataclass
class IncomingFile:
    """Alınmakta olan tek bir dosyanın durumu."""

    index: int
    rel: str
    size: int
    target: pathlib.Path = pathlib.Path()
    part: pathlib.Path = pathlib.Path()
    mode: str = "fresh"           # fresh | resume | dedupe | skip
    offset: int = 0
    reason: str = ""
    block_hashes: List[str] = dataclasses.field(default_factory=list)
    block_size: int = BLOCK_SIZE
    prefix_hasher: Any = None


class Session:
    """Bir göndericiyle kurulan oturum. Paralel bağlantılar bunu paylaşır."""

    def __init__(self, sid: str, dest: pathlib.Path) -> None:
        self.id = sid
        self.dest = dest
        self.progress = Progress()
        self.lock = threading.RLock()
        self.approved: Optional[bool] = None
        self.reject_reason = ""
        self.taken_names: set[str] = set()
        self.received: List[str] = []
        self.failed: List[str] = []
        self.peer = ""
        self.created = time.time()


class Receiver:
    """Dosya alan sunucu."""

    def __init__(
        self,
        dest: str | pathlib.Path = ".",
        pin: Optional[str] = None,
        host: str = "0.0.0.0",
        port: int = DEFAULT_TCP_PORT,
        udp_port: int = DEFAULT_UDP_PORT,
        name: Optional[str] = None,
        on_event: Optional[EventCallback] = None,
        approve: Optional[ApproveCallback] = None,
        auto_accept: bool = True,
        overwrite: bool = False,
        announce: bool = True,
        allow_encryption: bool = True,
        once: bool = False,
        timeout: float = 300.0,
    ) -> None:
        self.dest = pathlib.Path(dest).expanduser().resolve()
        self.pin = pin or None
        self.host = host
        self.port = port
        self.udp_port = udp_port
        self.name = name or default_device_name()
        self.on_event = on_event
        self.approve = approve
        self.auto_accept = auto_accept
        self.overwrite = overwrite
        self.announce = announce
        self.allow_encryption = allow_encryption and crypto.AES_AVAILABLE
        self.once = once
        self.timeout = timeout

        self._server: Optional[socket.socket] = None
        self._responder: Optional[DiscoveryResponder] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._workers: List[threading.Thread] = []
        self._sessions: Dict[str, Session] = {}
        self._sessions_lock = threading.Lock()
        self._stopped = threading.Event()
        self.current: Optional[Session] = None

    # ------------------------------------------------------------------
    # Yaşam döngüsü
    # ------------------------------------------------------------------

    def _emit(self, kind: str, **info: Any) -> None:
        if self.on_event:
            try:
                self.on_event(kind, info)
            except Exception:  # pragma: no cover - arayüz hatası aktarımı bozmasın
                pass

    def start(self) -> int:
        """Dinlemeye başlar ve kullanılan portu döner."""
        self.dest.mkdir(parents=True, exist_ok=True)
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            set_address_reuse(server)
            server.bind((self.host, self.port))
            server.listen(32)
        except OSError:
            server.close()  # port doluysa soketi sızdırma
            raise
        server.settimeout(0.5)
        self.port = server.getsockname()[1]
        self._server = server

        if self.announce:
            responder = DiscoveryResponder(
                name=self.name,
                tcp_port=self.port,
                udp_port=self.udp_port,
                auth=bool(self.pin),
                encryption=self.allow_encryption,
            )
            responder.start()
            self._responder = responder

        self._accept_thread = threading.Thread(target=self._accept_loop, name="hizliaktar-accept", daemon=True)
        self._accept_thread.start()
        self._emit("listening", port=self.port, dest=str(self.dest), name=self.name, auth=bool(self.pin))
        return self.port

    def stop(self) -> None:
        """Dinlemeyi durdurur."""
        self._stopped.set()
        if self._responder:
            self._responder.stop()
        if self._server:
            try:
                self._server.close()
            except OSError:  # pragma: no cover
                pass
            self._server = None
        self._emit("stopped", dest=str(self.dest))

    def wait(self, timeout: Optional[float] = None) -> bool:
        """Durdurulana kadar (veya ``once`` modunda iş bitene kadar) bekler."""
        return self._stopped.wait(timeout)

    @property
    def running(self) -> bool:
        return not self._stopped.is_set()

    def _accept_loop(self) -> None:
        server = self._server
        while server is not None and not self._stopped.is_set():
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            worker = threading.Thread(target=self._handle_safely, args=(conn, addr), daemon=True)
            worker.start()
            self._workers = [w for w in self._workers if w.is_alive()] + [worker]

    # ------------------------------------------------------------------
    # Bağlantı işleme
    # ------------------------------------------------------------------

    def _handle_safely(self, conn: socket.socket, addr: Tuple[str, int]) -> None:
        try:
            self._handle(conn, addr)
        except (RemoteError, ProtocolError, ValueError) as exc:
            self._emit("error", ip=addr[0], message=str(exc))
            send_error(conn, str(exc))
        except (OSError, socket.timeout) as exc:
            self._emit("error", ip=addr[0], message=f"ağ hatası: {exc}")
        except Exception as exc:  # pragma: no cover
            self._emit("error", ip=addr[0], message=f"beklenmeyen hata: {exc!r}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handle(self, conn: socket.socket, addr: Tuple[str, int]) -> None:
        tune_socket(conn)
        conn.settimeout(self.timeout)
        _, hello = recv_control(conn, MsgType.HELLO)

        if int(hello.get("version", 0)) != PROTOCOL_VERSION:
            raise ValueError(
                f"protokol sürümü uyuşmuyor (karşı taraf: {hello.get('version')}, burada: {PROTOCOL_VERSION})"
            )
        peer_name = str(hello.get("device") or addr[0])
        self._emit("connected", ip=addr[0], device=peer_name, platform=hello.get("platform", ""))

        nonce = crypto.new_nonce()
        send_control(
            conn,
            MsgType.CHALLENGE,
            {
                "nonce": nonce,
                "auth": bool(self.pin),
                "device": self.name,
                "platform": platform.system(),
                "version": PROTOCOL_VERSION,
                "encryption": self.allow_encryption,
            },
        )
        _, auth = recv_control(conn, MsgType.AUTH)

        key: Optional[bytes] = None
        server_proof = ""
        if self.pin:
            key = crypto.derive_key(self.pin)
            if not crypto.check_proof(key, nonce, b"client", auth.get("proof", "")):
                self._emit("auth-failed", ip=addr[0], device=peer_name)
                raise ValueError("PIN hatalı")
            # karşılıklı doğrulama: gönderici de bizim PIN'i bildiğimizi görsün
            server_proof = crypto.make_proof(key, nonce, b"server")

        want_encryption = bool(auth.get("encrypt"))
        cipher: Optional[crypto.StreamCipher] = None
        if want_encryption:
            if not self.allow_encryption:
                raise ValueError("bu alıcıda şifreleme kapalı veya 'cryptography' paketi kurulu değil")
            if key is None:
                raise ValueError("şifreleme için PIN zorunludur")
            cipher = crypto.StreamCipher(crypto.session_key(key, nonce))

        send_control(
            conn,
            MsgType.AUTH_OK,
            {"proof": server_proof, "encrypt": cipher is not None, "device": self.name, "dest": str(self.dest)},
        )
        if cipher is not None:
            self._emit("encrypted", ip=addr[0], device=peer_name)

        # Bir bağlantı üzerinde birden fazla manifest gönderilebilir.
        while True:
            mtype, msg = recv_control(conn)
            if mtype == MsgType.BYE:
                return
            if mtype != MsgType.MANIFEST:
                raise ProtocolError(f"MANIFEST beklenirken {mtype.name} geldi")
            self._run_manifest(conn, msg, cipher, addr, peer_name)

    # ------------------------------------------------------------------
    # Oturum / onay
    # ------------------------------------------------------------------

    def _get_session(self, sid: str) -> Session:
        with self._sessions_lock:
            session = self._sessions.get(sid)
            if session is None:
                session = Session(sid, self.dest)
                self._sessions[sid] = session
                self.current = session
            return session

    def _ensure_approved(self, session: Session, info: Dict[str, Any]) -> bool:
        """Oturum için bir kez onay alır; diğer paralel bağlantılar bekler."""
        with session.lock:
            if session.approved is None:
                if self.approve is not None:
                    try:
                        accepted, reason = self.approve(info)
                    except Exception as exc:  # pragma: no cover
                        accepted, reason = False, f"onay hatası: {exc}"
                else:
                    accepted, reason = self.auto_accept, "" if self.auto_accept else "alıcı reddetti"
                session.approved = bool(accepted)
                session.reject_reason = reason or ("" if accepted else "alıcı reddetti")
                self._emit(
                    "approved" if session.approved else "rejected",
                    session=session.id,
                    reason=session.reject_reason,
                    **info,
                )
            return bool(session.approved)

    # ------------------------------------------------------------------
    # Manifest -> plan -> aktarım
    # ------------------------------------------------------------------

    def _run_manifest(
        self,
        conn: socket.socket,
        msg: Dict[str, Any],
        cipher: Optional[crypto.StreamCipher],
        addr: Tuple[str, int],
        peer_name: str,
    ) -> None:
        sid = str(msg.get("session") or uuid.uuid4().hex)
        session = self._get_session(sid)
        session.peer = peer_name

        raw_files = msg.get("files")
        if not isinstance(raw_files, list) or not raw_files:
            raise ValueError("boş veya geçersiz dosya listesi")

        items: List[IncomingFile] = []
        for index, meta in enumerate(raw_files):
            if not isinstance(meta, dict):
                raise ValueError("geçersiz dosya kaydı")
            rel = sanitize_rel(str(meta.get("rel", "")))
            try:
                size = int(meta.get("size", -1))
            except (TypeError, ValueError):
                raise ValueError(f"geçersiz boyut: {meta.get('size')!r}")
            if size < 0:
                raise ValueError(f"geçersiz boyut: {size}")
            items.append(IncomingFile(index=index, rel=rel, size=size))

        total_bytes = sum(item.size for item in items)
        info = {
            "device": peer_name,
            "ip": addr[0],
            "file_count": len(items),
            "total_bytes": total_bytes,
            "names": [item.rel for item in items[:12]],
        }
        if not self._ensure_approved(session, info):
            send_control(conn, MsgType.PLAN, {"accept": False, "reason": session.reject_reason})
            return

        session.progress.add_total(total_bytes, len(items))

        # --- Plan: hangi dosyalar için blok özeti gerekiyor? -------------
        need_hashes: List[int] = []
        for item in items:
            self._prepare_target(session, item)
            if item.mode in ("resume", "dedupe"):
                need_hashes.append(item.index)

        send_control(
            conn,
            MsgType.PLAN,
            {
                "accept": True,
                "need_hashes": need_hashes,
                "block_size": BLOCK_SIZE,
                "dest": str(session.dest),
                "device": self.name,
            },
        )

        # --- Blok özetlerini al (gönderici dosyayı okuyup özetliyor) -----
        if need_hashes:
            conn.settimeout(max(self.timeout, 900.0))  # büyük dosyayı özetlemek sürebilir
            pending = set(need_hashes)
            while pending:
                _, payload = recv_control(conn, MsgType.BLOCK_HASHES)
                index = int(payload.get("index", -1))
                if index not in pending:
                    raise ProtocolError(f"beklenmeyen blok özeti: {index}")
                pending.discard(index)
                item = items[index]
                blocks = payload.get("blocks")
                item.block_hashes = [str(b) for b in blocks] if isinstance(blocks, list) else []
                item.block_size = int(payload.get("block_size") or BLOCK_SIZE)
            conn.settimeout(self.timeout)

        # --- Kaldığı yerden devam / atlama kararları ----------------------
        offsets: Dict[str, int] = {}
        skipped: List[int] = []
        for item in items:
            if item.index in need_hashes:
                self._resolve_resume(session, item)
            if item.mode == "skip":
                skipped.append(item.index)
            elif item.offset:
                offsets[str(item.index)] = item.offset

        send_control(conn, MsgType.RESUME, {"offsets": offsets, "skip": skipped})

        for index in skipped:
            item = items[index]
            session.progress.add(item.size)
            session.progress.file_done(skipped=True)
            self._emit("file-skipped", rel=item.rel, reason=item.reason, size=item.size)
        for index_str, offset in offsets.items():
            session.progress.add(offset)
            item = items[int(index_str)]
            self._emit("file-resume", rel=item.rel, offset=offset, size=item.size)

        # --- Aktarım döngüsü ---------------------------------------------
        buffer = bytearray(CHUNK_SIZE + crypto.TAG_SIZE)
        view = memoryview(buffer)
        while True:
            mtype, control = recv_control(conn)
            if mtype == MsgType.DONE:
                break
            if mtype == MsgType.BYE:
                return
            if mtype != MsgType.FILE_START:
                raise ProtocolError(f"FILE_START beklenirken {mtype.name} geldi")
            try:
                index = int(control.get("index", -1))
            except (TypeError, ValueError):
                raise ProtocolError("geçersiz dosya indeksi")
            if not 0 <= index < len(items):
                raise ProtocolError(f"geçersiz dosya indeksi: {index}")
            self._receive_file(conn, session, items[index], control, cipher, view)

        self._emit(
            "session-done",
            session=session.id,
            device=peer_name,
            received=len(session.received),
            failed=len(session.failed),
            dest=str(session.dest),
            **session.progress.snapshot(),
        )
        if self.once:
            self.stop()

    def _prepare_target(self, session: Session, item: IncomingFile) -> None:
        """Hedef yolu belirler ve ilk aşama modunu (fresh/resume/dedupe) seçer."""
        with session.lock:
            target = safe_join(session.dest, item.rel)
            if target.is_dir():
                target = unique_path(target, session.taken_names)
            part = part_path(target)

            if part.exists() and part.is_file() and part.stat().st_size > 0 and str(target) not in session.taken_names:
                item.mode = "resume"
            elif target.exists() and target.is_file():
                if target.stat().st_size == item.size:
                    item.mode = "dedupe"  # aynı dosya olabilir; özetle doğrulayacağız
                elif self.overwrite:
                    item.mode = "fresh"
                else:
                    target = unique_path(target, session.taken_names)
                    part = part_path(target)
                    item.mode = "fresh"
            else:
                item.mode = "fresh"

            if str(target) in session.taken_names:
                target = unique_path(target, session.taken_names)
                part = part_path(target)
                item.mode = "fresh"

            session.taken_names.add(str(target))
            item.target = target
            item.part = part
            target.parent.mkdir(parents=True, exist_ok=True)

    def _resolve_resume(self, session: Session, item: IncomingFile) -> None:
        """Blok özetleriyle yarım/aynı dosyaları değerlendirir."""
        blocks, bsize = item.block_hashes, item.block_size

        if item.mode == "dedupe":
            try:
                good, _ = verify_prefix(item.target, blocks, item.size, item.size, bsize)
            except OSError:
                good = -1
            if good == item.size:
                item.mode = "skip"
                item.reason = "zaten var (SHA-256 aynı)"
                return
            # aynı boyutta ama farklı içerik
            if self.overwrite:
                item.mode = "fresh"
            else:
                with session.lock:
                    session.taken_names.discard(str(item.target))
                    item.target = unique_path(item.target, session.taken_names)
                    session.taken_names.add(str(item.target))
                item.part = part_path(item.target)
                item.mode = "fresh"
            return

        if item.mode == "resume":
            try:
                available = min(item.part.stat().st_size, item.size)
                good, hasher = verify_prefix(item.part, blocks, available, item.size, bsize)
            except OSError:
                good, hasher = 0, hashlib.sha256()
            if good >= item.size and item.size >= 0:
                os.replace(item.part, item.target)
                item.mode = "skip"
                item.reason = "yarım dosya zaten tamamlanmış"
                return
            item.offset = good
            item.prefix_hasher = hasher if good else None
            item.mode = "resume" if good else "fresh"

    def _receive_file(
        self,
        conn: socket.socket,
        session: Session,
        item: IncomingFile,
        control: Dict[str, Any],
        cipher: Optional[crypto.StreamCipher],
        view: memoryview,
    ) -> None:
        """Tek bir dosyayı alır, doğrular ve yerine taşır."""
        try:
            start = int(control.get("offset", 0))
        except (TypeError, ValueError):
            raise ProtocolError("geçersiz başlangıç konumu")

        if start != item.offset:
            # Gönderici baştan başlatmaya karar verdi (ör. yeniden deneme).
            if start != 0:
                raise ProtocolError(f"beklenmeyen başlangıç konumu: {start} (beklenen 0 veya {item.offset})")
            item.offset = 0
            item.prefix_hasher = None

        hasher = item.prefix_hasher or hashlib.sha256()
        session.progress.set_current(item.rel)
        self._emit("file-start", rel=item.rel, size=item.size, offset=item.offset)

        item.part.parent.mkdir(parents=True, exist_ok=True)
        mode = "r+b" if item.offset and item.part.exists() else "wb"
        written = item.offset
        max_frame = len(view)

        with open(item.part, mode) as handle:
            if item.offset:
                handle.seek(item.offset)
            while True:
                mtype, length = recv_header(conn)
                if mtype == MsgType.FILE_END:
                    end = recv_exact(conn, length)
                    break
                if mtype == MsgType.ERROR:
                    payload = recv_exact(conn, length)
                    raise RemoteError(f"gönderici hata bildirdi: {payload[:200]!r}")
                if mtype not in (MsgType.DATA, MsgType.DATA_ENC):
                    raise ProtocolError(f"veri beklenirken {mtype.name} geldi")
                if length > max_frame:
                    raise ProtocolError(f"veri parçası çok büyük: {length}")
                recv_into_exact(conn, view[:length])
                if mtype == MsgType.DATA_ENC:
                    if cipher is None:
                        raise ProtocolError("şifreli veri geldi ama şifreleme anlaşması yok")
                    data = cipher.open(bytes(view[:length]))
                else:
                    data = view[:length]
                if written + len(data) > item.size:
                    raise ProtocolError("bildirilen boyuttan fazla veri geldi")
                hasher.update(data)
                handle.write(data)
                written += len(data)
                session.progress.add(len(data))
            handle.flush()
            try:
                os.fsync(handle.fileno())  # güvenilirlik: veriyi gerçekten diske yaz
            except OSError:  # pragma: no cover
                pass

        try:
            expected = str(json.loads(end.decode("utf-8")).get("sha256", "")) if end else ""
        except Exception:
            expected = ""

        digest = hasher.hexdigest()
        size_ok = written == item.size
        hash_ok = bool(expected) and digest == expected
        ok = size_ok and hash_ok

        if ok:
            os.replace(item.part, item.target)
            session.progress.file_done()
            session.received.append(item.rel)
            self._emit("file-done", rel=item.rel, size=item.size, path=str(item.target), sha256=digest)
            send_control(conn, MsgType.FILE_OK, {"index": item.index, "ok": True, "sha256": digest})
        else:
            reason = (
                f"boyut uyuşmuyor ({written} / {item.size})"
                if not size_ok
                else "SHA-256 doğrulaması başarısız"
            )
            try:
                item.part.unlink()  # bozuk veriyi bırakma; yeniden denenebilir
            except OSError:  # pragma: no cover
                pass
            session.progress.add(-(written - item.offset))
            item.offset = 0
            item.prefix_hasher = None
            session.failed.append(item.rel)
            self._emit("file-failed", rel=item.rel, reason=reason)
            send_control(conn, MsgType.FILE_OK, {"index": item.index, "ok": False, "reason": reason})
