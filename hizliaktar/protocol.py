"""
HızlıAktar - Protokol katmanı (çerçeveleme / framing).

Bu modül ağ üzerinde konuşulan "dili" tanımlar. TCP bir bayt akışıdır; yani
gönderdiğimiz 1 MB'lık bir parça karşı tarafa tek seferde ulaşmayabilir.
Bu yüzden her mesajı sabit uzunlukta bir başlıkla sararız:

    +--------+------+----------+------------------+
    | 'HZAK' | tür  | uzunluk  |   yük (payload)  |
    | 4 bayt | 1 B  | 4 B (BE) |   uzunluk bayt   |
    +--------+------+----------+------------------+

- 'HZAK' imzası: yanlış porta bağlanan bir istemciyi anında ayırt eder.
- tür: MsgType değerlerinden biri.
- uzunluk: yükün bayt sayısı (big-endian, işaretsiz 32 bit).

Kontrol mesajlarının yükü UTF-8 JSON'dur (okunabilir ve genişletilebilir).
Veri mesajlarının (DATA / DATA_ENC) yükü ise ham dosya baytlarıdır; JSON'a
çevrilmez, base64 yapılmaz. Bu, aktarımın hızlı olmasının temel sebebidir.
"""

from __future__ import annotations

import enum
import json
import os
import socket
import struct
from typing import Any, Dict, Tuple

#: Protokol imzası
MAGIC = b"HZAK"
#: Protokol sürümü. İki taraf farklıysa bağlantı reddedilir.
PROTOCOL_VERSION = 1

#: Dosya aktarımı için TCP portu
DEFAULT_TCP_PORT = 50506
#: Cihaz keşfi için UDP portu
DEFAULT_UDP_PORT = 50505
#: Telefon/tarayıcı portalı için HTTP portu
DEFAULT_HTTP_PORT = 50507

#: Tek seferde okunup gönderilen veri parçası (1 MiB)
CHUNK_SIZE = 1 << 20
#: Doğrulama ve kaldığı yerden devam için blok boyutu (4 MiB)
BLOCK_SIZE = 4 << 20
#: Bir kontrol mesajının üst sınırı (kötü niyetli büyük mesajlara karşı)
MAX_CONTROL_SIZE = 16 << 20
#: Çekirdek soket tampon boyutu (4 MiB) - yüksek hızda pencereyi büyütür
SOCKET_BUFFER = 1 << 22

_HEADER = struct.Struct(">4sBI")
HEADER_SIZE = _HEADER.size  # 9 bayt


class MsgType(enum.IntEnum):
    """Protokoldeki mesaj türleri."""

    HELLO = 1          # istemci -> sunucu: tanışma
    CHALLENGE = 2      # sunucu -> istemci: rastgele nonce + yetenekler
    AUTH = 3           # istemci -> sunucu: HMAC kanıtı
    AUTH_OK = 4        # sunucu -> istemci: karşı kanıt + oturum ayarları
    MANIFEST = 5       # gönderilecek dosyaların listesi
    PLAN = 6           # alıcının kararı (kabul/ret, hangi dosyalar için özet lazım)
    BLOCK_HASHES = 7   # bir dosyanın tam ve blok bazlı SHA-256 özetleri
    RESUME = 8         # alıcının her dosya için başlangıç konumu / atlama kararı
    FILE_START = 9     # bir dosyanın aktarımı başlıyor
    DATA = 10          # ham veri parçası
    DATA_ENC = 11      # AES-256-GCM ile şifreli veri parçası
    FILE_END = 12      # dosya bitti + tam SHA-256
    FILE_OK = 13       # alıcının doğrulama sonucu
    DONE = 14          # bu bağlantıdaki tüm dosyalar bitti
    ERROR = 15         # hata bildirimi
    BYE = 16           # bağlantı düzgünce kapatılıyor


#: Ham veri taşıyan mesajlar (JSON değil)
BULK_TYPES = frozenset({MsgType.DATA, MsgType.DATA_ENC})


class ProtocolError(Exception):
    """Yerel protokol ihlali (bozuk çerçeve, beklenmeyen mesaj vb.)."""


class RemoteError(Exception):
    """Karşı tarafın ERROR mesajıyla bildirdiği hata."""

    def __init__(self, message: str, code: str = "error") -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Soket ayarları
# ---------------------------------------------------------------------------

def set_address_reuse(sock: socket.socket) -> None:
    """Adres yeniden kullanımını platforma uygun biçimde ayarlar.

    Bu ayrım önemli, çünkü ``SO_REUSEADDR`` iki işletim sisteminde **farklı
    şey** yapar:

    - POSIX'te: kapanmış bir sunucunun portunu TIME_WAIT beklemeden yeniden
      açmaya yarar; başka bir sürecin aynı porta bağlanmasına izin vermez.
    - Windows'ta: başka bir süreç aynı adrese **sessizce** bağlanabilir ve
      gelen bağlantılar iki süreç arasında paylaşılır.

    İkincisi gerçek bir soruna yol açıyordu: iki portal (ya da iki alıcı)
    aynı portta çalıştığında hata verilmiyor, istekler rastgele birine
    düşüyor ve kullanıcı "erişim anahtarı geçersiz" gibi anlamsız hatalar
    görüyordu. Bu yüzden Windows'ta ``SO_EXCLUSIVEADDRUSE`` kullanılır:
    ikinci bağlanma denemesi açık bir "adres kullanımda" hatası verir.
    """
    if os.name == "nt":
        option = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if option is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, option, 1)
            except OSError:  # pragma: no cover
                pass
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except OSError:  # pragma: no cover
        pass


def tune_socket(sock: socket.socket) -> None:
    """Soketi yüksek hızlı aktarım için ayarlar.

    - TCP_NODELAY: Nagle algoritmasını kapatır, küçük kontrol mesajları beklemez.
    - SO_SNDBUF / SO_RCVBUF: çekirdek tamponunu büyütür; Wi-Fi'de gecikme
      yüksek olduğu için büyük tampon doluluk oranını (throughput) artırır.
    """
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    for option in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, option, SOCKET_BUFFER)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Gönderme
# ---------------------------------------------------------------------------

def send_frame(sock: socket.socket, mtype: MsgType, payload=b"") -> None:
    """Tek bir çerçeve gönderir.

    Başlık ve yük iki ayrı ``sendall`` ile gönderilir; böylece 1 MiB'lık veriyi
    başlıkla birleştirmek için bellekte kopyalamak zorunda kalmayız.
    """
    sock.sendall(_HEADER.pack(MAGIC, int(mtype), len(payload)))
    if len(payload):
        sock.sendall(payload)


def send_control(sock: socket.socket, mtype: MsgType, obj: Dict[str, Any] | None = None) -> None:
    """JSON yüklü bir kontrol mesajı gönderir."""
    data = json.dumps(obj or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    send_frame(sock, mtype, data)


def send_error(sock: socket.socket, message: str, code: str = "error") -> None:
    """Hata bildirir. Soket çökmüşse sessizce yutar (zaten hata durumundayız)."""
    try:
        send_control(sock, MsgType.ERROR, {"message": message, "code": code})
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Alma
# ---------------------------------------------------------------------------

def recv_into_exact(sock: socket.socket, view) -> None:
    """``view`` tamamen dolana kadar okur.

    ``recv`` istediğimizden az bayt döndürebilir; bu döngü "tam olarak N bayt"
    garantisi verir. ``recv_into`` kullanıldığı için ara bellek kopyası yoktur.
    """
    view = memoryview(view)
    total = len(view)
    got = 0
    while got < total:
        n = sock.recv_into(view[got:])
        if not n:
            raise ProtocolError("bağlantı beklenmedik şekilde kapandı")
        got += n


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Tam olarak ``n`` bayt okur ve bytes olarak döner."""
    if n == 0:
        return b""
    buf = bytearray(n)
    recv_into_exact(sock, buf)
    return bytes(buf)


def recv_header(sock: socket.socket) -> Tuple[MsgType, int]:
    """Çerçeve başlığını okur, (tür, uzunluk) döner."""
    magic, raw_type, length = _HEADER.unpack(recv_exact(sock, HEADER_SIZE))
    if magic != MAGIC:
        raise ProtocolError("geçersiz protokol imzası - karşı taraf HızlıAktar değil")
    try:
        mtype = MsgType(raw_type)
    except ValueError as exc:
        raise ProtocolError(f"bilinmeyen mesaj türü: {raw_type}") from exc
    if mtype not in BULK_TYPES and length > MAX_CONTROL_SIZE:
        raise ProtocolError("kontrol mesajı çok büyük")
    return mtype, length


def _decode_json(payload: bytes) -> Dict[str, Any]:
    if not payload:
        return {}
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("bozuk JSON kontrol mesajı") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("kontrol mesajı sözlük olmalı")
    return obj


def recv_control(sock: socket.socket, expected: MsgType | None = None) -> Tuple[MsgType, Dict[str, Any]]:
    """Bir kontrol mesajı okur.

    ERROR gelirse :class:`RemoteError` yükseltir; böylece her çağrı noktasında
    tek tek hata kontrolü yapmak gerekmez.
    """
    mtype, length = recv_header(sock)
    if mtype in BULK_TYPES:
        raise ProtocolError(f"kontrol mesajı beklenirken veri çerçevesi geldi ({length} bayt)")
    obj = _decode_json(recv_exact(sock, length))
    if mtype == MsgType.ERROR:
        raise RemoteError(obj.get("message", "karşı taraf hata bildirdi"), obj.get("code", "error"))
    if expected is not None and mtype != expected:
        raise ProtocolError(f"beklenen {expected.name}, gelen {mtype.name}")
    return mtype, obj
