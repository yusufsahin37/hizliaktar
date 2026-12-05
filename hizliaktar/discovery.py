"""
HızlıAktar - Cihaz keşfi (UDP yayın / broadcast).

Kullanıcının IP adresi yazmasını istemiyoruz. Bunun yerine gönderici, yerel
ağa UDP yayın paketi atar ("orada kimse var mı?"), dinleyen alıcılar kendi
adı ve TCP portuyla doğrudan (unicast) yanıt verir:

    Gönderici                             Alıcı(lar)
       |  --- UDP DISCOVER -> 255.255.255.255:50505 --->  |
       |  <-------- UDP OFFER (unicast) ----------------  |
       |  --- TCP bağlantı -> OFFER'daki ip:port ------>  |

Neden mDNS/Zeroconf değil? Harici paket gerektirir; ödevin "çalıştırması
kolay olsun" hedefiyle çelişir. Düz UDP yayını tüm ev/okul ağlarında
çalışır ve stdlib ile yazılır.
"""

from __future__ import annotations

import dataclasses
import json
import os
import platform
import socket
import threading
import time
import uuid
from typing import Dict, List, Optional, Tuple

from .protocol import DEFAULT_TCP_PORT, DEFAULT_UDP_PORT, PROTOCOL_VERSION

#: Bu süreci tanımlayan kimlik - kendi yayınımızı kendimiz bulmayalım diye
INSTANCE_ID = uuid.uuid4().hex[:12]

_DISCOVER = "DISCOVER"
_OFFER = "OFFER"


@dataclasses.dataclass
class Peer:
    """Ağda bulunan bir alıcı cihaz."""

    name: str
    ip: str
    port: int
    platform: str = ""
    version: int = PROTOCOL_VERSION
    auth: bool = False
    encryption: bool = False
    last_seen: float = dataclasses.field(default_factory=time.time)

    @property
    def address(self) -> Tuple[str, int]:
        return (self.ip, self.port)

    def label(self) -> str:
        kilit = " 🔒" if self.auth else ""
        return f"{self.name} ({self.ip}:{self.port}){kilit}"


def default_device_name() -> str:
    """Cihaz için okunabilir bir ad üretir."""
    for key in ("HIZLIAKTAR_NAME", "COMPUTERNAME", "HOSTNAME"):
        value = os.environ.get(key)
        if value:
            return value
    try:
        return socket.gethostname() or "cihaz"
    except OSError:  # pragma: no cover
        return "cihaz"


def local_ip() -> str:
    """Dışa çıkan arayüzün IP adresini bulur.

    UDP soketinde ``connect`` paket göndermez; sadece çekirdeğin yönlendirme
    tablosuna "bu hedefe hangi arayüzden giderim?" diye sorar.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 53))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def local_ips() -> List[str]:
    """Makinenin bilinen tüm IPv4 adresleri."""
    found = {"127.0.0.1"}
    try:
        found.add(local_ip())
    except OSError:  # pragma: no cover
        pass
    try:
        _, _, addrs = socket.gethostbyname_ex(socket.gethostname())
        found.update(addrs)
    except OSError:  # pragma: no cover
        pass
    return sorted(found)


def broadcast_targets(port: int = DEFAULT_UDP_PORT) -> List[Tuple[str, int]]:
    """Yayın paketinin gönderileceği adresler.

    Genel yayın adresinin (255.255.255.255) yanı sıra her yerel adresin
    /24 yayın adresini de deneriz; bazı Windows ve Wi-Fi sürücüleri genel
    yayını arayüzlere dağıtmaz.
    """
    targets = {("255.255.255.255", port)}
    for ip in local_ips():
        if ip.startswith("127."):
            continue
        parts = ip.split(".")
        if len(parts) == 4:
            targets.add((".".join(parts[:3] + ["255"]), port))
    return sorted(targets)


class DiscoveryResponder(threading.Thread):
    """Alıcı tarafında çalışan "burdayım" yanıtlayıcısı."""

    daemon = True

    def __init__(
        self,
        name: str,
        tcp_port: int = DEFAULT_TCP_PORT,
        udp_port: int = DEFAULT_UDP_PORT,
        auth: bool = False,
        encryption: bool = False,
    ) -> None:
        super().__init__(name="hizliaktar-discovery")
        self.device_name = name
        self.tcp_port = tcp_port
        self.udp_port = udp_port
        self.auth = auth
        self.encryption = encryption
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self.error: Optional[str] = None

    def _offer(self) -> bytes:
        return json.dumps(
            {
                "t": _OFFER,
                "id": INSTANCE_ID,
                "name": self.device_name,
                "port": self.tcp_port,
                "platform": platform.system(),
                "version": PROTOCOL_VERSION,
                "auth": self.auth,
                "encryption": self.encryption,
            },
            ensure_ascii=False,
        ).encode("utf-8")

    def run(self) -> None:  # pragma: no cover - ağ bağımlı
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("", self.udp_port))
        except OSError as exc:
            self.error = f"UDP {self.udp_port} portu açılamadı: {exc}"
            sock.close()
            return
        sock.settimeout(0.5)
        self._sock = sock
        try:
            while not self._stop.is_set():
                try:
                    data, addr = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    msg = json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if not isinstance(msg, dict) or msg.get("t") != _DISCOVER:
                    continue
                if msg.get("id") == INSTANCE_ID:
                    continue  # kendi yayınımız
                try:
                    sock.sendto(self._offer(), addr)
                except OSError:
                    continue
        finally:
            self._sock = None
            sock.close()

    def stop(self) -> None:
        self._stop.set()


def discover(timeout: float = 2.0, udp_port: int = DEFAULT_UDP_PORT) -> List[Peer]:
    """Ağdaki alıcıları arar.

    Yayın paketini iki kez (başta ve yarı sürede) gönderir; Wi-Fi'de UDP
    paketleri kaybolabilir, tekrar güvenilirliği belirgin şekilde artırır.
    """
    request = json.dumps({"t": _DISCOVER, "id": INSTANCE_ID, "version": PROTOCOL_VERSION}).encode("utf-8")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.bind(("", 0))
    sock.settimeout(0.3)

    peers: Dict[Tuple[str, int], Peer] = {}
    targets = broadcast_targets(udp_port)
    deadline = time.time() + timeout
    resent = False

    def blast() -> None:
        for target in targets:
            try:
                sock.sendto(request, target)
            except OSError:
                continue

    try:
        blast()
        while time.time() < deadline:
            if not resent and time.time() > deadline - timeout / 2:
                blast()
                resent = True
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:  # pragma: no cover
                break
            try:
                msg = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(msg, dict) or msg.get("t") != _OFFER:
                continue
            if msg.get("id") == INSTANCE_ID:
                continue
            try:
                port = int(msg.get("port", DEFAULT_TCP_PORT))
            except (TypeError, ValueError):
                continue
            peer = Peer(
                name=str(msg.get("name") or addr[0]),
                ip=addr[0],
                port=port,
                platform=str(msg.get("platform") or ""),
                version=int(msg.get("version") or PROTOCOL_VERSION),
                auth=bool(msg.get("auth")),
                encryption=bool(msg.get("encryption")),
            )
            peers[(peer.ip, peer.port)] = peer
    finally:
        sock.close()

    return sorted(peers.values(), key=lambda p: p.name.lower())
