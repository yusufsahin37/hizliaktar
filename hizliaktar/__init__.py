"""
HızlıAktar - Kablosuz, hızlı ve güvenilir dosya aktarıcısı.

Aynı Wi-Fi ağındaki iki cihaz arasında, internete çıkmadan ve buluta dosya
yüklemeden aktarım yapar.

Hızlı ..... ham TCP + 1 MiB parçalar + isteğe bağlı paralel akışlar
Güvenilir . her dosya için SHA-256 doğrulama, blok bazlı kaldığı yerden devam,
            doğrulanana kadar .hzpart olarak yazma
Güvenli ... PIN ile karşılıklı HMAC doğrulama, isteğe bağlı AES-256-GCM
Kablosuz .. UDP yayınıyla otomatik cihaz keşfi, telefon için tarayıcı portalı

Kısa kullanım::

    python -m hizliaktar al                  # alıcıyı başlat
    python -m hizliaktar gonder video.mp4    # ağdaki alıcıya gönder
    python -m hizliaktar arayuz              # grafik arayüz
    python -m hizliaktar web                 # telefon/tarayıcı portalı
"""

from .protocol import (
    DEFAULT_HTTP_PORT,
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
    PROTOCOL_VERSION,
)

__version__ = "1.0.0"
__all__ = [
    "__version__",
    "PROTOCOL_VERSION",
    "DEFAULT_TCP_PORT",
    "DEFAULT_UDP_PORT",
    "DEFAULT_HTTP_PORT",
    "Receiver",
    "Sender",
    "send_files",
    "discover",
    "Peer",
]


def __getattr__(name: str):
    """Ağır modülleri yalnızca gerektiğinde içe aktar (hızlı başlangıç)."""
    if name in ("Receiver",):
        from .receiver import Receiver

        return Receiver
    if name in ("Sender", "send_files"):
        from . import sender

        return getattr(sender, name)
    if name in ("discover", "Peer"):
        from . import discovery

        return getattr(discovery, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
