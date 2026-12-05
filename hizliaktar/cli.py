"""
HızlıAktar - Komut satırı arayüzü.

Alt komutlar (Türkçe adların İngilizce eş anlamlıları da çalışır)::

    al / recv          dosya al (sunucu)
    gonder / send      dosya gönder (istemci)
    bul / discover     ağdaki alıcıları listele
    web                telefon/tarayıcı portalı
    arayuz / gui       grafik arayüz
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from . import __version__
from .protocol import DEFAULT_HTTP_PORT, DEFAULT_TCP_PORT, DEFAULT_UDP_PORT
from .transfer import Progress, human_bytes, human_rate, human_time

# ---------------------------------------------------------------------------
# Terminal yardımcıları
# ---------------------------------------------------------------------------

def setup_console() -> None:
    """Çıktıyı UTF-8'e sabitler.

    Windows konsolu öntanımlı olarak cp857/cp1254 kullanır; Türkçe karakterler
    ve ✓ ↻ gibi işaretler bozuk görünür ya da UnicodeEncodeError verir.
    Burada konsol kod sayfası 65001 (UTF-8) yapılır ve akışlar UTF-8 olarak
    yeniden yapılandırılır. ``errors="replace"`` sayesinde desteklenmeyen bir
    karakter programı çökertmez.
    """
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        # Windows 10+ ANSI desteğini açmayı dene
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
            return True
        except Exception:
            return False
    return True


setup_console()
_COLOR = _supports_color()


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def bold(text: str) -> str:
    return _c(text, "1")


def green(text: str) -> str:
    return _c(text, "32")


def red(text: str) -> str:
    return _c(text, "31")


def yellow(text: str) -> str:
    return _c(text, "33")


def cyan(text: str) -> str:
    return _c(text, "36")


def dim(text: str) -> str:
    return _c(text, "2")


def _term_width(default: int = 80) -> int:
    try:
        return shutil.get_terminal_size((default, 24)).columns
    except Exception:  # pragma: no cover
        return default


class ProgressPrinter(threading.Thread):
    """İlerleme çubuğunu ayrı bir iş parçacığında çizer."""

    daemon = True

    def __init__(self, progress: Progress, enabled: bool = True, interval: float = 0.12) -> None:
        super().__init__(name="hizliaktar-progress")
        self.progress = progress
        self.enabled = enabled and sys.stderr.isatty()
        self.interval = interval
        self._stop = threading.Event()

    def _render(self, snap: Dict[str, Any]) -> str:
        width = _term_width()
        ratio = min(max(snap["ratio"], 0.0), 1.0)
        info = (
            f" {ratio * 100:5.1f}%  {human_bytes(snap['done_bytes'])}/{human_bytes(snap['total_bytes'])}"
            f"  {human_rate(snap['rate'])}  kalan {human_time(snap['eta'])}"
            f"  [{snap['done_files']}/{snap['total_files']}]"
        )
        bar_width = max(10, min(32, width - len(info) - 4))
        filled = int(bar_width * ratio)
        bar = "█" * filled + "░" * (bar_width - filled)
        line = f"{bar}{info}"
        return line[: width - 1]

    def run(self) -> None:  # pragma: no cover - görsel
        if not self.enabled:
            return
        while not self._stop.wait(self.interval):
            sys.stderr.write("\r" + self._render(self.progress.snapshot()))
            sys.stderr.flush()

    def stop(self) -> None:
        self._stop.set()
        if self.enabled:  # pragma: no cover
            snap = self.progress.snapshot()
            sys.stderr.write("\r" + self._render(snap) + "\n")
            sys.stderr.flush()

    def log(self, text: str) -> None:
        """İlerleme çubuğunu bozmadan satır yazar."""
        if self.enabled:  # pragma: no cover
            sys.stderr.write("\r" + " " * (_term_width() - 1) + "\r")
        print(text, flush=True)


# ---------------------------------------------------------------------------
# al / recv
# ---------------------------------------------------------------------------

def cmd_receive(args: argparse.Namespace) -> int:
    from .receiver import Receiver

    dest = pathlib.Path(args.dir).expanduser().resolve()
    printer: Optional[ProgressPrinter] = None
    state: Dict[str, Any] = {"printer": None}

    def on_event(kind: str, info: Dict[str, Any]) -> None:
        active = state["printer"]
        say = active.log if active else (lambda text: print(text, flush=True))
        if kind == "listening":
            lock = yellow(f"PIN: {args.pin}") if args.pin else dim("PIN yok (açık ağda önerilmez)")
            print(bold(f"HızlıAktar v{__version__} - alıcı hazır"))
            print(f"  cihaz adı : {cyan(info['name'])}")
            print(f"  klasör    : {info['dest']}")
            print(f"  dinlenen  : TCP {info['port']}  ·  keşif UDP {args.udp_port}")
            print(f"  güvenlik  : {lock}")
            from .discovery import local_ip

            print(f"  adres     : {cyan(local_ip())}:{info['port']}")
            print(dim("  Durdurmak için Ctrl+C"))
        elif kind == "connected":
            say(f"\n→ {bold(info['device'])} bağlandı ({info['ip']})")
        elif kind == "auth-failed":
            say(red(f"✗ {info['device']} ({info['ip']}) yanlış PIN denedi"))
        elif kind == "encrypted":
            say(dim("  bağlantı AES-256-GCM ile şifreli"))
        elif kind == "approved":
            say(
                f"  {info['file_count']} dosya, {human_bytes(info['total_bytes'])} alınıyor → {dest}"
            )
        elif kind == "rejected":
            say(red(f"  reddedildi: {info.get('reason', '')}"))
        elif kind == "file-resume":
            say(dim(f"  ↻ {info['rel']} ({human_bytes(info['offset'])} zaten var, devam ediliyor)"))
        elif kind == "file-skipped":
            say(dim(f"  = {info['rel']} atlandı ({info.get('reason', '')})"))
        elif kind == "file-done":
            say(green(f"  ✓ {info['rel']} ") + dim(f"({human_bytes(info['size'])})"))
        elif kind == "file-failed":
            say(red(f"  ✗ {info['rel']}: {info.get('reason', '')}"))
        elif kind == "session-done":
            say(
                bold("✔ Aktarım tamamlandı: ")
                + f"{info['received']} dosya, {human_bytes(info['done_bytes'])}, "
                + f"{human_time(info['elapsed'])} ({human_rate(info['rate'])})"
            )
            if info["failed"]:
                say(red(f"  {info['failed']} dosya başarısız"))
            say(dim(f"  konum: {info['dest']}"))
        elif kind == "error":
            say(red(f"  hata ({info.get('ip', '?')}): {info.get('message', '')}"))

    def approve(info: Dict[str, Any]) -> tuple[bool, str]:
        if args.yes:
            return True, ""
        names = ", ".join(info["names"][:4])
        if info["file_count"] > 4:
            names += ", ..."
        print()
        print(
            bold(f"{info['device']} ({info['ip']}) dosya göndermek istiyor:")
            + f"\n  {info['file_count']} dosya · {human_bytes(info['total_bytes'])}\n  {names}"
        )
        try:
            answer = input("Kabul ediyor musun? [E/h] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False, "kullanıcı yanıt vermedi"
        if answer in ("", "e", "evet", "y", "yes"):
            return True, ""
        return False, "kullanıcı reddetti"

    receiver = Receiver(
        dest=dest,
        pin=args.pin,
        port=args.port,
        udp_port=args.udp_port,
        name=args.name,
        on_event=on_event,
        approve=approve,
        auto_accept=args.yes,
        overwrite=args.overwrite,
        announce=not args.no_announce,
        once=args.once,
    )
    try:
        receiver.start()
    except OSError as exc:
        print(red(f"Dinleme başlatılamadı: {exc}"), file=sys.stderr)
        print(
            dim(
                f"  {args.port} portu kullanımda olabilir. Başka bir alıcı çalışıyorsa\n"
                f"  onu Ctrl+C ile kapat, ya da farklı bir port seç: --port {args.port + 1}"
            ),
            file=sys.stderr,
        )
        return 2

    printer = ProgressPrinter(Progress(), enabled=not args.no_progress)
    try:
        while receiver.running:
            session = receiver.current
            if session is not None and session.progress.total_bytes > 0:
                snap = session.progress.snapshot()
                if snap["done_bytes"] < snap["total_bytes"]:
                    if state["printer"] is None:
                        printer = ProgressPrinter(session.progress, enabled=not args.no_progress)
                        state["printer"] = printer
                        printer.start()
                elif state["printer"] is not None:
                    state["printer"].stop()
                    state["printer"] = None
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n" + dim("durduruluyor..."))
    finally:
        if state["printer"] is not None:
            state["printer"].stop()
        receiver.stop()
    return 0


# ---------------------------------------------------------------------------
# gonder / send
# ---------------------------------------------------------------------------

def _choose_peer(timeout: float, udp_port: int):
    from .discovery import discover

    print(dim(f"ağ taranıyor ({timeout:.0f} sn)..."))
    peers = discover(timeout=timeout, udp_port=udp_port)
    if not peers:
        print(red("Ağda alıcı bulunamadı."))
        print(dim("Karşı cihazda 'python -m hizliaktar al' çalışıyor mu? Aynı Wi-Fi'de misiniz?"))
        return None
    if len(peers) == 1:
        print(f"Bulundu: {bold(peers[0].label())}")
        return peers[0]
    print(bold("Bulunan cihazlar:"))
    for index, peer in enumerate(peers, start=1):
        print(f"  {index}) {peer.label()}  {dim(peer.platform)}")
    try:
        raw = input("Hangisi? [1] ").strip() or "1"
        return peers[int(raw) - 1]
    except (ValueError, IndexError, EOFError, KeyboardInterrupt):
        print(red("geçersiz seçim"))
        return None


def cmd_send(args: argparse.Namespace) -> int:
    from .sender import Sender

    host, port = args.host, args.port
    if not host:
        peer = _choose_peer(args.discover_timeout, args.udp_port)
        if peer is None:
            return 2
        host, port = peer.ip, peer.port

    progress = Progress()
    printer = ProgressPrinter(progress, enabled=not args.no_progress)
    state: Dict[str, Any] = {"started": False}

    def on_event(kind: str, info: Dict[str, Any]) -> None:
        say = printer.log if state["started"] else (lambda text: print(text, flush=True))
        if kind == "start":
            print(
                bold(f"{info['file_count']} dosya")
                + f" · {human_bytes(info['total_bytes'])} → {cyan(f'{host}:{port}')}"
            )
        elif kind == "connected":
            if info["stream"] == 0:
                extra = dim(" · şifreli") if info.get("encrypted") else ""
                say(f"bağlandı: {bold(info['device'])}{extra}")
        elif kind == "hashing":
            say(dim(f"  özet hesaplanıyor: {info['rel']}"))
        elif kind == "file-resume":
            say(dim(f"  ↻ {info['rel']} {human_bytes(info['offset'])} konumundan devam"))
        elif kind == "file-skipped":
            say(dim(f"  = {info['rel']} karşı tarafta zaten var"))
        elif kind == "file-done":
            say(green(f"  ✓ {info['rel']}"))
        elif kind == "file-failed":
            say(red(f"  ✗ {info['rel']}: {info.get('reason', '')}"))
        elif kind == "retry":
            say(yellow(f"  tekrar deneniyor: {info.get('message', '')}"))
        elif kind == "error":
            say(red(f"  hata: {info.get('message', '')}"))

    sender = Sender(
        host,
        port=port,
        pin=args.pin,
        encrypt=args.encrypt,
        streams=args.streams,
        name=args.name,
        on_event=on_event,
    )
    progress = sender.progress
    try:
        printer.progress = sender.progress
        state["started"] = True
        printer.start()
        result = sender.send(args.paths)
    except KeyboardInterrupt:
        printer.stop()
        print("\n" + yellow("iptal edildi. Aktarım kaldığı yerden devam edebilir."))
        return 130
    except FileNotFoundError as exc:
        printer.stop()
        print(red(f"Dosya bulunamadı: {exc}"), file=sys.stderr)
        return 2
    except Exception as exc:
        printer.stop()
        print(red(f"Aktarım başarısız: {exc}"), file=sys.stderr)
        return 1
    printer.stop()

    print(bold("✔ " + result.summary()))
    if result.dest:
        print(dim(f"  hedef klasör: {result.dest}"))
    if result.failed:
        for rel in result.failed:
            print(red(f"  başarısız: {rel}"))
        return 1
    return 0


# ---------------------------------------------------------------------------
# bul / discover
# ---------------------------------------------------------------------------

def cmd_discover(args: argparse.Namespace) -> int:
    from .discovery import discover, local_ip

    print(dim(f"bu cihaz: {local_ip()} · {args.timeout:.0f} saniye taranıyor..."))
    peers = discover(timeout=args.timeout, udp_port=args.udp_port)
    if not peers:
        print(red("Alıcı bulunamadı."))
        return 1
    print(bold(f"{len(peers)} cihaz bulundu:"))
    for peer in peers:
        flags: List[str] = []
        if peer.auth:
            flags.append("PIN gerekli")
        if peer.encryption:
            flags.append("şifreleme var")
        suffix = dim("  [" + ", ".join(flags) + "]") if flags else ""
        print(f"  {cyan(peer.name):<28} {peer.ip}:{peer.port}  {dim(peer.platform)}{suffix}")
    return 0


# ---------------------------------------------------------------------------
# web
# ---------------------------------------------------------------------------

def cmd_web(args: argparse.Namespace) -> int:
    from .webportal import generate_token, run_portal

    token = None
    if not args.open:
        token = args.key or generate_token()

    return run_portal(
        directory=args.dir,
        port=args.port,
        pin=args.pin,
        allow_upload=not args.read_only,
        bind=args.bind,
        token=token,
        show_qr=not args.no_qr,
    )


def cmd_phone(args: argparse.Namespace) -> int:
    """Tek komut: telefondan dosya göndermek için QR'lı portal."""
    from .webportal import generate_token, run_portal

    # Başlık satırı yazdırılmaz: portal açılamazsa (ör. port dolu) yanıltıcı
    # olur. run_portal, başarıyla açıldığında zaten yönlendirici bir çıktı verir.
    return run_portal(
        directory=args.dir,
        port=args.port,
        pin=None,
        allow_upload=True,
        bind="0.0.0.0",
        token=None if args.open else generate_token(),
        show_qr=True,
    )


# ---------------------------------------------------------------------------
# arayuz / gui
# ---------------------------------------------------------------------------

def cmd_gui(args: argparse.Namespace) -> int:
    try:
        from .gui import run_gui
    except ImportError as exc:  # pragma: no cover
        print(red(f"Grafik arayüz açılamadı (tkinter kurulu değil mi?): {exc}"), file=sys.stderr)
        return 2
    return run_gui(dest=args.dir, pin=args.pin, port=args.port)


# ---------------------------------------------------------------------------
# Argüman ayrıştırıcı
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hizliaktar",
        description="HızlıAktar - aynı Wi-Fi ağındaki cihazlar arasında hızlı ve güvenilir dosya aktarımı.",
        epilog=(
            "Örnekler:\n"
            "  python -m hizliaktar telefon            telefondan göndermek için QR'lı portal\n"
            "  python -m hizliaktar al                 bilgisayarda dosya almaya başla\n"
            "  python -m hizliaktar gonder video.mp4   ağdaki alıcıya gönder\n"
            "  python -m hizliaktar arayuz             grafik arayüz"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"HızlıAktar {__version__}")
    subs = parser.add_subparsers(dest="command", metavar="komut")

    # --- al ---
    recv = subs.add_parser("al", aliases=["recv", "receive"], help="dosya al (alıcıyı başlat)")
    recv.add_argument("-d", "--dir", default="alinanlar", help="dosyaların kaydedileceği klasör (öntanımlı: alinanlar)")
    recv.add_argument("--pin", help="bağlanmak için gereken PIN / parola")
    recv.add_argument("--port", type=int, default=DEFAULT_TCP_PORT, help=f"TCP portu (öntanımlı {DEFAULT_TCP_PORT})")
    recv.add_argument("--udp-port", type=int, default=DEFAULT_UDP_PORT, help="keşif için UDP portu")
    recv.add_argument("--name", help="ağda görünecek cihaz adı")
    recv.add_argument("-y", "--yes", action="store_true", help="gelen dosyaları sormadan kabul et")
    recv.add_argument("--overwrite", action="store_true", help="aynı adlı dosyaların üzerine yaz")
    recv.add_argument("--once", action="store_true", help="tek aktarımdan sonra kapan")
    recv.add_argument("--no-announce", action="store_true", help="ağda kendini duyurma (IP ile bağlanılır)")
    recv.add_argument("--no-progress", action="store_true", help="ilerleme çubuğunu gösterme")
    recv.set_defaults(func=cmd_receive)

    # --- gonder ---
    send = subs.add_parser("gonder", aliases=["send"], help="dosya/klasör gönder")
    send.add_argument("paths", nargs="+", metavar="YOL", help="gönderilecek dosya veya klasörler")
    send.add_argument("-t", "--host", "--hedef", dest="host", help="alıcının IP adresi (boşsa ağda aranır)")
    send.add_argument("--port", type=int, default=DEFAULT_TCP_PORT, help="alıcının TCP portu")
    send.add_argument("--udp-port", type=int, default=DEFAULT_UDP_PORT, help="keşif için UDP portu")
    send.add_argument("--pin", help="alıcının PIN'i")
    send.add_argument("-s", "--streams", "--akis", dest="streams", type=int, default=1,
                      help="paralel akış sayısı (çok dosyada hızlandırır, öntanımlı 1)")
    send.add_argument("-e", "--encrypt", "--sifrele", dest="encrypt", action="store_true",
                      help="AES-256-GCM ile şifrele (PIN ve 'cryptography' paketi gerekir)")
    send.add_argument("--name", help="karşı tarafta görünecek cihaz adı")
    send.add_argument("--discover-timeout", type=float, default=2.5, help="ağ tarama süresi (saniye)")
    send.add_argument("--no-progress", action="store_true", help="ilerleme çubuğunu gösterme")
    send.set_defaults(func=cmd_send)

    # --- bul ---
    find = subs.add_parser("bul", aliases=["discover", "ls"], help="ağdaki alıcıları listele")
    find.add_argument("--timeout", type=float, default=2.5, help="tarama süresi (saniye)")
    find.add_argument("--udp-port", type=int, default=DEFAULT_UDP_PORT, help="keşif için UDP portu")
    find.set_defaults(func=cmd_discover)

    # --- telefon (en kısa yol) ---
    phone = subs.add_parser(
        "telefon",
        aliases=["phone"],
        help="telefondan dosya göndermek için QR'lı portal aç (en kolay yol)",
    )
    phone.add_argument("-d", "--dir", default="alinanlar", help="dosyaların kaydedileceği klasör")
    phone.add_argument("--port", type=int, default=DEFAULT_HTTP_PORT, help="HTTP portu")
    phone.add_argument("--open", "--acik", dest="open", action="store_true",
                       help="erişim anahtarı kullanma (ağdaki herkes erişebilir)")
    phone.set_defaults(func=cmd_phone)

    # --- web (ayrıntılı) ---
    web = subs.add_parser("web", help="telefon/tarayıcı portalı (ayrıntılı seçenekler)")
    web.add_argument("-d", "--dir", default=".", help="paylaşılacak klasör")
    web.add_argument("--port", type=int, default=DEFAULT_HTTP_PORT, help=f"HTTP portu (öntanımlı {DEFAULT_HTTP_PORT})")
    web.add_argument("--pin", help="tarayıcıda sorulacak parola (kullanıcı adı: hizliaktar)")
    web.add_argument("--key", "--anahtar", dest="key", help="erişim anahtarını kendin belirle")
    web.add_argument("--open", "--acik", dest="open", action="store_true",
                     help="erişim anahtarı kullanma (ağdaki herkes erişebilir)")
    web.add_argument("--no-qr", action="store_true", help="QR kodu gösterme")
    web.add_argument("--read-only", action="store_true", help="göndermeyi kapat, sadece indirme")
    web.add_argument("--bind", default="0.0.0.0", help="dinlenecek adres")
    web.set_defaults(func=cmd_web)

    # --- arayuz ---
    gui = subs.add_parser("arayuz", aliases=["gui"], help="grafik arayüzü aç")
    gui.add_argument("-d", "--dir", default="alinanlar", help="alınan dosyaların klasörü")
    gui.add_argument("--pin", help="başlangıç PIN'i")
    gui.add_argument("--port", type=int, default=DEFAULT_TCP_PORT, help="TCP portu")
    gui.set_defaults(func=cmd_gui)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        print()
        print(dim("İpucu: grafik arayüz için  python -m hizliaktar arayuz"))
        return 0
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:  # pragma: no cover
        print()
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
