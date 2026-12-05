"""
HızlıAktar - Grafik arayüz (tkinter, ek paket gerektirmez).

Önemli tasarım kuralı: **tkinter tek iş parçacıklıdır.** Ağ işleri (tarama,
gönderme, alma) arayüzü kilitlememek için ayrı iş parçacıklarında çalışır ve
sonuçları bir ``queue.Queue`` üzerinden arayüze iletir. Arayüz bu kuyruğu
``after(100, ...)`` ile düzenli olarak boşaltır. Widget'lara yalnızca ana
iş parçacığından dokunulur; bu, tkinter ile yazılan çok iş parçacıklı
programlarda en sık yapılan hatanın önüne geçer.
"""

from __future__ import annotations

import pathlib
import queue
import threading
from typing import Any, Dict, List, Optional

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__, crypto
from .discovery import Peer, default_device_name, discover, local_ip
from .protocol import DEFAULT_HTTP_PORT, DEFAULT_TCP_PORT
from .transfer import human_bytes, human_rate, human_time


class App(ttk.Frame):
    """Ana pencere."""

    def __init__(self, master: tk.Tk, dest: str, pin: Optional[str], port: int) -> None:
        super().__init__(master, padding=12)
        self.master: tk.Tk = master
        self.events: "queue.Queue[tuple[str, Dict[str, Any]]]" = queue.Queue()
        self.peers: List[Peer] = []
        self.paths: List[str] = []
        self.receiver = None
        self.portal = None
        self.portal_thread: Optional[threading.Thread] = None
        self.sender = None
        self._sending = False

        self.var_name = tk.StringVar(value=default_device_name())
        self.var_pin = tk.StringVar(value=pin or "")
        self.var_dest = tk.StringVar(value=str(pathlib.Path(dest).expanduser().resolve()))
        self.var_port = tk.IntVar(value=port)
        self.var_host = tk.StringVar()
        self.var_streams = tk.IntVar(value=1)
        self.var_encrypt = tk.BooleanVar(value=False)
        self.var_auto = tk.BooleanVar(value=True)
        self.var_overwrite = tk.BooleanVar(value=False)
        self.var_status = tk.StringVar(value="hazır")
        self.var_detail = tk.StringVar(value="")

        self.pack(fill="both", expand=True)
        self._build()
        self.after(100, self._pump)

    # ------------------------------------------------------------------
    # Arayüz kurulumu
    # ------------------------------------------------------------------

    def _build(self) -> None:
        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 10))
        ttk.Label(top, text="HızlıAktar", font=("Segoe UI", 15, "bold")).pack(side="left")
        ttk.Label(top, text=f"v{__version__} · {local_ip()}", foreground="#777").pack(side="left", padx=8)

        ident = ttk.Frame(self)
        ident.pack(fill="x", pady=(0, 10))
        ttk.Label(ident, text="Cihaz adı:").grid(row=0, column=0, sticky="w")
        ttk.Entry(ident, textvariable=self.var_name, width=22).grid(row=0, column=1, padx=(4, 16))
        ttk.Label(ident, text="PIN:").grid(row=0, column=2, sticky="w")
        ttk.Entry(ident, textvariable=self.var_pin, width=10).grid(row=0, column=3, padx=4)
        ttk.Button(ident, text="Üret", width=6, command=self._gen_pin).grid(row=0, column=4)
        ttk.Label(ident, text="(boşsa doğrulama yok)", foreground="#777").grid(row=0, column=5, padx=8)

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True)
        self._build_send_tab(notebook)
        self._build_recv_tab(notebook)
        self._build_web_tab(notebook)

        status = ttk.Frame(self)
        status.pack(fill="x", pady=(10, 0))
        self.progress = ttk.Progressbar(status, mode="determinate", maximum=1000)
        self.progress.pack(fill="x")
        ttk.Label(status, textvariable=self.var_status).pack(side="left", pady=(4, 0))
        ttk.Label(status, textvariable=self.var_detail, foreground="#777").pack(side="right", pady=(4, 0))

    def _build_send_tab(self, notebook: ttk.Notebook) -> None:
        tab = ttk.Frame(notebook, padding=10)
        notebook.add(tab, text="  Gönder  ")

        target = ttk.LabelFrame(tab, text="Hedef cihaz", padding=8)
        target.pack(fill="x")
        self.peer_list = tk.Listbox(target, height=4, exportselection=False)
        self.peer_list.pack(fill="x", side="top")
        row = ttk.Frame(target)
        row.pack(fill="x", pady=(6, 0))
        ttk.Button(row, text="Ağı tara", command=self._scan).pack(side="left")
        ttk.Label(row, text="veya IP:").pack(side="left", padx=(12, 4))
        ttk.Entry(row, textvariable=self.var_host, width=18).pack(side="left")

        files = ttk.LabelFrame(tab, text="Gönderilecekler", padding=8)
        files.pack(fill="both", expand=True, pady=(10, 0))
        self.file_list = tk.Listbox(files, height=7, selectmode="extended")
        self.file_list.pack(fill="both", expand=True)
        row2 = ttk.Frame(files)
        row2.pack(fill="x", pady=(6, 0))
        ttk.Button(row2, text="Dosya ekle", command=self._add_files).pack(side="left")
        ttk.Button(row2, text="Klasör ekle", command=self._add_folder).pack(side="left", padx=6)
        ttk.Button(row2, text="Seçileni çıkar", command=self._remove_selected).pack(side="left")
        ttk.Button(row2, text="Temizle", command=self._clear_files).pack(side="left", padx=6)

        opts = ttk.Frame(tab)
        opts.pack(fill="x", pady=(10, 0))
        ttk.Label(opts, text="Paralel akış:").pack(side="left")
        ttk.Spinbox(opts, from_=1, to=8, width=4, textvariable=self.var_streams).pack(side="left", padx=4)
        chk = ttk.Checkbutton(opts, text="AES-256-GCM şifreleme", variable=self.var_encrypt)
        chk.pack(side="left", padx=12)
        if not crypto.AES_AVAILABLE:
            chk.state(["disabled"])
            ttk.Label(opts, text="('cryptography' kurulu değil)", foreground="#777").pack(side="left")
        self.send_button = ttk.Button(opts, text="Gönder", command=self._send)
        self.send_button.pack(side="right")

    def _build_recv_tab(self, notebook: ttk.Notebook) -> None:
        tab = ttk.Frame(notebook, padding=10)
        notebook.add(tab, text="  Al  ")

        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Label(row, text="Kayıt klasörü:").pack(side="left")
        ttk.Entry(row, textvariable=self.var_dest).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Seç", command=self._pick_dest).pack(side="left")

        row2 = ttk.Frame(tab)
        row2.pack(fill="x", pady=(8, 0))
        ttk.Label(row2, text="Port:").pack(side="left")
        ttk.Entry(row2, textvariable=self.var_port, width=8).pack(side="left", padx=4)
        ttk.Checkbutton(row2, text="Gelenleri sormadan kabul et", variable=self.var_auto).pack(side="left", padx=12)
        ttk.Checkbutton(row2, text="Üzerine yaz", variable=self.var_overwrite).pack(side="left")
        self.recv_button = ttk.Button(row2, text="Dinlemeyi başlat", command=self._toggle_receiver)
        self.recv_button.pack(side="right")

        self.log = tk.Text(tab, height=12, wrap="word", state="disabled",
                           background="#101317", foreground="#dfe3ea", insertbackground="#dfe3ea")
        self.log.pack(fill="both", expand=True, pady=(10, 0))
        for tag, color in (("ok", "#49d995"), ("err", "#ff6b6b"), ("dim", "#8b93a1"), ("hi", "#7ab8ff")):
            self.log.tag_configure(tag, foreground=color)

    def _build_web_tab(self, notebook: ttk.Notebook) -> None:
        tab = ttk.Frame(notebook, padding=10)
        notebook.add(tab, text="  Telefon  ")
        ttk.Label(
            tab,
            text=(
                "Telefona uygulama kurmadan dosya göndermek için portalı başlat,\n"
                "sonra telefonun kamerasıyla çıkan QR kodu okut. Aynı Wi-Fi ağında olmanız yeterli."
            ),
            justify="left",
        ).pack(anchor="w")

        self.var_web_dir = tk.StringVar(value=self.var_dest.get())
        self.var_web_port = tk.IntVar(value=DEFAULT_HTTP_PORT)
        self.var_web_url = tk.StringVar(value="—")

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(10, 0))
        ttk.Label(row, text="Klasör:").pack(side="left")
        ttk.Entry(row, textvariable=self.var_web_dir).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Seç", command=self._pick_web_dir).pack(side="left")

        row2 = ttk.Frame(tab)
        row2.pack(fill="x", pady=(8, 0))
        ttk.Label(row2, text="Port:").pack(side="left")
        ttk.Entry(row2, textvariable=self.var_web_port, width=8).pack(side="left", padx=4)
        self.web_button = ttk.Button(row2, text="Portalı başlat", command=self._toggle_portal)
        self.web_button.pack(side="right")

        url = ttk.Frame(tab)
        url.pack(fill="x", pady=(14, 0))
        ttk.Label(url, text="Adres:").pack(side="left")
        entry = ttk.Entry(url, textvariable=self.var_web_url, state="readonly")
        entry.pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(url, text="Kopyala", command=self._copy_url).pack(side="left")

        # QR kod alanı: portal başlatılınca doldurulur
        self.qr_canvas = tk.Canvas(tab, width=240, height=240, highlightthickness=0,
                                   background="#ffffff")
        self.qr_canvas.pack(pady=(16, 0))
        self.qr_hint = ttk.Label(tab, text="", foreground="#777")
        self.qr_hint.pack(pady=(6, 0))

    def _draw_qr(self, url: str) -> None:
        """QR kodu doğrudan Canvas'a çizer (ek görüntü kütüphanesi gerekmez)."""
        from . import qr as qrmod

        canvas = self.qr_canvas
        canvas.delete("all")
        if not url:
            canvas.configure(width=240, height=240)
            return
        matrix = qrmod.make_matrix(url, "M")
        size = len(matrix)
        quiet = 2
        scale = max(3, min(8, 240 // (size + 2 * quiet)))
        total = (size + 2 * quiet) * scale
        canvas.configure(width=total, height=total)
        canvas.create_rectangle(0, 0, total, total, fill="#ffffff", outline="")
        for row in range(size):
            # Aynı satırdaki komşu koyu modülleri tek dikdörtgende birleştir
            col = 0
            while col < size:
                if not matrix[row][col]:
                    col += 1
                    continue
                start = col
                while col < size and matrix[row][col]:
                    col += 1
                x0 = (start + quiet) * scale
                x1 = (col + quiet) * scale
                y0 = (row + quiet) * scale
                canvas.create_rectangle(x0, y0, x1, y0 + scale, fill="#000000", outline="")

    # ------------------------------------------------------------------
    # Küçük yardımcılar
    # ------------------------------------------------------------------

    def _gen_pin(self) -> None:
        self.var_pin.set(crypto.generate_pin())

    def _say(self, text: str, tag: str = "") -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n", tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _copy_url(self) -> None:
        self.master.clipboard_clear()
        self.master.clipboard_append(self.var_web_url.get())
        self.var_status.set("adres kopyalandı")

    def _pick_dest(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.var_dest.get())
        if chosen:
            self.var_dest.set(chosen)

    def _pick_web_dir(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.var_web_dir.get())
        if chosen:
            self.var_web_dir.set(chosen)

    def _add_files(self) -> None:
        for path in filedialog.askopenfilenames(title="Gönderilecek dosyalar"):
            if path not in self.paths:
                self.paths.append(path)
                self.file_list.insert("end", path)

    def _add_folder(self) -> None:
        path = filedialog.askdirectory(title="Gönderilecek klasör")
        if path and path not in self.paths:
            self.paths.append(path)
            self.file_list.insert("end", path + "  (klasör)")

    def _remove_selected(self) -> None:
        for index in sorted(self.file_list.curselection(), reverse=True):
            self.file_list.delete(index)
            del self.paths[index]

    def _clear_files(self) -> None:
        self.file_list.delete(0, "end")
        self.paths.clear()

    # ------------------------------------------------------------------
    # Ağ taraması
    # ------------------------------------------------------------------

    def _scan(self) -> None:
        self.var_status.set("ağ taranıyor...")
        self.peer_list.delete(0, "end")

        def work() -> None:
            try:
                found = discover(timeout=2.5)
            except OSError as exc:
                self.events.put(("scan-error", {"message": str(exc)}))
                return
            self.events.put(("scan", {"peers": found}))

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------
    # Gönderme
    # ------------------------------------------------------------------

    def _selected_peer(self) -> Optional[Peer]:
        selection = self.peer_list.curselection()
        if selection and selection[0] < len(self.peers):
            return self.peers[selection[0]]
        return None

    def _send(self) -> None:
        if self._sending:
            return
        if not self.paths:
            messagebox.showwarning("HızlıAktar", "Önce gönderilecek dosya veya klasör ekle.")
            return
        peer = self._selected_peer()
        host = self.var_host.get().strip()
        if peer is not None and not host:
            host, port = peer.ip, peer.port
        elif host:
            port = DEFAULT_TCP_PORT
            if ":" in host:
                host, _, raw = host.partition(":")
                try:
                    port = int(raw)
                except ValueError:
                    port = DEFAULT_TCP_PORT
        else:
            messagebox.showwarning("HızlıAktar", "Listeden bir cihaz seç veya IP adresi yaz.")
            return

        from .sender import Sender

        sender = Sender(
            host,
            port=port,
            pin=self.var_pin.get().strip() or None,
            encrypt=bool(self.var_encrypt.get()),
            streams=int(self.var_streams.get()),
            name=self.var_name.get().strip() or None,
            on_event=lambda kind, info: self.events.put((f"s:{kind}", info)),
        )
        self.sender = sender
        self._sending = True
        self.send_button.state(["disabled"])
        self.var_status.set(f"gönderiliyor → {host}:{port}")
        paths = list(self.paths)

        def work() -> None:
            try:
                result = sender.send(paths)
            except Exception as exc:
                self.events.put(("s:fatal", {"message": str(exc)}))
                return
            self.events.put(("s:finished", {"result": result}))

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------
    # Alma
    # ------------------------------------------------------------------

    def _toggle_receiver(self) -> None:
        if self.receiver is not None:
            self.receiver.stop()
            self.receiver = None
            self.recv_button.configure(text="Dinlemeyi başlat")
            self.var_status.set("dinleme durduruldu")
            return

        from .receiver import Receiver

        receiver = Receiver(
            dest=self.var_dest.get(),
            pin=self.var_pin.get().strip() or None,
            port=int(self.var_port.get()),
            name=self.var_name.get().strip() or None,
            on_event=lambda kind, info: self.events.put((f"r:{kind}", info)),
            approve=self._approve_blocking,
            auto_accept=bool(self.var_auto.get()),
            overwrite=bool(self.var_overwrite.get()),
        )
        try:
            port = receiver.start()
        except OSError as exc:
            messagebox.showerror("HızlıAktar", f"Dinleme başlatılamadı:\n{exc}")
            return
        self.receiver = receiver
        self.recv_button.configure(text="Dinlemeyi durdur")
        self.var_status.set(f"dinleniyor: {local_ip()}:{port}")

    def _approve_blocking(self, info: Dict[str, Any]) -> tuple[bool, str]:
        """Ağ iş parçacığından çağrılır; soruyu ana iş parçacığına taşır."""
        if self.var_auto.get():
            return True, ""
        answer: "queue.Queue[bool]" = queue.Queue(maxsize=1)

        def ask() -> None:
            names = "\n".join(info["names"][:8])
            if info["file_count"] > 8:
                names += "\n..."
            answer.put(
                bool(
                    messagebox.askyesno(
                        "Dosya geliyor",
                        f"{info['device']} ({info['ip']}) gönderiyor:\n\n"
                        f"{info['file_count']} dosya · {human_bytes(info['total_bytes'])}\n\n{names}\n\nKabul edilsin mi?",
                    )
                )
            )

        self.master.after(0, ask)
        try:
            accepted = answer.get(timeout=120)
        except queue.Empty:
            return False, "kullanıcı yanıt vermedi"
        return accepted, "" if accepted else "kullanıcı reddetti"

    # ------------------------------------------------------------------
    # Web portalı
    # ------------------------------------------------------------------

    def _toggle_portal(self) -> None:
        if self.portal is not None:
            self.portal.shutdown()
            self.portal.server_close()
            self.portal = None
            self.web_button.configure(text="Portalı başlat")
            self.var_web_url.set("—")
            self.qr_hint.configure(text="")
            self._draw_qr("")
            return

        from .webportal import create_portal, generate_token, portal_url

        try:
            server = create_portal(
                directory=self.var_web_dir.get(),
                port=int(self.var_web_port.get()),
                pin=self.var_pin.get().strip() or None,
                allow_upload=True,
                token=generate_token(),
            )
        except OSError as exc:
            messagebox.showerror("HızlıAktar", f"Portal açılamadı:\n{exc}")
            return
        server.quiet = True
        self.portal = server
        self.portal_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.3}, daemon=True)
        self.portal_thread.start()
        self.web_button.configure(text="Portalı durdur")
        url = portal_url(server)
        self.var_web_url.set(url)
        self._draw_qr(url)
        self.qr_hint.configure(text="Telefonun kamerasını QR koda tut, çıkan bağlantıyı aç")
        self.var_status.set("telefon portalı açık")

    # ------------------------------------------------------------------
    # Olay kuyruğu (ana iş parçacığı)
    # ------------------------------------------------------------------

    def _pump(self) -> None:
        try:
            while True:
                kind, info = self.events.get_nowait()
                self._handle(kind, info)
        except queue.Empty:
            pass
        self._refresh_progress()
        self.after(100, self._pump)

    def _refresh_progress(self) -> None:
        source = None
        if self._sending and self.sender is not None:
            source = self.sender.progress
        elif self.receiver is not None and self.receiver.current is not None:
            source = self.receiver.current.progress
        if source is None or source.total_bytes <= 0:
            return
        snap = source.snapshot()
        self.progress.configure(value=min(1000, int(snap["ratio"] * 1000)))
        self.var_detail.set(
            f"{human_bytes(snap['done_bytes'])}/{human_bytes(snap['total_bytes'])} · "
            f"{human_rate(snap['rate'])} · kalan {human_time(snap['eta'])} · "
            f"{snap['done_files']}/{snap['total_files']} dosya"
        )

    def _handle(self, kind: str, info: Dict[str, Any]) -> None:
        if kind == "scan":
            self.peers = info["peers"]
            self.peer_list.delete(0, "end")
            for peer in self.peers:
                self.peer_list.insert("end", peer.label())
            if self.peers:
                self.peer_list.selection_set(0)
                self.var_status.set(f"{len(self.peers)} cihaz bulundu")
            else:
                self.var_status.set("cihaz bulunamadı - karşı tarafta 'Al' açık mı?")
            return
        if kind == "scan-error":
            self.var_status.set(f"tarama hatası: {info['message']}")
            return

        # --- gönderme olayları ---
        if kind.startswith("s:"):
            event = kind[2:]
            if event == "start":
                self._say(f"→ {info['file_count']} dosya · {human_bytes(info['total_bytes'])} gönderiliyor", "hi")
            elif event == "connected" and info.get("stream") == 0:
                extra = " (şifreli)" if info.get("encrypted") else ""
                self._say(f"  bağlandı: {info['device']}{extra}", "dim")
            elif event == "file-done":
                self._say(f"  ✓ {info['rel']}", "ok")
            elif event == "file-skipped":
                self._say(f"  = {info['rel']} (karşı tarafta var)", "dim")
            elif event == "file-resume":
                self._say(f"  ↻ {info['rel']} {human_bytes(info['offset'])} konumundan devam", "dim")
            elif event == "file-failed":
                self._say(f"  ✗ {info['rel']}: {info.get('reason', '')}", "err")
            elif event == "fatal":
                self._finish_send()
                self._say(f"✗ gönderim başarısız: {info['message']}", "err")
                self.var_status.set("gönderim başarısız")
                messagebox.showerror("HızlıAktar", info["message"])
            elif event == "finished":
                self._finish_send()
                result = info["result"]
                self._say("✔ " + result.summary(), "ok" if result.ok else "err")
                self.var_status.set("gönderim tamamlandı" if result.ok else "bazı dosyalar gönderilemedi")
            return

        # --- alma olayları ---
        if kind.startswith("r:"):
            event = kind[2:]
            if event == "listening":
                self._say(f"dinleniyor: {local_ip()}:{info['port']} → {info['dest']}", "hi")
            elif event == "connected":
                self._say(f"→ {info['device']} ({info['ip']}) bağlandı", "hi")
            elif event == "encrypted":
                self._say("  bağlantı şifreli (AES-256-GCM)", "dim")
            elif event == "auth-failed":
                self._say(f"  ✗ {info['device']} yanlış PIN denedi", "err")
            elif event == "approved":
                self._say(f"  {info['file_count']} dosya · {human_bytes(info['total_bytes'])} alınıyor", "dim")
            elif event == "rejected":
                self._say(f"  reddedildi: {info.get('reason', '')}", "err")
            elif event == "file-done":
                self._say(f"  ✓ {info['rel']} ({human_bytes(info['size'])})", "ok")
            elif event == "file-skipped":
                self._say(f"  = {info['rel']} atlandı ({info.get('reason', '')})", "dim")
            elif event == "file-resume":
                self._say(f"  ↻ {info['rel']} {human_bytes(info['offset'])} konumundan devam", "dim")
            elif event == "file-failed":
                self._say(f"  ✗ {info['rel']}: {info.get('reason', '')}", "err")
            elif event == "session-done":
                self._say(
                    f"✔ {info['received']} dosya alındı · {human_bytes(info['done_bytes'])} · "
                    f"{human_time(info['elapsed'])} ({human_rate(info['rate'])})",
                    "ok",
                )
                self.var_status.set("aktarım tamamlandı")
            elif event == "error":
                self._say(f"  hata: {info.get('message', '')}", "err")
            return

    def _finish_send(self) -> None:
        self._sending = False
        self.send_button.state(["!disabled"])

    # ------------------------------------------------------------------

    def on_close(self) -> None:
        if self._sending and not messagebox.askokcancel("HızlıAktar", "Aktarım sürüyor. Çıkılsın mı?"):
            return
        if self.receiver is not None:
            self.receiver.stop()
        if self.portal is not None:
            self.portal.shutdown()
            self.portal.server_close()
        self.master.destroy()


def run_gui(dest: str = "alinanlar", pin: Optional[str] = None, port: int = DEFAULT_TCP_PORT) -> int:
    """Grafik arayüzü açar."""
    root = tk.Tk()
    root.title(f"HızlıAktar {__version__}")
    root.minsize(760, 620)
    try:
        ttk.Style().theme_use("vista" if root.tk.call("tk", "windowingsystem") == "win32" else "clam")
    except tk.TclError:  # pragma: no cover
        pass
    app = App(root, dest=dest, pin=pin, port=port)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(run_gui())
