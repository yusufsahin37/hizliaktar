"""
HızlıAktar - Telefon / tarayıcı portalı.

Telefona uygulama kurmak istemeyen kullanıcılar için: bilgisayarda bu portal
açılır, telefonun tarayıcısına ``http://<ip>:50507`` yazılır. Tarayıcıdan
dosya indirilebilir ve dosya yüklenebilir.

Tasarım kararları:

- **Yükleme ``PUT /yukle/<ad>`` ile yapılır, multipart ile değil.** Tarayıcı
  tarafındaki JavaScript dosyayı doğrudan gövdede gönderir. Böylece sunucuda
  multipart ayrıştırmaya gerek kalmaz (daha az kod, daha az hata), dosya
  belleğe değil doğrudan diske akıtılır ve yüzde göstergesi gerçek olur.
  ``curl -T dosya http://ip:50507/yukle/dosya`` da aynı yolu kullanır.
- **İndirmede Range desteği var**, böylece telefon yarıda kalan indirmeyi
  sürdürebilir ve video dosyaları tarayıcıda ileri sarılabilir.
- **PIN verilirse HTTP Basic Auth** devreye girer (kullanıcı adı: hizliaktar).
"""

from __future__ import annotations

import base64
import hmac
import html
import http.server
import json
import mimetypes
import os
import pathlib
import socket
import socketserver
import sys
import threading
import urllib.parse
from typing import List, Optional, Tuple

from .protocol import CHUNK_SIZE, DEFAULT_HTTP_PORT
from .transfer import PART_SUFFIX, human_bytes, sanitize_rel

_PAGE = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HızlıAktar</title>
<style>
  :root { color-scheme: light dark; --bg:#0f1115; --card:#181b22; --fg:#e8eaf0;
          --muted:#9aa3b2; --accent:#3ddc97; --line:#262b35; }
  @media (prefers-color-scheme: light) {
    :root { --bg:#f4f6fa; --card:#ffffff; --fg:#161922; --muted:#5d6676; --accent:#0a8f5d; --line:#e2e6ee; }
  }
  * { box-sizing: border-box; }
  body { margin:0; padding:20px 16px 48px; background:var(--bg); color:var(--fg);
         font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  .wrap { max-width:760px; margin:0 auto; }
  h1 { font-size:22px; margin:0 0 4px; }
  .sub { color:var(--muted); font-size:14px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:14px;
          padding:16px; margin-bottom:18px; }
  h2 { font-size:15px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted);
       margin:0 0 12px; font-weight:600; }
  #drop { border:2px dashed var(--line); border-radius:12px; padding:26px 16px; text-align:center;
          color:var(--muted); transition:.15s; }
  #drop.on { border-color:var(--accent); color:var(--fg); }
  button, label.btn { background:var(--accent); color:#06120c; border:0; border-radius:10px;
          padding:12px 18px; font-size:16px; font-weight:600; cursor:pointer; display:inline-block; }
  input[type=file] { display:none; }
  ul { list-style:none; margin:0; padding:0; }
  li { display:flex; align-items:center; gap:12px; padding:10px 0; border-bottom:1px solid var(--line); }
  li:last-child { border-bottom:0; }
  li .nm { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  li .sz { color:var(--muted); font-size:13px; font-variant-numeric:tabular-nums; }
  a { color:var(--accent); text-decoration:none; }
  .row { margin-top:10px; font-size:14px; }
  .bar { height:6px; background:var(--line); border-radius:4px; overflow:hidden; margin-top:6px; }
  .bar i { display:block; height:100%; width:0; background:var(--accent); transition:width .15s; }
  .ok { color:var(--accent); } .err { color:#ff6b6b; }
  footer { color:var(--muted); font-size:13px; text-align:center; margin-top:24px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>HızlıAktar</h1>
  <div class="sub">__HOST__ · paylaşılan klasör: <code>__DIR__</code></div>

  __UPLOAD__

  <div class="card">
    <h2>İndirilebilir dosyalar (__COUNT__)</h2>
    <ul>__FILES__</ul>
  </div>

  <footer>HızlıAktar · yerel ağ üzerinden çalışır, dosyalar internete çıkmaz</footer>
</div>
<script>
const drop = document.getElementById('drop');
const picker = document.getElementById('picker');
const list = document.getElementById('jobs');

function human(n){ const u=['B','KB','MB','GB','TB']; let i=0;
  while(n>=1024 && i<u.length-1){ n/=1024; i++; }
  return (i?n.toFixed(1):n.toFixed(0))+' '+u[i]; }

function upload(file){
  const row = document.createElement('div');
  row.className = 'row';
  row.innerHTML = '<div><b class="nm"></b> <span class="st"></span></div><div class="bar"><i></i></div>';
  row.querySelector('.nm').textContent = file.name;
  list.appendChild(row);
  const bar = row.querySelector('.bar i'), st = row.querySelector('.st');
  const xhr = new XMLHttpRequest();
  xhr.open('PUT', '/yukle/' + encodeURIComponent(file.name));
  xhr.upload.onprogress = e => {
    if (!e.lengthComputable) return;
    bar.style.width = (e.loaded / e.total * 100) + '%';
    st.textContent = human(e.loaded) + ' / ' + human(e.total);
  };
  xhr.onload = () => {
    if (xhr.status >= 200 && xhr.status < 300) {
      bar.style.width = '100%';
      st.innerHTML = '<span class="ok">✓ yüklendi</span>';
      setTimeout(() => location.reload(), 900);
    } else {
      st.innerHTML = '<span class="err">✗ ' + (xhr.responseText || xhr.status) + '</span>';
    }
  };
  xhr.onerror = () => { st.innerHTML = '<span class="err">✗ bağlantı hatası</span>'; };
  xhr.send(file);
}

if (picker) {
  picker.addEventListener('change', e => { for (const f of e.target.files) upload(f); picker.value=''; });
  ['dragenter','dragover'].forEach(ev => drop.addEventListener(ev, e => {
    e.preventDefault(); drop.classList.add('on'); }));
  ['dragleave','drop'].forEach(ev => drop.addEventListener(ev, e => {
    e.preventDefault(); drop.classList.remove('on'); }));
  drop.addEventListener('drop', e => { for (const f of e.dataTransfer.files) upload(f); });
}
</script>
</body>
</html>
"""

_UPLOAD_BLOCK = """<div class="card">
    <h2>Bilgisayara dosya gönder</h2>
    <div id="drop">
      <p>Dosyaları buraya sürükle veya</p>
      <label class="btn" for="picker">Dosya seç</label>
      <input id="picker" type="file" multiple>
    </div>
    <div id="jobs"></div>
  </div>"""


class _Handler(http.server.BaseHTTPRequestHandler):
    """Portalın HTTP işleyicisi."""

    server_version = "HizliAktar"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # --- yardımcılar -------------------------------------------------

    @property
    def root(self) -> pathlib.Path:
        return self.server.root  # type: ignore[attr-defined]

    @property
    def pin(self) -> Optional[str]:
        return self.server.pin  # type: ignore[attr-defined]

    @property
    def allow_upload(self) -> bool:
        return self.server.allow_upload  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:  # pragma: no cover
        if getattr(self.server, "quiet", False):
            return
        sys.stderr.write(f"  {self.address_string()} {fmt % args}\n")

    def _authorized(self) -> bool:
        if not self.pin:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                raw = base64.b64decode(header[6:]).decode("utf-8", "replace")
                _, _, password = raw.partition(":")
            except Exception:
                return False
            return hmac.compare_digest(password, self.pin)
        return False

    def _challenge(self) -> None:
        body = b"Parola gerekli.\n"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="HizliAktar"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send(self, code: int, body: bytes, ctype: str = "text/plain; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _listing(self) -> List[Tuple[str, int]]:
        items: List[Tuple[str, int]] = []
        try:
            for entry in sorted(self.root.iterdir(), key=lambda p: p.name.lower()):
                if entry.is_file() and not entry.name.endswith(PART_SUFFIX):
                    items.append((entry.name, entry.stat().st_size))
        except OSError:  # pragma: no cover
            pass
        return items

    def _index(self) -> bytes:
        files = self._listing()
        if files:
            rows = "".join(
                '<li><span class="nm"><a href="/indir/{q}">{n}</a></span>'
                '<span class="sz">{s}</span></li>'.format(
                    q=urllib.parse.quote(name), n=html.escape(name), s=human_bytes(size)
                )
                for name, size in files
            )
        else:
            rows = '<li><span class="nm" style="color:var(--muted)">klasör boş</span></li>'
        page = (
            _PAGE.replace("__UPLOAD__", _UPLOAD_BLOCK if self.allow_upload else "")
            .replace("__FILES__", rows)
            .replace("__COUNT__", str(len(files)))
            .replace("__DIR__", html.escape(str(self.root)))
            .replace("__HOST__", html.escape(self.headers.get("Host", "")))
        )
        return page.encode("utf-8")

    # --- GET / HEAD --------------------------------------------------

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        if not self._authorized():
            self._challenge()
            return
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, self._index(), "text/html; charset=utf-8")
            return
        if path == "/liste.json":
            payload = json.dumps(
                {"dir": str(self.root), "files": [{"name": n, "size": s} for n, s in self._listing()]},
                ensure_ascii=False,
            ).encode("utf-8")
            self._send(200, payload, "application/json; charset=utf-8")
            return
        if path.startswith("/indir/"):
            self._download(urllib.parse.unquote(path[len("/indir/") :]))
            return
        self._send(404, b"Bulunamadi\n")

    def _download(self, name: str) -> None:
        try:
            target = (self.root / sanitize_rel(name)).resolve()
        except ValueError:
            self._send(400, b"Gecersiz dosya adi\n")
            return
        if self.root.resolve() not in target.parents or not target.is_file():
            self._send(404, b"Bulunamadi\n")
            return

        size = target.stat().st_size
        start, end = 0, size - 1
        status = 200
        range_header = self.headers.get("Range", "")
        if range_header.startswith("bytes="):
            raw = range_header[6:].split(",")[0].strip()
            first, _, last = raw.partition("-")
            try:
                if first:
                    start = int(first)
                    end = int(last) if last else size - 1
                elif last:  # son N bayt
                    start = max(0, size - int(last))
            except ValueError:
                start, end = 0, size - 1
            else:
                status = 206
            end = min(end, size - 1)
            if start > end or start >= size:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

        length = end - start + 1
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header(
            "Content-Disposition",
            "attachment; filename*=UTF-8''" + urllib.parse.quote(target.name),
        )
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if self.command == "HEAD":
            return
        with open(target, "rb") as handle:
            handle.seek(start)
            remaining = length
            while remaining > 0:
                chunk = handle.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError):  # pragma: no cover
                    return
                remaining -= len(chunk)

    # --- PUT (yükleme) ----------------------------------------------

    def do_PUT(self) -> None:  # noqa: N802
        if not self._authorized():
            self._challenge()
            return
        if not self.allow_upload:
            self._send(403, "Yukleme kapali\n".encode("utf-8"))
            return
        path = urllib.parse.urlsplit(self.path).path
        prefix = "/yukle/"
        if not path.startswith(prefix):
            self._send(404, b"Bulunamadi\n")
            return
        name = urllib.parse.unquote(path[len(prefix) :])
        try:
            safe = sanitize_rel(name).split("/")[-1]
        except ValueError:
            self._send(400, "Gecersiz dosya adi\n".encode("utf-8"))
            return

        try:
            expected = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            expected = 0
        if expected <= 0:
            self._send(411, "Content-Length gerekli\n".encode("utf-8"))
            return

        from .transfer import unique_path

        target = unique_path(self.root / safe)
        part = target.with_name(target.name + PART_SUFFIX)
        written = 0
        try:
            with open(part, "wb") as handle:
                while written < expected:
                    chunk = self.rfile.read(min(CHUNK_SIZE, expected - written))
                    if not chunk:
                        break
                    handle.write(chunk)
                    written += len(chunk)
                handle.flush()
                try:
                    os.fsync(handle.fileno())
                except OSError:  # pragma: no cover
                    pass
        except OSError as exc:
            self._send(500, f"Yazma hatasi: {exc}\n".encode("utf-8"))
            return

        if written != expected:
            try:
                part.unlink()
            except OSError:  # pragma: no cover
                pass
            self._send(400, "Aktarim yarida kesildi\n".encode("utf-8"))
            return

        os.replace(part, target)
        print(f"  ↓ {target.name} ({human_bytes(written)}) alındı", flush=True)
        self._send(201, json.dumps({"ok": True, "name": target.name, "size": written}).encode("utf-8"),
                   "application/json; charset=utf-8")

    # POST da aynı yolu kullanabilsin (bazı istemciler PUT sevmez)
    do_POST = do_PUT


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, root: pathlib.Path, pin: Optional[str], allow_upload: bool):
        super().__init__(addr, handler)
        self.root = root
        self.pin = pin
        self.allow_upload = allow_upload
        self.quiet = False


def create_portal(
    directory: str | pathlib.Path = ".",
    port: int = DEFAULT_HTTP_PORT,
    pin: Optional[str] = None,
    allow_upload: bool = True,
    bind: str = "0.0.0.0",
) -> _Server:
    """Portal sunucusunu kurar (henüz çalıştırmaz)."""
    root = pathlib.Path(directory).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    return _Server((bind, port), _Handler, root, pin or None, allow_upload)


def run_portal(
    directory: str | pathlib.Path = ".",
    port: int = DEFAULT_HTTP_PORT,
    pin: Optional[str] = None,
    allow_upload: bool = True,
    bind: str = "0.0.0.0",
) -> int:
    """Portalı açar ve Ctrl+C'ye kadar çalıştırır."""
    from .discovery import local_ip

    try:
        server = create_portal(directory, port, pin, allow_upload, bind)
    except OSError as exc:
        print(f"Portal açılamadı: {exc}", file=sys.stderr)
        return 2

    url = f"http://{local_ip()}:{server.server_address[1]}/"
    print(f"HızlıAktar web portalı açık")
    print(f"  klasör  : {server.root}")
    print(f"  adres   : {url}")
    if pin:
        print(f"  parola  : kullanıcı adı 'hizliaktar', parola '{pin}'")
    print(f"  yükleme : {'açık' if allow_upload else 'kapalı'}")
    print("  Telefonun tarayıcısına yukarıdaki adresi yaz. Durdurmak için Ctrl+C.")
    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print("\nportal kapatılıyor...")
    finally:
        server.shutdown()
        server.server_close()
    return 0
