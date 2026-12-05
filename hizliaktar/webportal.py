"""
HızlıAktar - Telefon portalı.

Telefona uygulama kurmak istemeyen kullanıcılar için: bilgisayarda portal
açılır, telefon kamerasıyla terminaldeki QR kod okutulur ve gönderim sayfası
açılır. Hedef, dosya göndermeyi **tek dokunuşa** indirmektir.

Tasarım kararları:

- **Erişim anahtarı (token) adresin içinde.** PIN'i telefonda elle yazmak
  can sıkıcıdır. Bunun yerine her oturumda rastgele bir anahtar üretilir ve
  QR koda gömülür: ``http://192.168.0.103:50507/?k=Ab3xK9zQ``. Sunucu bu
  anahtarı görünce bir çerez bırakır ve adresi temizlemek için ``/`` adresine
  yönlendirir; sonraki istekler çerezle doğrulanır. Anahtarı bilmeyen
  (yani QR'ı görmeyen) kimse klasöre erişemez.
- **Yükleme ``PUT /yukle/<ad>`` ile yapılır, multipart ile değil.** Tarayıcı
  tarafındaki JavaScript dosyayı doğrudan gövdede gönderir. Böylece sunucuda
  multipart ayrıştırmaya gerek kalmaz, dosya belleğe değil doğrudan diske
  akıtılır ve yüzde göstergesi gerçek olur.
  ``curl -T dosya http://.../yukle/dosya`` da aynı yolu kullanır.
- **Gönderim sayfanın ana işi.** Büyük bir "Dosya seç" alanı en üstte;
  dosya seçilir seçilmez yükleme başlar. İndirme listesi altta, katlanmış
  hâlde durur.
- **İndirmede Range desteği**, böylece yarıda kalan indirme sürdürülebilir
  ve videolar tarayıcıda ileri sarılabilir.
- PIN de hâlâ desteklenir (HTTP Basic Auth, kullanıcı adı ``hizliaktar``);
  ``web`` komutunu anahtar olmadan kullananlar için.
"""

from __future__ import annotations

import base64
import hmac
import html
import http.cookies
import http.server
import json
import mimetypes
import os
import pathlib
import secrets
import socketserver
import sys
import urllib.parse
from typing import List, Optional, Tuple

from .protocol import CHUNK_SIZE, DEFAULT_HTTP_PORT, set_address_reuse
from .transfer import PART_SUFFIX, human_bytes, sanitize_rel, unique_path

COOKIE_NAME = "hzk"


def generate_token(nbytes: int = 6) -> str:
    """Adrese gömülecek rastgele erişim anahtarı (URL güvenli)."""
    return secrets.token_urlsafe(nbytes)


_PAGE = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0f1115">
<title>HızlıAktar</title>
<style>
  :root { color-scheme: light dark; --bg:#0f1115; --card:#181b22; --fg:#e8eaf0;
          --muted:#9aa3b2; --accent:#3ddc97; --ink:#06120c; --line:#262b35; }
  @media (prefers-color-scheme: light) {
    :root { --bg:#f4f6fa; --card:#fff; --fg:#161922; --muted:#5d6676;
            --accent:#0a8f5d; --ink:#fff; --line:#e2e6ee; }
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  body { margin:0; padding:18px 14px 40px; background:var(--bg); color:var(--fg);
         font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  .wrap { max-width:620px; margin:0 auto; }
  header { display:flex; align-items:baseline; gap:8px; margin-bottom:2px; }
  h1 { font-size:20px; margin:0; }
  .sub { color:var(--muted); font-size:13px; margin-bottom:18px; word-break:break-all; }

  /* Ana iş: gönderim */
  .send { background:var(--card); border:1px solid var(--line); border-radius:16px; padding:18px; }
  #drop { border:2px dashed var(--line); border-radius:12px; padding:22px 14px; text-align:center;
          transition:.15s; }
  #drop.on { border-color:var(--accent); background:color-mix(in srgb, var(--accent) 8%, transparent); }
  .big { background:var(--accent); color:var(--ink); border:0; border-radius:12px;
         padding:16px 22px; font-size:17px; font-weight:700; display:block; width:100%;
         cursor:pointer; text-align:center; }
  .alt { display:block; margin-top:10px; padding:12px; border:1px solid var(--line);
         border-radius:12px; text-align:center; color:var(--fg); font-size:15px; cursor:pointer; }
  .hint { color:var(--muted); font-size:13px; margin-top:12px; text-align:center; }
  input[type=file] { display:none; }

  /* Yükleme işleri */
  .job { margin-top:14px; font-size:14px; }
  .job .top { display:flex; gap:10px; }
  .job .nm { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .job .st { color:var(--muted); font-variant-numeric:tabular-nums; white-space:nowrap; }
  .bar { height:6px; background:var(--line); border-radius:4px; overflow:hidden; margin-top:6px; }
  .bar i { display:block; height:100%; width:0; background:var(--accent); transition:width .15s; }
  .ok { color:var(--accent); font-weight:600; } .err { color:#ff6b6b; }

  /* İndirme listesi */
  details { margin-top:18px; background:var(--card); border:1px solid var(--line);
            border-radius:16px; padding:14px 18px; }
  summary { cursor:pointer; font-size:14px; color:var(--muted); font-weight:600;
            text-transform:uppercase; letter-spacing:.05em; }
  ul { list-style:none; margin:12px 0 0; padding:0; }
  li { display:flex; gap:12px; align-items:center; padding:10px 0; border-bottom:1px solid var(--line); }
  li:last-child { border-bottom:0; }
  li .nm { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  li .sz { color:var(--muted); font-size:13px; font-variant-numeric:tabular-nums; }
  a { color:var(--accent); text-decoration:none; }
  footer { color:var(--muted); font-size:12px; text-align:center; margin-top:22px; }
  .qr { text-align:center; margin-top:18px; }
  .qr img { width:160px; height:160px; background:#fff; border-radius:12px; padding:8px; }
</style>
</head>
<body>
<div class="wrap">
  <header><h1>HızlıAktar</h1></header>
  <div class="sub">__DIRNAME__ klasörüne gönderiyorsun</div>

  __UPLOAD__

  <details __OPEN__>
    <summary>Bilgisayardaki dosyalar (__COUNT__)</summary>
    <ul>__FILES__</ul>
  </details>

  <footer>Yerel ağ üzerinden çalışır · dosyalar internete çıkmaz</footer>
</div>
<script>
// Erişim anahtarı sayfaya gömülü: çerez tutulmasa bile istekler geçer.
const ANAHTAR = "__KEYQUERY__";
const drop = document.getElementById('drop');
const picker = document.getElementById('picker');
const camera = document.getElementById('camera');
const jobs = document.getElementById('jobs');

function human(n){ const u=['B','KB','MB','GB','TB']; let i=0;
  while(n>=1024 && i<u.length-1){ n/=1024; i++; }
  return (i?n.toFixed(1):n.toFixed(0))+' '+u[i]; }

let bekleyen = 0;

function upload(file){
  const row = document.createElement('div');
  row.className = 'job';
  row.innerHTML = '<div class="top"><b class="nm"></b><span class="st"></span></div>'
                + '<div class="bar"><i></i></div>';
  row.querySelector('.nm').textContent = file.name;
  jobs.prepend(row);
  const bar = row.querySelector('.bar i'), st = row.querySelector('.st');
  const xhr = new XMLHttpRequest();
  bekleyen++;
  xhr.open('PUT', '/yukle/' + encodeURIComponent(file.name) + ANAHTAR);
  xhr.upload.onprogress = e => {
    if (!e.lengthComputable) return;
    bar.style.width = (e.loaded / e.total * 100) + '%';
    st.textContent = human(e.loaded) + ' / ' + human(e.total);
  };
  xhr.onload = () => {
    bekleyen--;
    if (xhr.status >= 200 && xhr.status < 300) {
      bar.style.width = '100%';
      st.innerHTML = '<span class="ok">✓ gönderildi</span>';
      if (bekleyen === 0) setTimeout(() => location.reload(), 1200);
    } else {
      st.innerHTML = '<span class="err">✗ ' + (xhr.responseText || xhr.status) + '</span>';
    }
  };
  xhr.onerror = () => { bekleyen--; st.innerHTML = '<span class="err">✗ bağlantı kesildi</span>'; };
  xhr.send(file);
}

function sec(input){ for (const f of input.files) upload(f); input.value = ''; }

if (picker) {
  picker.addEventListener('change', () => sec(picker));
  if (camera) camera.addEventListener('change', () => sec(camera));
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

_UPLOAD_BLOCK = """<div class="send">
    <div id="drop">
      <label class="big" for="picker">Dosya seç ve gönder</label>
      <label class="alt" for="camera">📷 Fotoğraf veya video çek</label>
      <input id="picker" type="file" multiple>
      <input id="camera" type="file" accept="image/*,video/*" capture="environment">
      <div class="hint">Bilgisayardan sürükleyip bırakabilirsin de</div>
    </div>
    <div id="jobs"></div>
  </div>"""


class _Handler(http.server.BaseHTTPRequestHandler):
    """Portalın HTTP işleyicisi."""

    server_version = "HizliAktar"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # --- kısayollar ---------------------------------------------------

    @property
    def root(self) -> pathlib.Path:
        return self.server.root  # type: ignore[attr-defined]

    @property
    def pin(self) -> Optional[str]:
        return self.server.pin  # type: ignore[attr-defined]

    @property
    def token(self) -> Optional[str]:
        return self.server.token  # type: ignore[attr-defined]

    @property
    def allow_upload(self) -> bool:
        return self.server.allow_upload  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:  # pragma: no cover
        if getattr(self.server, "quiet", False):
            return
        sys.stderr.write(f"  {self.address_string()} {fmt % args}\n")

    # --- erişim denetimi ----------------------------------------------

    def _cookie_token(self) -> Optional[str]:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        try:
            jar = http.cookies.SimpleCookie()
            jar.load(raw)
        except http.cookies.CookieError:  # pragma: no cover
            return None
        morsel = jar.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def _basic_password(self) -> Optional[str]:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return None
        try:
            raw = base64.b64decode(header[6:]).decode("utf-8", "replace")
        except Exception:
            return None
        return raw.partition(":")[2]

    def _authorized(self, query_token: Optional[str] = None) -> bool:
        """Anahtar veya PIN ile erişim izni verilir."""
        if not self.token and not self.pin:
            return True
        if self.token:
            for candidate in (query_token, self._cookie_token()):
                if candidate and hmac.compare_digest(candidate, self.token):
                    return True
        if self.pin:
            password = self._basic_password()
            if password and hmac.compare_digest(password, self.pin):
                return True
        return False

    def _drain_body(self, limit: int = 1 << 20) -> bool:
        """Hata döndürmeden önce istek gövdesini okuyup atar.

        Gövdeyi okumadan yanıt verip bağlantıyı kapatırsak istemci yazmaya
        devam eder, bağlantı sıfırlanır ve istemci hata mesajını hiç görmez.
        Çok büyük gövdeleri boşuna okumamak için üst sınır konur; o durumda
        ``False`` dönülür ve bağlantı kapatılacağı bildirilir.
        """
        try:
            remaining = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return True
        if remaining <= 0:
            return True
        if remaining > limit:
            return False
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
        return True

    def _deny(self, wrong_key: bool = False) -> None:
        """PIN varsa tarayıcıya parola sor, yoksa açıklayıcı biçimde reddet."""
        drained = self._drain_body()
        if self.pin and not wrong_key:
            body = "Parola gerekli.\n".encode("utf-8")
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="HizliAktar"')
        elif wrong_key:
            # Anahtar gönderildi ama tutmadı. En sık iki sebebi var; ikisi de
            # kullanıcının bilgisayarda göreceği şeylerle ilgili olduğu için
            # mesajda açıkça yazılır.
            body = (
                "Erişim anahtarı geçersiz.\n\n"
                "Muhtemel sebepler:\n"
                "  1) Portal yeniden başlatıldı. Anahtar her başlatmada değişir;\n"
                "     bilgisayardaki YENİ QR kodu okut.\n"
                "  2) Bilgisayarda birden fazla portal çalışıyor. Hepsini Ctrl+C\n"
                "     ile kapat, tek bir tane başlat.\n"
            ).encode("utf-8")
            self.send_response(403)
        else:
            body = (
                "Erişim anahtarı gerekli.\n\n"
                "Bilgisayardaki QR kodu okut ya da adresi oradaki gibi\n"
                "anahtarıyla birlikte tam yaz.\n"
            ).encode("utf-8")
            self.send_response(403)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if not drained:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # --- yanıt yardımcıları -------------------------------------------

    def _send(
        self,
        code: int,
        body: bytes,
        ctype: str = "text/plain; charset=utf-8",
        extra_headers: Optional[List[Tuple[str, str]]] = None,
    ) -> None:
        # Hata durumunda istek gövdesi henüz okunmamış olabilir (ör. reddedilen
        # bir yükleme); yanıtın istemciye ulaşabilmesi için önce boşaltılır.
        drained = self._drain_body() if code >= 400 else True
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in extra_headers or ():
            self.send_header(name, value)
        if not drained:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _cookie_header(self) -> List[Tuple[str, str]]:
        """Anahtarı çereze yazan başlık (varsa)."""
        if not self.token:
            return []
        return [
            (
                "Set-Cookie",
                f"{COOKIE_NAME}={self.token}; Path=/; Max-Age=86400; SameSite=Lax",
            )
        ]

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
        # Anahtar hem çereze yazılır hem de sayfaya gömülür. Bazı uygulama
        # içi tarayıcılar çerez tutmaz; gömülü anahtar sayesinde indirme
        # bağlantıları ve yükleme istekleri o durumda da çalışır.
        suffix = f"?k={urllib.parse.quote(self.token)}" if self.token else ""
        if files:
            rows = "".join(
                '<li><span class="nm"><a href="/indir/{q}{k}">{n}</a></span>'
                '<span class="sz">{s}</span></li>'.format(
                    q=urllib.parse.quote(name),
                    k=suffix,
                    n=html.escape(name),
                    s=human_bytes(size),
                )
                for name, size in files
            )
        else:
            rows = '<li><span class="nm" style="color:var(--muted)">klasör boş</span></li>'
        page = (
            _PAGE.replace("__UPLOAD__", _UPLOAD_BLOCK if self.allow_upload else "")
            .replace("__FILES__", rows)
            .replace("__COUNT__", str(len(files)))
            .replace("__OPEN__", "" if self.allow_upload else "open")
            .replace("__DIRNAME__", html.escape(self.root.name or str(self.root)))
            .replace("__KEYQUERY__", suffix)
        )
        return page.encode("utf-8")

    # --- GET / HEAD ----------------------------------------------------

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        query_token = (query.get("k") or [None])[0]

        if not self._authorized(query_token):
            self._deny(wrong_key=bool(query_token or self._cookie_token()))
            return

        path = parsed.path
        if path in ("/", "/index.html"):
            # Anahtar adreste geldiyse çereze de yazılır; sonraki isteklerde
            # adres çubuğunda anahtar olmasa da çalışsın.
            self._send(
                200,
                self._index(),
                "text/html; charset=utf-8",
                extra_headers=self._cookie_header() if query_token else None,
            )
            return
        if path == "/qr.svg":
            self._send(200, self._qr_svg(), "image/svg+xml; charset=utf-8")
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
        self._send(404, "Bulunamadı\n".encode("utf-8"))

    def _qr_svg(self) -> bytes:
        """Portal adresinin QR kodu (başka bir cihaza göstermek için)."""
        from . import qr
        from .discovery import local_ip

        port = self.server.server_address[1]
        url = f"http://{local_ip()}:{port}/"
        if self.token:
            url += f"?k={self.token}"
        return qr.to_svg(url, level="M", scale=6).encode("utf-8")

    def _download(self, name: str) -> None:
        try:
            target = (self.root / sanitize_rel(name)).resolve()
        except ValueError:
            self._send(400, "Geçersiz dosya adı\n".encode("utf-8"))
            return
        if self.root.resolve() not in target.parents or not target.is_file():
            self._send(404, "Bulunamadı\n".encode("utf-8"))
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

    # --- PUT (yükleme) -------------------------------------------------

    def do_PUT(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        query_token = (query.get("k") or [None])[0]
        if not self._authorized(query_token):
            self._deny(wrong_key=bool(query_token or self._cookie_token()))
            return
        if not self.allow_upload:
            self._send(403, "Gönderim kapalı\n".encode("utf-8"))
            return

        prefix = "/yukle/"
        if not parsed.path.startswith(prefix):
            self._send(404, "Bulunamadı\n".encode("utf-8"))
            return
        name = urllib.parse.unquote(parsed.path[len(prefix) :])
        try:
            safe = sanitize_rel(name).split("/")[-1]
        except ValueError:
            self._send(400, "Geçersiz dosya adı\n".encode("utf-8"))
            return

        try:
            expected = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            expected = 0
        if expected <= 0:
            self._send(411, "Content-Length gerekli\n".encode("utf-8"))
            return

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
            self._send(500, f"Yazma hatası: {exc}\n".encode("utf-8"))
            return

        if written != expected:
            try:
                part.unlink()
            except OSError:  # pragma: no cover
                pass
            self._send(400, "Aktarım yarıda kesildi\n".encode("utf-8"))
            return

        os.replace(part, target)
        if not getattr(self.server, "quiet", False):
            print(f"  ↓ {target.name} ({human_bytes(written)}) alındı", flush=True)
        self._send(
            201,
            json.dumps({"ok": True, "name": target.name, "size": written}).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    # Bazı istemciler PUT yerine POST kullanır
    do_POST = do_PUT


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    #: Windows'ta SO_REUSEADDR ikinci bir sürecin aynı porta sessizce
    #: bağlanmasına izin verir; bunu istemiyoruz (bkz. set_address_reuse).
    allow_reuse_address = os.name != "nt"

    def server_bind(self) -> None:
        set_address_reuse(self.socket)
        super().server_bind()

    def __init__(self, addr, handler, root, pin, token, allow_upload):
        super().__init__(addr, handler)
        self.root = root
        self.pin = pin
        self.token = token
        self.allow_upload = allow_upload
        self.quiet = False


def create_portal(
    directory: str | pathlib.Path = ".",
    port: int = DEFAULT_HTTP_PORT,
    pin: Optional[str] = None,
    allow_upload: bool = True,
    bind: str = "0.0.0.0",
    token: Optional[str] = None,
) -> _Server:
    """Portal sunucusunu kurar (henüz çalıştırmaz)."""
    root = pathlib.Path(directory).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    return _Server((bind, port), _Handler, root, pin or None, token or None, allow_upload)


def portal_url(server: _Server, ip: Optional[str] = None) -> str:
    """Telefonda açılacak tam adres (anahtar dahil)."""
    from .discovery import local_ip

    host = ip or local_ip()
    url = f"http://{host}:{server.server_address[1]}/"
    if server.token:
        url += f"?k={server.token}"
    return url


def run_portal(
    directory: str | pathlib.Path = ".",
    port: int = DEFAULT_HTTP_PORT,
    pin: Optional[str] = None,
    allow_upload: bool = True,
    bind: str = "0.0.0.0",
    token: Optional[str] = None,
    show_qr: bool = False,
) -> int:
    """Portalı açar ve Ctrl+C'ye kadar çalıştırır."""
    from . import qr

    try:
        server = create_portal(directory, port, pin, allow_upload, bind, token)
    except OSError as exc:
        print(f"Portal açılamadı: {exc}", file=sys.stderr)
        print(
            f"\n  {port} portu kullanımda görünüyor. Muhtemelen başka bir portal\n"
            "  hâlâ çalışıyor. Onu Ctrl+C ile kapat ya da farklı bir port seç:\n"
            f"      python -m hizliaktar telefon --port {port + 1}\n",
            file=sys.stderr,
        )
        return 2

    url = portal_url(server)
    print()
    if show_qr:
        print(qr.to_text(url, level="M"))
    print("  HızlıAktar telefon portalı")
    print(f"  klasör  : {server.root}")
    print(f"  adres   : {url}")
    if pin:
        print(f"  parola  : kullanıcı adı 'hizliaktar', parola '{pin}'")
    if not allow_upload:
        print("  gönderim: KAPALI (yalnızca indirme)")
    print()
    if show_qr:
        print("  Telefonun kamerasını yukarıdaki QR koda tut, çıkan bağlantıyı aç.")
    else:
        print("  Telefonun tarayıcısına yukarıdaki adresi yaz.")
    print("  Durdurmak için Ctrl+C")
    print()
    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print("\nportal kapatılıyor...")
    finally:
        server.shutdown()
        server.server_close()
    return 0
