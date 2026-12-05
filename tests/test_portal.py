"""
Telefon portalı testleri.

Gerçek bir HTTP sunucusu ayağa kaldırılır ve ``urllib`` ile istek atılır;
yani erişim denetimi, çerez akışı, yükleme, Range'li indirme ve dizin
dışına çıkma koruması uçtan uca sınanır.
"""

from __future__ import annotations

import base64
import pathlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from typing import Optional

from hizliaktar.webportal import COOKIE_NAME, create_portal, generate_token, portal_url


class PortalTestCase(unittest.TestCase):
    pin: Optional[str] = None
    token: Optional[str] = None
    allow_upload = True

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "ornek.txt").write_text("merhaba dünya", encoding="utf-8")

        self.server = create_portal(
            self.root, port=0, pin=self.pin, allow_upload=self.allow_upload, token=self.token
        )
        self.server.quiet = True
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    # -- yardımcılar ---------------------------------------------------

    def request(self, path: str, *, headers=None, data=None, method=None, follow=True):
        request = urllib.request.Request(self.base + path, data=data, method=method)
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        opener = urllib.request.build_opener()
        if not follow:
            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs):
                    return None

            opener = urllib.request.build_opener(_NoRedirect)
        return opener.open(request, timeout=10)

    def cookie_header(self, token: str) -> dict:
        return {"Cookie": f"{COOKIE_NAME}={token}"}

    def basic_header(self, password: str) -> dict:
        raw = base64.b64encode(f"hizliaktar:{password}".encode()).decode()
        return {"Authorization": "Basic " + raw}


class OpenPortalTest(PortalTestCase):
    """Anahtarsız/parolasız portal (ev ağı modu)."""

    def test_index_served(self) -> None:
        response = self.request("/")
        self.assertEqual(response.status, 200)
        body = response.read().decode("utf-8")
        self.assertIn("HızlıAktar", body)
        self.assertIn("Dosya seç ve gönder", body)

    def test_listing_json(self) -> None:
        import json

        payload = json.loads(self.request("/liste.json").read().decode("utf-8"))
        self.assertEqual([f["name"] for f in payload["files"]], ["ornek.txt"])

    def test_download(self) -> None:
        body = self.request("/indir/ornek.txt").read().decode("utf-8")
        self.assertEqual(body, "merhaba dünya")

    def test_range_request(self) -> None:
        response = self.request("/indir/ornek.txt", headers={"Range": "bytes=0-6"})
        self.assertEqual(response.status, 206)
        self.assertEqual(response.read().decode("utf-8"), "merhaba")
        self.assertIn("bytes 0-6/", response.headers["Content-Range"])

    def test_upload_writes_file(self) -> None:
        data = b"telefondan gelen" * 500
        response = self.request("/yukle/telefon.bin", data=data, method="PUT")
        self.assertEqual(response.status, 201)
        target = self.root / "telefon.bin"
        self.assertEqual(target.read_bytes(), data)

    def test_upload_does_not_overwrite(self) -> None:
        self.request("/yukle/ayni.txt", data=b"birinci", method="PUT")
        self.request("/yukle/ayni.txt", data=b"ikinci", method="PUT")
        self.assertEqual((self.root / "ayni.txt").read_bytes(), b"birinci")
        self.assertEqual((self.root / "ayni (2).txt").read_bytes(), b"ikinci")

    def test_upload_leaves_no_part_file(self) -> None:
        self.request("/yukle/temiz.bin", data=b"x" * 1000, method="PUT")
        self.assertEqual(list(self.root.glob("*.hzpart")), [])

    def test_upload_with_traversal_name_rejected(self) -> None:
        """'..' içeren ad reddedilir ve hiçbir yere dosya yazılmaz."""
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/yukle/..%2F..%2Fkacak.txt", data=b"kotu", method="PUT")
        self.assertEqual(ctx.exception.code, 400)
        self.assertFalse((self.root.parent / "kacak.txt").exists())
        self.assertFalse((self.root / "kacak.txt").exists())

    def test_upload_strips_directory_from_name(self) -> None:
        """Alt klasör içeren ad yalnızca dosya adına indirilir."""
        self.request("/yukle/alt%2Fklasor%2Fveri.bin", data=b"icerik", method="PUT")
        self.assertEqual((self.root / "veri.bin").read_bytes(), b"icerik")
        self.assertFalse((self.root / "alt").exists())

    def test_traversal_download_blocked(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/indir/../../gizli.txt")
        self.assertIn(ctx.exception.code, (400, 404))

    def test_qr_svg_served(self) -> None:
        body = self.request("/qr.svg").read().decode("utf-8")
        self.assertTrue(body.startswith("<svg"))
        self.assertIn("</svg>", body)

    def test_unknown_path_404(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/olmayan-yol")
        self.assertEqual(ctx.exception.code, 404)


class TokenPortalTest(PortalTestCase):
    """Anahtarlı portal: QR'ı görmeyen erişemez."""

    token = "TestAnahtar123"

    def test_without_key_forbidden(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/")
        self.assertEqual(ctx.exception.code, 403)

    def test_wrong_key_forbidden(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/?k=yanlis")
        self.assertEqual(ctx.exception.code, 403)

    def test_key_in_url_sets_cookie_and_redirects(self) -> None:
        # urllib, yönlendirmeyi izlemeyi reddettiğimizde 302'yi hata olarak
        # bildirir; başlıklar yine istisnanın üzerinden okunur.
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/?k=TestAnahtar123", follow=False)
        self.assertEqual(ctx.exception.code, 302)
        self.assertEqual(ctx.exception.headers["Location"], "/")
        self.assertIn(f"{COOKIE_NAME}=TestAnahtar123", ctx.exception.headers["Set-Cookie"])

    def test_cookie_grants_access(self) -> None:
        response = self.request("/", headers=self.cookie_header("TestAnahtar123"))
        self.assertEqual(response.status, 200)

    def test_upload_requires_key(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/yukle/x.bin", data=b"veri", method="PUT")
        self.assertEqual(ctx.exception.code, 403)
        self.assertFalse((self.root / "x.bin").exists())

    def test_upload_with_cookie_works(self) -> None:
        response = self.request(
            "/yukle/izinli.bin", data=b"veri", method="PUT", headers=self.cookie_header("TestAnahtar123")
        )
        self.assertEqual(response.status, 201)
        self.assertEqual((self.root / "izinli.bin").read_bytes(), b"veri")

    def test_download_requires_key(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/indir/ornek.txt")
        self.assertEqual(ctx.exception.code, 403)

    def test_portal_url_contains_key(self) -> None:
        url = portal_url(self.server, ip="192.168.0.5")
        self.assertIn("?k=TestAnahtar123", url)
        self.assertIn("192.168.0.5", url)


class PinPortalTest(PortalTestCase):
    """PIN'li portal: tarayıcı parola sorar."""

    pin = "998877"

    def test_without_password_challenges(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/")
        self.assertEqual(ctx.exception.code, 401)
        self.assertIn("Basic", ctx.exception.headers["WWW-Authenticate"])

    def test_wrong_password_rejected(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/", headers=self.basic_header("000000"))
        self.assertEqual(ctx.exception.code, 401)

    def test_correct_password_accepted(self) -> None:
        response = self.request("/", headers=self.basic_header("998877"))
        self.assertEqual(response.status, 200)


class ReadOnlyPortalTest(PortalTestCase):
    allow_upload = False

    def test_upload_disabled(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/yukle/x.bin", data=b"veri", method="PUT")
        self.assertEqual(ctx.exception.code, 403)

    def test_download_still_works(self) -> None:
        self.assertEqual(self.request("/indir/ornek.txt").status, 200)

    def test_page_has_no_upload_area(self) -> None:
        body = self.request("/").read().decode("utf-8")
        self.assertNotIn("Dosya seç ve gönder", body)


class TokenTest(unittest.TestCase):
    def test_tokens_are_unique_and_url_safe(self) -> None:
        tokens = {generate_token() for _ in range(50)}
        self.assertEqual(len(tokens), 50)
        for token in tokens:
            self.assertTrue(all(ch.isalnum() or ch in "-_" for ch in token), token)
            self.assertGreaterEqual(len(token), 8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
