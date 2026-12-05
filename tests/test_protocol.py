"""Protokol çerçeveleme ve güvenlik katmanı testleri."""

from __future__ import annotations

import socket
import threading
import unittest

from hizliaktar import crypto, protocol
from hizliaktar.protocol import MsgType, ProtocolError, RemoteError


class FramingTest(unittest.TestCase):
    """Çerçeveler bozulmadan gidip geliyor mu?"""

    def setUp(self) -> None:
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)

    def test_control_roundtrip(self) -> None:
        protocol.send_control(self.a, MsgType.HELLO, {"device": "kalem", "version": 1})
        mtype, obj = protocol.recv_control(self.b)
        self.assertEqual(mtype, MsgType.HELLO)
        self.assertEqual(obj["device"], "kalem")

    def test_turkish_characters_survive(self) -> None:
        name = "şğüöçİı Ağustos böceği.txt"
        protocol.send_control(self.a, MsgType.FILE_START, {"rel": name})
        _, obj = protocol.recv_control(self.b)
        self.assertEqual(obj["rel"], name)

    def test_bulk_frame_exact_length(self) -> None:
        payload = bytes(range(256)) * 400  # 102400 bayt
        protocol.send_frame(self.a, MsgType.DATA, payload)
        mtype, length = protocol.recv_header(self.b)
        self.assertEqual(mtype, MsgType.DATA)
        self.assertEqual(length, len(payload))
        buf = bytearray(length)
        protocol.recv_into_exact(self.b, buf)
        self.assertEqual(bytes(buf), payload)

    def test_error_frame_raises_remote_error(self) -> None:
        protocol.send_error(self.a, "PIN hatalı", "auth")
        with self.assertRaises(RemoteError) as ctx:
            protocol.recv_control(self.b)
        self.assertEqual(ctx.exception.code, "auth")
        self.assertIn("PIN", str(ctx.exception))

    def test_bad_magic_rejected(self) -> None:
        self.a.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        with self.assertRaises(ProtocolError):
            protocol.recv_header(self.b)

    def test_unexpected_type_reported(self) -> None:
        protocol.send_control(self.a, MsgType.DONE, {})
        with self.assertRaises(ProtocolError):
            protocol.recv_control(self.b, expected=MsgType.MANIFEST)

    def test_closed_connection_raises(self) -> None:
        self.a.close()
        with self.assertRaises(ProtocolError):
            protocol.recv_header(self.b)

    def test_recv_into_exact_handles_partial_reads(self) -> None:
        """TCP veriyi parça parça verse de tam okuma garanti edilmeli."""
        payload = b"x" * 300_000

        def writer() -> None:
            for index in range(0, len(payload), 7_000):
                self.a.sendall(payload[index : index + 7_000])

        thread = threading.Thread(target=writer)
        thread.start()
        buf = bytearray(len(payload))
        protocol.recv_into_exact(self.b, buf)
        thread.join()
        self.assertEqual(bytes(buf), payload)


class CryptoTest(unittest.TestCase):
    """PIN doğrulama ve şifreleme."""

    def test_proof_accepts_correct_pin(self) -> None:
        key = crypto.derive_key("123456")
        nonce = crypto.new_nonce()
        proof = crypto.make_proof(key, nonce, b"client")
        self.assertTrue(crypto.check_proof(key, nonce, b"client", proof))

    def test_proof_rejects_wrong_pin(self) -> None:
        nonce = crypto.new_nonce()
        proof = crypto.make_proof(crypto.derive_key("123456"), nonce, b"client")
        self.assertFalse(crypto.check_proof(crypto.derive_key("654321"), nonce, b"client", proof))

    def test_proof_is_nonce_bound(self) -> None:
        """Kaydedilen bir kanıt başka bir bağlantıda kullanılamaz."""
        key = crypto.derive_key("123456")
        proof = crypto.make_proof(key, crypto.new_nonce(), b"client")
        self.assertFalse(crypto.check_proof(key, crypto.new_nonce(), b"client", proof))

    def test_client_and_server_labels_differ(self) -> None:
        """Gönderici kendi kanıtını alıcının kanıtı gibi kullanamaz."""
        key = crypto.derive_key("123456")
        nonce = crypto.new_nonce()
        self.assertNotEqual(
            crypto.make_proof(key, nonce, b"client"),
            crypto.make_proof(key, nonce, b"server"),
        )

    def test_session_keys_differ_per_connection(self) -> None:
        key = crypto.derive_key("123456")
        self.assertNotEqual(
            crypto.session_key(key, crypto.new_nonce()),
            crypto.session_key(key, crypto.new_nonce()),
        )

    def test_generate_pin(self) -> None:
        pin = crypto.generate_pin()
        self.assertEqual(len(pin), 6)
        self.assertTrue(pin.isdigit())

    @unittest.skipUnless(crypto.AES_AVAILABLE, "'cryptography' paketi kurulu değil")
    def test_stream_cipher_roundtrip(self) -> None:
        key = crypto.session_key(crypto.derive_key("123456"), crypto.new_nonce())
        sender, receiver = crypto.StreamCipher(key), crypto.StreamCipher(key)
        parts = [b"ilk parca", b"ikinci parca", bytes(1024)]
        sealed = [sender.seal(part) for part in parts]
        self.assertEqual([receiver.open(blob) for blob in sealed], parts)

    @unittest.skipUnless(crypto.AES_AVAILABLE, "'cryptography' paketi kurulu değil")
    def test_tampered_chunk_is_rejected(self) -> None:
        key = crypto.session_key(crypto.derive_key("123456"), crypto.new_nonce())
        sender, receiver = crypto.StreamCipher(key), crypto.StreamCipher(key)
        blob = bytearray(sender.seal(b"onemli veri"))
        blob[0] ^= 0xFF
        with self.assertRaises(Exception):
            receiver.open(bytes(blob))


if __name__ == "__main__":
    unittest.main()
