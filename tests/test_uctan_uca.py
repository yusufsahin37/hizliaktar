"""
Uçtan uca aktarım testleri.

Gerçek bir alıcı 127.0.0.1 üzerinde başlatılır ve gerçek bir gönderici ona
dosya gönderir; yani protokolün tamamı (el sıkışma, PIN, manifest, plan,
kaldığı yerden devam, SHA-256 doğrulama) sınanır.
"""

from __future__ import annotations

import pathlib
import socket
import tempfile
import unittest
from typing import Any, Dict, List, Optional, Tuple

from hizliaktar import crypto
from hizliaktar.protocol import (
    MsgType,
    RemoteError,
    recv_control,
    send_control,
    send_frame,
)
from hizliaktar.receiver import Receiver
from hizliaktar.sender import Sender, send_files

MIB = 1024 * 1024


def make_data(size: int, seed: int = 0) -> bytes:
    """Tekrarlanabilir ama tek düze olmayan veri üretir."""
    pattern = bytes((index * 7 + seed * 31) % 256 for index in range(4096))
    whole, rest = divmod(size, len(pattern))
    return pattern * whole + pattern[:rest]


class TransferTestCase(unittest.TestCase):
    """Ortak kurulum: kaynak klasör, hedef klasör, alıcı başlatma."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.src = self.root / "kaynak"
        self.dst = self.root / "hedef"
        self.src.mkdir()
        self.dst.mkdir()

    # -- yardımcılar ---------------------------------------------------

    def make_file(self, name: str, size: int, seed: int = 0) -> pathlib.Path:
        path = self.src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(make_data(size, seed))
        return path

    def start_receiver(self, **kwargs: Any) -> Tuple[Receiver, List[Tuple[str, Dict[str, Any]]]]:
        events: List[Tuple[str, Dict[str, Any]]] = []
        kwargs.setdefault("auto_accept", True)
        receiver = Receiver(
            dest=self.dst,
            port=0,
            announce=False,          # testte UDP keşfine gerek yok
            on_event=lambda kind, info: events.append((kind, info)),
            **kwargs,
        )
        receiver.start()
        self.addCleanup(receiver.stop)
        return receiver, events

    def send(self, receiver: Receiver, paths: List[pathlib.Path], **kwargs: Any):
        return send_files("127.0.0.1", [str(path) for path in paths], port=receiver.port, **kwargs)

    def assert_same(self, source: pathlib.Path, target: pathlib.Path) -> None:
        self.assertTrue(target.is_file(), f"hedefte yok: {target}")
        self.assertEqual(target.read_bytes(), source.read_bytes(), f"içerik farklı: {target.name}")

    def events_of(self, events: List[Tuple[str, Dict[str, Any]]], kind: str) -> List[Dict[str, Any]]:
        return [info for event_kind, info in events if event_kind == kind]


class BasicTransferTest(TransferTestCase):
    def test_single_file(self) -> None:
        source = self.make_file("video.mp4", 3 * MIB)
        receiver, events = self.start_receiver()
        result = self.send(receiver, [source])
        self.assertTrue(result.ok, result.failed)
        self.assertEqual(result.sent, ["video.mp4"])
        self.assert_same(source, self.dst / "video.mp4")
        self.assertEqual(len(self.events_of(events, "file-done")), 1)

    def test_empty_file(self) -> None:
        source = self.make_file("bos.txt", 0)
        receiver, _ = self.start_receiver()
        result = self.send(receiver, [source])
        self.assertTrue(result.ok, result.failed)
        self.assertEqual((self.dst / "bos.txt").stat().st_size, 0)

    def test_turkish_filename(self) -> None:
        source = self.make_file("Ağustos böceği - şğüöçİı.txt", 2048)
        receiver, _ = self.start_receiver()
        result = self.send(receiver, [source])
        self.assertTrue(result.ok, result.failed)
        self.assert_same(source, self.dst / "Ağustos böceği - şğüöçİı.txt")

    def test_many_files(self) -> None:
        sources = [self.make_file(f"d{index:02d}.bin", 40_000 + index * 977, seed=index) for index in range(12)]
        receiver, _ = self.start_receiver()
        result = self.send(receiver, sources)
        self.assertTrue(result.ok, result.failed)
        self.assertEqual(len(result.sent), 12)
        for source in sources:
            self.assert_same(source, self.dst / source.name)

    def test_folder_tree_is_preserved(self) -> None:
        (self.src / "proje" / "resimler").mkdir(parents=True)
        (self.src / "proje" / "notlar.txt").write_text("merhaba dünya", encoding="utf-8")
        (self.src / "proje" / "resimler" / "a.bin").write_bytes(make_data(5000))
        receiver, _ = self.start_receiver()
        result = self.send(receiver, [self.src / "proje"])
        self.assertTrue(result.ok, result.failed)
        self.assertEqual(
            (self.dst / "proje" / "notlar.txt").read_text(encoding="utf-8"), "merhaba dünya"
        )
        self.assert_same(self.src / "proje" / "resimler" / "a.bin", self.dst / "proje" / "resimler" / "a.bin")

    def test_parallel_streams(self) -> None:
        sources = [self.make_file(f"p{index}.bin", 300_000 + index * 1000, seed=index) for index in range(8)]
        receiver, _ = self.start_receiver()
        result = self.send(receiver, sources, streams=4)
        self.assertTrue(result.ok, result.failed)
        self.assertEqual(len(result.sent), 8)
        for source in sources:
            self.assert_same(source, self.dst / source.name)

    def test_no_part_files_left_behind(self) -> None:
        source = self.make_file("temiz.bin", 2 * MIB)
        receiver, _ = self.start_receiver()
        self.send(receiver, [source])
        self.assertEqual(list(self.dst.glob("*.hzpart")), [])


class ResumeTest(TransferTestCase):
    """Kaldığı yerden devam (blok doğrulamalı)."""

    def test_resumes_from_verified_prefix(self) -> None:
        source = self.make_file("buyuk.bin", 9 * MIB)
        data = source.read_bytes()
        # 4 MiB'lık doğru bir ön ek, yarım kalmış aktarımı taklit ediyor
        (self.dst / "buyuk.bin.hzpart").write_bytes(data[: 4 * MIB])

        receiver, events = self.start_receiver()
        result = self.send(receiver, [source])

        self.assertTrue(result.ok, result.failed)
        resumed = self.events_of(events, "file-resume")
        self.assertEqual(len(resumed), 1, "kaldığı yerden devam edilmedi")
        self.assertEqual(resumed[0]["offset"], 4 * MIB)
        self.assert_same(source, self.dst / "buyuk.bin")

    def test_corrupt_partial_restarts_from_zero(self) -> None:
        source = self.make_file("bozuk.bin", 9 * MIB)
        (self.dst / "bozuk.bin.hzpart").write_bytes(b"\x00" * (4 * MIB))

        receiver, events = self.start_receiver()
        result = self.send(receiver, [source])

        self.assertTrue(result.ok, result.failed)
        self.assertEqual(self.events_of(events, "file-resume"), [])
        self.assert_same(source, self.dst / "bozuk.bin")

    def test_partially_corrupt_partial_resumes_at_safe_point(self) -> None:
        """İlk blok doğru, ikinci blok bozuk: 4 MiB'tan devam edilmeli."""
        source = self.make_file("yarimbozuk.bin", 12 * MIB)
        data = bytearray(source.read_bytes()[: 8 * MIB])
        data[5 * MIB] ^= 0xFF  # ikinci blok bozuldu
        (self.dst / "yarimbozuk.bin.hzpart").write_bytes(bytes(data))

        receiver, events = self.start_receiver()
        result = self.send(receiver, [source])

        self.assertTrue(result.ok, result.failed)
        resumed = self.events_of(events, "file-resume")
        self.assertEqual(len(resumed), 1)
        self.assertEqual(resumed[0]["offset"], 4 * MIB)
        self.assert_same(source, self.dst / "yarimbozuk.bin")

    def test_complete_partial_is_promoted(self) -> None:
        """Tam ama yeniden adlandırılmamış .hzpart dosyası tamamlanmış sayılır."""
        source = self.make_file("tamam.bin", 5 * MIB)
        (self.dst / "tamam.bin.hzpart").write_bytes(source.read_bytes())

        receiver, events = self.start_receiver()
        result = self.send(receiver, [source])

        self.assertTrue(result.ok, result.failed)
        self.assertEqual(result.skipped, ["tamam.bin"])
        self.assert_same(source, self.dst / "tamam.bin")


class DuplicateTest(TransferTestCase):
    """Aynı dosya iki kez gönderilince ne olur?"""

    def test_identical_file_is_skipped(self) -> None:
        source = self.make_file("ayni.bin", 2 * MIB)
        receiver, _ = self.start_receiver()
        first = self.send(receiver, [source])
        self.assertEqual(first.sent, ["ayni.bin"])

        second = self.send(receiver, [source])
        self.assertEqual(second.skipped, ["ayni.bin"])
        self.assertEqual(second.sent, [])

    def test_same_size_different_content_gets_new_name(self) -> None:
        source = self.make_file("rapor.bin", 100_000, seed=1)
        (self.dst / "rapor.bin").write_bytes(make_data(100_000, seed=2))  # aynı boyut, farklı içerik

        receiver, _ = self.start_receiver()
        result = self.send(receiver, [source])

        self.assertTrue(result.ok, result.failed)
        self.assert_same(source, self.dst / "rapor (2).bin")
        # eski dosyaya dokunulmamalı
        self.assertEqual((self.dst / "rapor.bin").read_bytes(), make_data(100_000, seed=2))

    def test_overwrite_flag_replaces_file(self) -> None:
        source = self.make_file("ustune.bin", 50_000, seed=1)
        (self.dst / "ustune.bin").write_bytes(b"eski icerik")

        receiver, _ = self.start_receiver(overwrite=True)
        result = self.send(receiver, [source])

        self.assertTrue(result.ok, result.failed)
        self.assert_same(source, self.dst / "ustune.bin")
        self.assertEqual(list(self.dst.glob("*(2)*")), [])


class SecurityTest(TransferTestCase):
    """PIN doğrulama ve kötü niyetli istemciye karşı savunma."""

    def test_correct_pin_accepted(self) -> None:
        source = self.make_file("gizli.bin", 200_000)
        receiver, _ = self.start_receiver(pin="135790")
        result = self.send(receiver, [source], pin="135790")
        self.assertTrue(result.ok, result.failed)
        self.assert_same(source, self.dst / "gizli.bin")

    def test_wrong_pin_rejected(self) -> None:
        source = self.make_file("gizli2.bin", 1000)
        receiver, events = self.start_receiver(pin="135790")
        with self.assertRaises(RemoteError):
            self.send(receiver, [source], pin="000000")
        self.assertFalse((self.dst / "gizli2.bin").exists())
        self.assertTrue(self.events_of(events, "auth-failed"))

    def test_missing_pin_rejected(self) -> None:
        source = self.make_file("gizli3.bin", 1000)
        receiver, _ = self.start_receiver(pin="135790")
        with self.assertRaises(RemoteError):
            self.send(receiver, [source])
        self.assertFalse((self.dst / "gizli3.bin").exists())

    def test_sender_detects_fake_receiver(self) -> None:
        """Alıcı farklı bir PIN biliyorsa gönderici bunu fark eder."""
        source = self.make_file("gizli4.bin", 1000)
        receiver, _ = self.start_receiver(pin="111111")
        with self.assertRaises(RemoteError):
            self.send(receiver, [source], pin="222222")

    def test_rejected_transfer_writes_nothing(self) -> None:
        source = self.make_file("istenmeyen.bin", 5000)
        receiver, _ = self.start_receiver(auto_accept=False)
        with self.assertRaises(RemoteError):
            self.send(receiver, [source])
        self.assertEqual(list(self.dst.iterdir()), [])

    # -- elle protokol konuşan testler --------------------------------

    def _handshake(self, receiver: Receiver) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", receiver.port), timeout=10)
        self.addCleanup(sock.close)
        send_control(sock, MsgType.HELLO, {"version": 1, "device": "test-istemci"})
        recv_control(sock, MsgType.CHALLENGE)
        send_control(sock, MsgType.AUTH, {})
        recv_control(sock, MsgType.AUTH_OK)
        return sock

    def test_path_traversal_is_blocked(self) -> None:
        receiver, _ = self.start_receiver()
        sock = self._handshake(receiver)
        send_control(
            sock,
            MsgType.MANIFEST,
            {"session": "kotu", "files": [{"rel": "../../kacak.txt", "size": 5}]},
        )
        with self.assertRaises(RemoteError):
            recv_control(sock)
        self.assertFalse((self.root / "kacak.txt").exists())
        self.assertFalse((self.dst.parent / "kacak.txt").exists())

    def test_wrong_hash_is_rejected_and_file_not_created(self) -> None:
        receiver, events = self.start_receiver()
        sock = self._handshake(receiver)
        payload = b"on bayt!!"
        send_control(
            sock, MsgType.MANIFEST, {"session": "sahte", "files": [{"rel": "sahte.bin", "size": len(payload)}]}
        )
        _, plan = recv_control(sock, MsgType.PLAN)
        self.assertTrue(plan["accept"])
        recv_control(sock, MsgType.RESUME)

        send_control(sock, MsgType.FILE_START, {"index": 0, "offset": 0})
        send_frame(sock, MsgType.DATA, payload)
        send_control(sock, MsgType.FILE_END, {"index": 0, "sha256": "00" * 32})  # yanlış özet
        _, verdict = recv_control(sock, MsgType.FILE_OK)

        self.assertFalse(verdict["ok"])
        self.assertFalse((self.dst / "sahte.bin").exists())
        self.assertEqual(list(self.dst.glob("*.hzpart")), [])
        self.assertTrue(self.events_of(events, "file-failed"))

    def test_oversized_file_data_is_rejected(self) -> None:
        receiver, _ = self.start_receiver()
        sock = self._handshake(receiver)
        send_control(sock, MsgType.MANIFEST, {"session": "tasma", "files": [{"rel": "tasma.bin", "size": 10}]})
        recv_control(sock, MsgType.PLAN)
        recv_control(sock, MsgType.RESUME)
        send_control(sock, MsgType.FILE_START, {"index": 0, "offset": 0})
        send_frame(sock, MsgType.DATA, b"x" * 100)  # bildirilenden fazla
        with self.assertRaises(RemoteError):
            recv_control(sock)
        self.assertFalse((self.dst / "tasma.bin").exists())

    def test_version_mismatch_rejected(self) -> None:
        receiver, _ = self.start_receiver()
        sock = socket.create_connection(("127.0.0.1", receiver.port), timeout=10)
        self.addCleanup(sock.close)
        send_control(sock, MsgType.HELLO, {"version": 999, "device": "gelecek"})
        with self.assertRaises(RemoteError):
            recv_control(sock)


@unittest.skipUnless(crypto.AES_AVAILABLE, "'cryptography' paketi kurulu değil")
class EncryptionTest(TransferTestCase):
    def test_encrypted_transfer(self) -> None:
        source = self.make_file("sifreli.bin", 3 * MIB)
        receiver, events = self.start_receiver(pin="424242")
        result = self.send(receiver, [source], pin="424242", encrypt=True)
        self.assertTrue(result.ok, result.failed)
        self.assertTrue(result.encrypted)
        self.assert_same(source, self.dst / "sifreli.bin")
        self.assertTrue(self.events_of(events, "encrypted"))

    def test_encryption_requires_pin(self) -> None:
        source = self.make_file("sifresiz.bin", 1000)
        receiver, _ = self.start_receiver()  # PIN yok
        with self.assertRaises(RemoteError):
            self.send(receiver, [source], encrypt=True)


class RetryTest(TransferTestCase):
    def test_unreachable_host_raises(self) -> None:
        sender = Sender("127.0.0.1", port=1, timeout=2, retries=0)
        source = self.make_file("gitmez.bin", 100)
        with self.assertRaises(OSError):
            sender.send([str(source)])

    def test_no_files_raises(self) -> None:
        sender = Sender("127.0.0.1", port=1)
        with self.assertRaises(FileNotFoundError):
            sender.send([str(self.src / "yok.bin")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
