"""Dosya tarama, özetleme, yol güvenliği ve ilerleme testleri."""

from __future__ import annotations

import hashlib
import pathlib
import tempfile
import unittest

from hizliaktar.sender import balance_buckets
from hizliaktar.transfer import (
    FileEntry,
    Progress,
    hash_file,
    human_bytes,
    human_time,
    safe_join,
    sanitize_rel,
    scan_paths,
    unique_path,
    verify_prefix,
)


class SanitizeTest(unittest.TestCase):
    """Karşı taraftan gelen yollar güvenli hale getirilmeli."""

    def test_keeps_normal_paths(self) -> None:
        self.assertEqual(sanitize_rel("klasor/alt/dosya.txt"), "klasor/alt/dosya.txt")

    def test_converts_backslashes(self) -> None:
        self.assertEqual(sanitize_rel("klasor\\alt\\a.txt"), "klasor/alt/a.txt")

    def test_rejects_parent_traversal(self) -> None:
        for evil in ("../gizli.txt", "a/../../b.txt", "..\\..\\windows\\sistem.dll"):
            with self.subTest(evil=evil):
                with self.assertRaises(ValueError):
                    sanitize_rel(evil)

    def test_strips_absolute_and_drive(self) -> None:
        self.assertEqual(sanitize_rel("/etc/passwd"), "etc/passwd")
        self.assertEqual(sanitize_rel("C:/Windows/not.txt"), "C_/Windows/not.txt")

    def test_neutralises_reserved_names(self) -> None:
        self.assertEqual(sanitize_rel("CON.txt"), "_CON.txt")
        self.assertEqual(sanitize_rel("com1"), "_com1")

    def test_removes_control_characters(self) -> None:
        self.assertEqual(sanitize_rel("kot\u0000u:ad?.txt"), "kot_u_ad_.txt")

    def test_rejects_empty(self) -> None:
        for evil in ("", "   ", "/", "./././"):
            with self.subTest(evil=evil):
                with self.assertRaises(ValueError):
                    sanitize_rel(evil)

    def test_safe_join_blocks_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.assertEqual(safe_join(root, "a/b.txt"), (root / "a" / "b.txt").resolve())
            with self.assertRaises(ValueError):
                safe_join(root, "../disari.txt")


class HashTest(unittest.TestCase):
    """Tam ve blok bazlı özetler."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)

    def _write(self, name: str, data: bytes) -> pathlib.Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_matches_hashlib(self) -> None:
        data = bytes(range(256)) * 5000
        path = self._write("a.bin", data)
        digest, blocks, total = hash_file(path, block_size=4096)
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        self.assertEqual(total, len(data))
        self.assertEqual(len(blocks), -(-len(data) // 4096))

    def test_block_hashes_are_correct(self) -> None:
        data = b"A" * 1000 + b"B" * 1000
        path = self._write("b.bin", data)
        _, blocks, _ = hash_file(path, block_size=1000)
        self.assertEqual(blocks[0], hashlib.sha256(b"A" * 1000).hexdigest())
        self.assertEqual(blocks[1], hashlib.sha256(b"B" * 1000).hexdigest())

    def test_empty_file(self) -> None:
        path = self._write("bos.bin", b"")
        digest, blocks, total = hash_file(path, block_size=1024)
        self.assertEqual(digest, hashlib.sha256(b"").hexdigest())
        self.assertEqual(total, 0)
        self.assertEqual(len(blocks), 1)

    def test_verify_prefix_accepts_good_partial(self) -> None:
        data = bytes(range(256)) * 40  # 10240 bayt
        full = self._write("tam.bin", data)
        _, blocks, _ = hash_file(full, block_size=1024)
        partial = self._write("yarim.bin", data[:5120])
        good, hasher = verify_prefix(partial, blocks, 5120, len(data), block_size=1024)
        self.assertEqual(good, 5120)
        self.assertEqual(hasher.hexdigest(), hashlib.sha256(data[:5120]).hexdigest())

    def test_verify_prefix_stops_at_corrupt_block(self) -> None:
        data = bytes(range(256)) * 40
        full = self._write("tam2.bin", data)
        _, blocks, _ = hash_file(full, block_size=1024)
        bozuk = bytearray(data[:5120])
        bozuk[3000] ^= 0xFF  # 3. blok (2048-3072) bozuldu
        partial = self._write("bozuk.bin", bytes(bozuk))
        good, _ = verify_prefix(partial, blocks, 5120, len(data), block_size=1024)
        self.assertEqual(good, 2048)

    def test_verify_prefix_ignores_incomplete_trailing_block(self) -> None:
        """Yarım kalmış son blok doğrulanamaz; güvenli sınır bir önceki bloktur."""
        data = bytes(range(256)) * 40
        full = self._write("tam3.bin", data)
        _, blocks, _ = hash_file(full, block_size=1024)
        partial = self._write("yarim3.bin", data[:1500])
        good, _ = verify_prefix(partial, blocks, 1500, len(data), block_size=1024)
        self.assertEqual(good, 1024)

    def test_verify_prefix_detects_different_file(self) -> None:
        a = self._write("x.bin", b"A" * 4096)
        _, blocks, _ = hash_file(a, block_size=1024)
        b = self._write("y.bin", b"B" * 4096)
        good, _ = verify_prefix(b, blocks, 4096, 4096, block_size=1024)
        self.assertEqual(good, 0)


class ScanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)

    def test_single_file(self) -> None:
        path = self.root / "tek.txt"
        path.write_text("merhaba", encoding="utf-8")
        entries = scan_paths([path])
        self.assertEqual([e.rel for e in entries], ["tek.txt"])
        self.assertEqual(entries[0].size, 7)

    def test_folder_is_recursive_and_keeps_tree(self) -> None:
        (self.root / "proje" / "alt").mkdir(parents=True)
        (self.root / "proje" / "a.txt").write_text("a", encoding="utf-8")
        (self.root / "proje" / "alt" / "b.txt").write_text("bb", encoding="utf-8")
        entries = scan_paths([self.root / "proje"])
        self.assertEqual(sorted(e.rel for e in entries), ["proje/a.txt", "proje/alt/b.txt"])

    def test_missing_path_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            scan_paths([self.root / "yok.txt"])

    def test_duplicates_removed(self) -> None:
        path = self.root / "bir.txt"
        path.write_text("x", encoding="utf-8")
        self.assertEqual(len(scan_paths([path, path])), 1)

    def test_unique_path_respects_reserved_names(self) -> None:
        path = self.root / "ayni.txt"
        path.write_text("x", encoding="utf-8")
        first = unique_path(path)
        self.assertEqual(first.name, "ayni (2).txt")
        second = unique_path(path, {str(first)})
        self.assertEqual(second.name, "ayni (3).txt")


class BucketTest(unittest.TestCase):
    """Paralel akışlara dağıtım dengeli olmalı."""

    def _entry(self, size: int) -> FileEntry:
        return FileEntry(pathlib.Path("x"), f"f{size}", size)

    def test_balances_by_size(self) -> None:
        entries = [self._entry(s) for s in (100, 90, 80, 70, 60, 50)]
        buckets = balance_buckets(entries, 3)
        self.assertEqual(len(buckets), 3)
        loads = [sum(e.size for e in bucket) for bucket in buckets]
        self.assertLessEqual(max(loads) - min(loads), 20)

    def test_never_more_buckets_than_files(self) -> None:
        buckets = balance_buckets([self._entry(10), self._entry(20)], 8)
        self.assertEqual(len(buckets), 2)

    def test_all_files_assigned_once(self) -> None:
        entries = [self._entry(index + 1) for index in range(17)]
        buckets = balance_buckets(entries, 4)
        flat = [entry.rel for bucket in buckets for entry in bucket]
        self.assertEqual(sorted(flat), sorted(entry.rel for entry in entries))


class ProgressTest(unittest.TestCase):
    def test_counts_and_ratio(self) -> None:
        progress = Progress(1000, 2)
        progress.add(250)
        snap = progress.snapshot()
        self.assertEqual(snap["done_bytes"], 250)
        self.assertAlmostEqual(snap["ratio"], 0.25)
        progress.file_done()
        self.assertEqual(progress.snapshot()["done_files"], 1)

    def test_add_total_is_cumulative(self) -> None:
        progress = Progress()
        progress.add_total(500, 1)
        progress.add_total(500, 2)
        snap = progress.snapshot()
        self.assertEqual((snap["total_bytes"], snap["total_files"]), (1000, 3))

    def test_formatting(self) -> None:
        self.assertEqual(human_bytes(0), "0 B")
        self.assertEqual(human_bytes(1536), "1.5 KB")
        self.assertEqual(human_bytes(1024 ** 3), "1.0 GB")
        self.assertEqual(human_time(None), "--:--")
        self.assertEqual(human_time(65), "01:05")
        self.assertEqual(human_time(3725), "1:02:05")


if __name__ == "__main__":
    unittest.main()
