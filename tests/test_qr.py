"""
QR kod üreticisi testleri.

Kritik nokta: ürettiğimiz QR kodun gerçekten okunabilir olması. Bunu
doğrulamak için matrisi, bağımsız bir referans kütüphanenin (``qrcode``)
çıktısıyla **modül modül** karşılaştırıyoruz. Referans kütüphane kurulu
değilse o testler atlanır, ancak yapısal testler (bulucu desenler, zamanlama,
Reed-Solomon, kapasite) her durumda çalışır.
"""

from __future__ import annotations

import unittest

from hizliaktar import qr

try:
    import qrcode  # referans kütüphane, yalnızca test için
    from qrcode.constants import ERROR_CORRECT_L, ERROR_CORRECT_M
    from qrcode.util import MODE_8BIT_BYTE, QRData

    REFERENCE = True
except Exception:  # pragma: no cover
    REFERENCE = False

try:
    import cv2  # QR çözücü, yalnızca test için
    import numpy

    DECODER = True
except Exception:  # pragma: no cover
    DECODER = False


ORNEK_ADRESLER = [
    "http://192.168.0.103:50507/",
    "http://192.168.1.42:50507/t/Ab3xK9zQ",
    "http://10.0.0.7:50507/t/" + "x" * 32,
    "HIZLIAKTAR",
    "http://192.168.0.103:50507/t/" + "y" * 90,
]


class ReedSolomonTest(unittest.TestCase):
    """GF(256) aritmetiği ve hata düzeltme kod kelimeleri."""

    def test_gf_multiplication_identity(self) -> None:
        for value in (1, 2, 17, 128, 255):
            self.assertEqual(qr._gf_mul(value, 1), value)
            self.assertEqual(qr._gf_mul(value, 0), 0)

    def test_gf_multiplication_is_commutative(self) -> None:
        for a in range(1, 40):
            for b in range(1, 40):
                self.assertEqual(qr._gf_mul(a, b), qr._gf_mul(b, a))

    def test_ec_codeword_count(self) -> None:
        for count in (7, 10, 15, 26):
            self.assertEqual(len(qr.rs_encode(b"test verisi", count)), count)

    def test_known_reed_solomon_vector(self) -> None:
        """Standardın örnek verisi: 16 veri kod kelimesi, 10 EC kod kelimesi."""
        data = [
            0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11,
            0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11,
        ]
        beklenen = [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]
        self.assertEqual(qr.rs_encode(data, 10), beklenen)


class CapacityTest(unittest.TestCase):
    def test_version_grows_with_data(self) -> None:
        kucuk = qr.choose_version(10, "M")
        buyuk = qr.choose_version(200, "M")
        self.assertLess(kucuk, buyuk)

    def test_table_totals_are_consistent(self) -> None:
        """Tablo bozulmasına karşı: toplam kod kelimesi sayısı artmalı."""
        onceki = 0
        for version in range(1, qr.MAX_VERSION + 1):
            ec, groups = qr._EC_SPEC[(version, "M")]
            toplam = sum(count * length for count, length in groups) + ec * sum(
                count for count, _ in groups
            )
            # QR sürümünün toplam kod kelimesi kapasitesi her sürümde artar
            self.assertGreater(toplam, onceki, f"sürüm {version} tutarsız")
            onceki = toplam

    def test_too_long_data_raises(self) -> None:
        with self.assertRaises(ValueError):
            qr.choose_version(5000, "M")


class StructureTest(unittest.TestCase):
    """Matrisin zorunlu yapısal özellikleri."""

    def setUp(self) -> None:
        self.matrix = qr.make_matrix("http://192.168.0.103:50507/", "M")
        self.size = len(self.matrix)

    def test_matrix_is_square_and_valid_size(self) -> None:
        self.assertTrue(all(len(row) == self.size for row in self.matrix))
        self.assertEqual((self.size - 17) % 4, 0)

    def test_finder_patterns_present(self) -> None:
        """Üç köşede 7x7 bulucu desen bulunmalı."""
        for row0, col0 in ((0, 0), (0, self.size - 7), (self.size - 7, 0)):
            for dr in range(7):
                for dc in range(7):
                    ring = max(abs(dr - 3), abs(dc - 3))
                    self.assertEqual(
                        self.matrix[row0 + dr][col0 + dc],
                        ring != 2,
                        f"bulucu desen hatalı: ({row0 + dr},{col0 + dc})",
                    )

    def test_timing_patterns_alternate(self) -> None:
        for index in range(8, self.size - 8):
            self.assertEqual(self.matrix[6][index], index % 2 == 0)
            self.assertEqual(self.matrix[index][6], index % 2 == 0)

    def test_dark_module_is_set(self) -> None:
        """(size-8, 8) modülü her zaman koyu olmalı."""
        self.assertTrue(self.matrix[self.size - 8][8])

    def test_separators_are_light(self) -> None:
        for index in range(8):
            self.assertFalse(self.matrix[7][index])
            self.assertFalse(self.matrix[index][7])


@unittest.skipUnless(REFERENCE, "'qrcode' referans kütüphanesi kurulu değil")
class ReferenceComparisonTest(unittest.TestCase):
    """Bağımsız bir kütüphaneyle modül modül karşılaştırma.

    Karşılaştırma **maske sabitlenerek** yapılır. Sebebi: maske seçimi
    politikası implementasyona göre değişir. Biz okunabilirlik cezasını
    gerçek format bitleri yazıldıktan sonra hesaplıyoruz (standardın ve
    Nayuki'nin yaklaşımı); referans kütüphane ise format alanını sıfır kabul
    ederek hesaplıyor. İki taraf bazen farklı maske seçer, ancak bu QR'ı
    bozmaz: kullanılan maske numarası format bitlerine yazıldığı için okuyucu
    hangisi olduğunu kendisi çözer. Asıl doğrulanması gereken, *aynı* maske
    verildiğinde sembolün birebir aynı çıkmasıdır - yani kodlama, hata
    düzeltme, yerleşim, maskeleme ve format bitlerinin doğruluğu.
    """

    def _reference(self, text: str, level: str, mask: int):
        """Referans matrisi üretir (byte modu ve maske sabit).

        Referans kütüphane veriyi sayısal/alfanumerik parçalara bölerek
        optimize edebilir; biz yalnızca byte modu ürettiğimiz için
        karşılaştırmanın anlamlı olması adına referans da byte moduna zorlanır.
        """
        qrc = qrcode.QRCode(
            error_correction=ERROR_CORRECT_L if level == "L" else ERROR_CORRECT_M,
            border=0,
            mask_pattern=mask,
        )
        qrc.add_data(QRData(text.encode("utf-8"), mode=MODE_8BIT_BYTE, check_data=False))
        qrc.make(fit=True)
        return [[bool(cell) for cell in row] for row in qrc.get_matrix()]

    def _compare(self, text: str, level: str, mask: int) -> None:
        bizim = qr.make_matrix(text, level, mask=mask)
        referans = self._reference(text, level, mask)
        self.assertEqual(len(bizim), len(referans), "matris boyutu (sürüm) farklı")
        farkli = [
            (r, c)
            for r in range(len(bizim))
            for c in range(len(bizim))
            if bizim[r][c] != referans[r][c]
        ]
        self.assertEqual(farkli, [], f"{len(farkli)} modül farklı: {farkli[:10]}")

    def test_matches_reference_for_sample_addresses(self) -> None:
        for text in ORNEK_ADRESLER:
            for level in ("L", "M"):
                for mask in range(8):
                    with self.subTest(text=text[:28], level=level, mask=mask):
                        self._compare(text, level, mask)

    def test_matches_reference_across_versions(self) -> None:
        """Sürüm 1'den 10'a kadar her boyutta, her maskede uyuşma."""
        for length in (5, 20, 40, 70, 100, 140, 180, 210, 250, 270):
            for mask in range(8):
                with self.subTest(length=length, mask=mask):
                    self._compare("A" * length, "L", mask)

    def test_matches_reference_with_utf8(self) -> None:
        for mask in range(8):
            with self.subTest(mask=mask):
                self._compare("şğüöç ĞÜŞİÖÇ dosya", "M", mask)

    def test_chosen_mask_is_valid(self) -> None:
        """Seçilen maske geçerli aralıkta ve kararlı olmalı."""
        for text in ORNEK_ADRESLER:
            mask = qr.choose_mask(text, "M")
            self.assertIn(mask, range(8))
            self.assertEqual(mask, qr.choose_mask(text, "M"), "seçim kararsız")


@unittest.skipUnless(DECODER, "'opencv-python' çözücüsü kurulu değil")
class DecodeTest(unittest.TestCase):
    """En güçlü doğrulama: ürettiğimiz QR'ı bir çözücüyle geri okumak.

    Bu test, maske seçimi gibi politika farklarından bağımsız olarak kodun
    gerçekten tarayıcı/kamera tarafından okunabilir QR ürettiğini kanıtlar.
    """

    def _image(self, matrix, scale: int = 10, quiet: int = 4):
        size = len(matrix)
        total = (size + 2 * quiet) * scale
        image = numpy.full((total, total), 255, dtype=numpy.uint8)
        for row in range(size):
            for col in range(size):
                if matrix[row][col]:
                    y = (row + quiet) * scale
                    x = (col + quiet) * scale
                    image[y : y + scale, x : x + scale] = 0
        return image

    def _decode(self, text: str, level: str = "M", mask=None) -> str:
        matrix = qr.make_matrix(text, level, mask=mask)
        decoded, _, _ = cv2.QRCodeDetector().detectAndDecode(self._image(matrix))
        return decoded

    def test_decodes_back_to_original(self) -> None:
        for text in ("http://192.168.0.103:50507/", "http://192.168.1.42:50507/t/Ab3xK9zQ"):
            for level in ("L", "M"):
                with self.subTest(text=text, level=level):
                    self.assertEqual(self._decode(text, level), text)

    def test_decodes_with_every_mask(self) -> None:
        """Sekiz maskenin her biri okunabilir sembol üretmeli."""
        text = "http://192.168.0.103:50507/t/Ab3xK9zQ"
        for mask in range(8):
            with self.subTest(mask=mask):
                self.assertEqual(self._decode(text, "M", mask=mask), text)

    def test_decodes_longer_payload(self) -> None:
        text = "http://192.168.0.103:50507/t/" + "k" * 60
        self.assertEqual(self._decode(text, "L"), text)


class OutputTest(unittest.TestCase):
    def test_text_output_is_rectangular(self) -> None:
        lines = qr.to_text("http://192.168.0.103:50507/").split("\n")
        self.assertGreater(len(lines), 10)
        self.assertEqual(len({len(line) for line in lines}), 1, "satırlar eşit uzunlukta olmalı")

    def test_text_output_uses_block_characters(self) -> None:
        output = qr.to_text("TEST")
        self.assertTrue(set(output) <= {"█", "▀", "▄", " ", "\n"})

    def test_svg_is_well_formed(self) -> None:
        svg = qr.to_svg("http://192.168.0.103:50507/")
        self.assertTrue(svg.startswith("<svg"))
        self.assertTrue(svg.endswith("</svg>"))
        self.assertIn("viewBox", svg)
        self.assertIn("<path", svg)

    def test_invalid_level_raises(self) -> None:
        with self.assertRaises(ValueError):
            qr.make_matrix("test", "H")


if __name__ == "__main__":
    unittest.main(verbosity=2)
