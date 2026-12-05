"""
HızlıAktar - QR kod üreticisi (saf Python, ek paket gerektirmez).

Telefonun uzun bir adresi elle yazmasını istemiyoruz. Terminale basılan bir
QR kodu kamerayla okutmak tek adıma iner. Bunun için hazır bir kütüphane
kullanmak yerine QR kodu kendimiz üretiyoruz; böylece projenin "indir ve
çalıştır" özelliği korunuyor.

QR kodu (ISO/IEC 18004, Model 2) beş aşamada üretilir:

1. **Kodlama.** Veri "byte modu"nda bitlere çevrilir: 4 bit mod göstergesi,
   karakter sayısı, veri baytları, sonlandırıcı ve dolgu baytları.
2. **Hata düzeltme.** Reed-Solomon kodlaması ile ek kod kelimeleri üretilir.
   QR kodun bir kısmı kirlense/örtülse bile okunabilmesini bu sağlar.
   Hesaplar GF(256) (Galois cismi) üzerinde yapılır: toplama XOR, çarpma ise
   logaritma tabloları üzerinden.
3. **Serpiştirme (interleaving).** Veri ve hata düzeltme kod kelimeleri
   bloklara bölünüp karıştırılır; böylece tek bir bölgedeki hasar tüm
   bloklara dağılır ve düzeltilebilir kalır.
4. **Yerleşim.** Bulucu desenler (köşelerdeki kareler), zamanlama ve
   hizalama desenleri yerleştirilir; veri bitleri sağ alt köşeden başlayarak
   zikzak çizerek doldurulur.
5. **Maskeleme.** Sekiz maske deseni denenir, her biri için "okunabilirlik
   cezası" hesaplanır ve en düşük cezalı olan seçilir. Bu, büyük tek renkli
   alanların kameranın kafasını karıştırmasını önler.

Desteklenen kapsam: byte modu, sürüm 1-10, hata düzeltme seviyesi L ve M.
Bir yerel ağ adresi (~40 karakter) için bu fazlasıyla yeterlidir.
"""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# GF(256) - Reed-Solomon için Galois cismi
# ---------------------------------------------------------------------------
# QR kodu 0x11D ilkel polinomunu ve 2 tabanını kullanır.

_EXP: List[int] = [0] * 512
_LOG: List[int] = [0] * 256

_value = 1
for _i in range(255):
    _EXP[_i] = _value
    _LOG[_value] = _i
    _value <<= 1
    if _value & 0x100:
        _value ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    """GF(256) çarpması. Toplama XOR olduğu için çarpma log toplamıdır."""
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator_poly(degree: int) -> List[int]:
    """``(x - 2^0)(x - 2^1)...`` çarpımı: Reed-Solomon üretici polinomu."""
    poly = [1]
    for index in range(degree):
        poly.append(0)
        root = _EXP[index]
        for position in range(len(poly) - 1, 0, -1):
            poly[position] ^= _gf_mul(poly[position - 1], root)
    return poly


def rs_encode(data: Sequence[int], ec_count: int) -> List[int]:
    """``data`` için ``ec_count`` adet hata düzeltme kod kelimesi üretir.

    Klasik polinom bölmesi: veri polinomu, üretici polinoma bölünür ve
    kalan hata düzeltme kod kelimelerini verir.
    """
    generator = _rs_generator_poly(ec_count)
    remainder = [0] * ec_count
    for byte in data:
        factor = byte ^ remainder[0]
        remainder = remainder[1:] + [0]
        if factor:
            for index in range(ec_count):
                remainder[index] ^= _gf_mul(generator[index + 1], factor)
    return remainder


# ---------------------------------------------------------------------------
# Sürüm tabloları (ISO/IEC 18004)
# ---------------------------------------------------------------------------
# Her giriş: (blok başına hata düzeltme kod kelimesi,
#             [(blok sayısı, blok başına veri kod kelimesi), ...])

_EC_SPEC: dict[Tuple[int, str], Tuple[int, List[Tuple[int, int]]]] = {
    (1, "L"): (7, [(1, 19)]),
    (1, "M"): (10, [(1, 16)]),
    (2, "L"): (10, [(1, 34)]),
    (2, "M"): (16, [(1, 28)]),
    (3, "L"): (15, [(1, 55)]),
    (3, "M"): (26, [(1, 44)]),
    (4, "L"): (20, [(1, 80)]),
    (4, "M"): (18, [(2, 32)]),
    (5, "L"): (26, [(1, 108)]),
    (5, "M"): (24, [(2, 43)]),
    (6, "L"): (18, [(2, 68)]),
    (6, "M"): (16, [(4, 27)]),
    (7, "L"): (20, [(2, 78)]),
    (7, "M"): (18, [(4, 31)]),
    (8, "L"): (24, [(2, 97)]),
    (8, "M"): (22, [(2, 38), (2, 39)]),
    (9, "L"): (30, [(2, 116)]),
    (9, "M"): (22, [(3, 36), (2, 37)]),
    (10, "L"): (18, [(2, 68), (2, 69)]),
    (10, "M"): (26, [(4, 43), (1, 44)]),
}

#: Hizalama deseni merkez koordinatları (sürüm 2-10)
_ALIGNMENT: dict[int, List[int]] = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
}

#: Format bilgisindeki hata düzeltme seviyesi bitleri
_EC_BITS = {"L": 0b01, "M": 0b00, "Q": 0b11, "H": 0b10}

MAX_VERSION = 10


def _data_capacity(version: int, level: str) -> int:
    """Sürümün toplam veri kod kelimesi sayısı."""
    _, groups = _EC_SPEC[(version, level)]
    return sum(count * length for count, length in groups)


def _char_count_bits(version: int) -> int:
    """Byte modunda karakter sayısı göstergesinin bit uzunluğu."""
    return 8 if version <= 9 else 16


def choose_version(data_length: int, level: str = "M") -> int:
    """Veriyi sığdıran en küçük sürümü bulur."""
    for version in range(1, MAX_VERSION + 1):
        needed = 4 + _char_count_bits(version) + data_length * 8
        if needed <= _data_capacity(version, level) * 8:
            return version
    raise ValueError(
        f"veri QR sürüm {MAX_VERSION} için çok uzun ({data_length} bayt); "
        "daha kısa bir adres kullanın"
    )


# ---------------------------------------------------------------------------
# Bit tamponu ve veri kodlama
# ---------------------------------------------------------------------------

class _BitBuffer:
    def __init__(self) -> None:
        self.bits: List[int] = []

    def put(self, value: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            self.bits.append((value >> shift) & 1)

    def __len__(self) -> int:
        return len(self.bits)

    def to_bytes(self) -> List[int]:
        out: List[int] = []
        for index in range(0, len(self.bits), 8):
            byte = 0
            for bit in self.bits[index : index + 8]:
                byte = (byte << 1) | bit
            out.append(byte)
        return out


def _encode_data(data: bytes, version: int, level: str) -> List[int]:
    """Veriyi kod kelimelerine çevirir (dolgu dahil)."""
    capacity_bits = _data_capacity(version, level) * 8
    buffer = _BitBuffer()
    buffer.put(0b0100, 4)                               # byte modu
    buffer.put(len(data), _char_count_bits(version))    # karakter sayısı
    for byte in data:
        buffer.put(byte, 8)

    # Sonlandırıcı: en fazla 4 bit sıfır, kapasiteyi aşmadan
    buffer.put(0, min(4, capacity_bits - len(buffer)))
    # Bayt hizası
    while len(buffer) % 8:
        buffer.put(0, 1)

    codewords = buffer.to_bytes()
    # Dolgu baytları standartta 0xEC ile başlar ve 0x11 ile dönüşümlü devam
    # eder. Sıra, veri kod kelimesi sayısına değil dolgunun kendi sırasına
    # bağlıdır; bu yüzden ayrı bir sayaç kullanılır.
    pad = (0xEC, 0x11)
    pad_index = 0
    while len(codewords) < _data_capacity(version, level):
        codewords.append(pad[pad_index % 2])
        pad_index += 1
    return codewords


def _interleave(codewords: List[int], version: int, level: str) -> List[int]:
    """Kod kelimelerini bloklara böler, RS ekler ve serpiştirir."""
    ec_count, groups = _EC_SPEC[(version, level)]
    blocks: List[Tuple[List[int], List[int]]] = []
    position = 0
    for count, length in groups:
        for _ in range(count):
            chunk = list(codewords[position : position + length])
            position += length
            blocks.append((chunk, rs_encode(chunk, ec_count)))

    result: List[int] = []
    longest = max(len(block) for block, _ in blocks)
    for index in range(longest):
        for block, _ in blocks:
            if index < len(block):
                result.append(block[index])
    for index in range(ec_count):
        for _, ec in blocks:
            result.append(ec[index])
    return result


# ---------------------------------------------------------------------------
# Matris oluşturma
# ---------------------------------------------------------------------------

_MASKS = (
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
    lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
)


class _Canvas:
    """Modül ızgarası. ``None`` henüz doldurulmamış demektir."""

    def __init__(self, version: int) -> None:
        self.version = version
        self.size = 17 + 4 * version
        self.cells: List[List[Optional[bool]]] = [[None] * self.size for _ in range(self.size)]
        self.function: List[List[bool]] = [[False] * self.size for _ in range(self.size)]

    def set(self, row: int, col: int, value: bool, is_function: bool = False) -> None:
        self.cells[row][col] = value
        if is_function:
            self.function[row][col] = True

    def _finder(self, row: int, col: int) -> None:
        """7x7 bulucu desen ve çevresindeki ayırıcı."""
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = row + dr, col + dc
                if not (0 <= r < self.size and 0 <= c < self.size):
                    continue
                inside = 0 <= dr <= 6 and 0 <= dc <= 6
                if inside:
                    ring = max(abs(dr - 3), abs(dc - 3))
                    value = ring != 2  # 3x3 çekirdek ve dış çerçeve koyu
                else:
                    value = False     # ayırıcı: açık
                self.set(r, c, value, is_function=True)

    def _alignment(self) -> None:
        centers = _ALIGNMENT[self.version]
        last = len(centers) - 1
        for i, row in enumerate(centers):
            for j, col in enumerate(centers):
                # Bulucu desenlerin olduğu üç köşe atlanır
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dr in range(-2, 3):
                    for dc in range(-2, 3):
                        ring = max(abs(dr), abs(dc))
                        self.set(row + dr, col + dc, ring != 1, is_function=True)

    def _timing(self) -> None:
        for index in range(self.size):
            if self.cells[6][index] is None:
                self.set(6, index, index % 2 == 0, is_function=True)
            if self.cells[index][6] is None:
                self.set(index, 6, index % 2 == 0, is_function=True)

    def _reserve_format_areas(self) -> None:
        """Format ve sürüm bilgisi alanlarını işaretler (içerik sonra yazılır)."""
        for index in range(9):
            if self.cells[8][index] is None:
                self.set(8, index, False, is_function=True)
            if self.cells[index][8] is None:
                self.set(index, 8, False, is_function=True)
        for index in range(8):
            self.set(8, self.size - 1 - index, False, is_function=True)
            self.set(self.size - 1 - index, 8, False, is_function=True)
        # Her zaman koyu olan modül
        self.set(self.size - 8, 8, True, is_function=True)

        if self.version >= 7:
            for index in range(18):
                row, col = index // 3, index % 3
                self.set(self.size - 11 + col, row, False, is_function=True)
                self.set(row, self.size - 11 + col, False, is_function=True)

    def build_patterns(self) -> None:
        self._finder(0, 0)
        self._finder(0, self.size - 7)
        self._finder(self.size - 7, 0)
        self._alignment()
        self._timing()
        self._reserve_format_areas()

    def place_data(self, bits: List[int]) -> None:
        """Veri bitlerini sağ alttan başlayarak zikzak çizerek yerleştirir."""
        index = 0
        upward = True
        col = self.size - 1
        while col > 0:
            if col == 6:  # zamanlama sütunu atlanır
                col -= 1
            for step in range(self.size):
                row = self.size - 1 - step if upward else step
                for current in (col, col - 1):
                    if self.cells[row][current] is None:
                        bit = bits[index] if index < len(bits) else 0
                        index += 1
                        self.cells[row][current] = bit == 1
            col -= 2
            upward = not upward

    def apply_mask(self, mask: int) -> None:
        rule = _MASKS[mask]
        for row in range(self.size):
            for col in range(self.size):
                if not self.function[row][col] and rule(row, col):
                    self.cells[row][col] = not self.cells[row][col]

    def write_format_info(self, level: str, mask: int) -> None:
        """15 bitlik format bilgisini BCH ile üretip iki kopya hâlinde yazar."""
        data = (_EC_BITS[level] << 3) | mask        # 5 bit: seviye + maske
        remainder = data << 10
        while remainder.bit_length() > 10:          # BCH(15,5) polinom bölmesi
            remainder ^= 0b10100110111 << (remainder.bit_length() - 11)
        bits = ((data << 10) | remainder) ^ 0b101010000010010

        # Format bilgisi iki kez yazılır: sol üst köşenin çevresinde (dikey
        # sonra yatay) ve yedek olarak sol alt + sağ üst kenarlarda. Bit 0
        # en az anlamlı bittir.
        for index in range(15):
            bit = ((bits >> index) & 1) == 1
            # Birinci kopya: sol üstte sütun 8 boyunca aşağı, sonra satır 8 boyunca sola
            if index < 6:
                self.set(index, 8, bit, is_function=True)
            elif index == 6:
                self.set(7, 8, bit, is_function=True)
            elif index == 7:
                self.set(8, 8, bit, is_function=True)
            elif index == 8:
                self.set(8, 7, bit, is_function=True)
            else:
                self.set(8, 14 - index, bit, is_function=True)
            # İkinci kopya: satır 8 boyunca sağ kenar, sonra sütun 8 boyunca alt kenar
            if index < 8:
                self.set(8, self.size - 1 - index, bit, is_function=True)
            else:
                self.set(self.size - 15 + index, 8, bit, is_function=True)

        # Standart gereği her zaman koyu olan modül (format bitlerinin
        # hemen üstünde kalır; güvenlik için burada da doğrulanır).
        self.set(self.size - 8, 8, True, is_function=True)

    def write_version_info(self) -> None:
        """Sürüm 7 ve üstü için 18 bitlik sürüm bilgisi."""
        if self.version < 7:
            return
        value = self.version << 12
        while value.bit_length() > 12:
            value ^= 0b1111100100101 << (value.bit_length() - 13)
        bits = (self.version << 12) | value
        for index in range(18):
            bit = ((bits >> index) & 1) == 1
            row, col = index // 3, index % 3
            self.set(self.size - 11 + col, row, bit, is_function=True)
            self.set(row, self.size - 11 + col, bit, is_function=True)

    # -- maske seçimi -------------------------------------------------

    def penalty(self) -> int:
        """Standartta tanımlı dört okunabilirlik cezasının toplamı."""
        size = self.size
        grid = [[bool(cell) for cell in row] for row in self.cells]
        score = 0

        # Kural 1: aynı renkten 5 veya daha fazla ardışık modül
        for line in list(grid) + [list(column) for column in zip(*grid)]:
            run_value, run_length = line[0], 1
            for cell in line[1:]:
                if cell == run_value:
                    run_length += 1
                else:
                    if run_length >= 5:
                        score += 3 + (run_length - 5)
                    run_value, run_length = cell, 1
            if run_length >= 5:
                score += 3 + (run_length - 5)

        # Kural 2: 2x2 tek renk bloklar
        for row in range(size - 1):
            for col in range(size - 1):
                block = (grid[row][col], grid[row][col + 1], grid[row + 1][col], grid[row + 1][col + 1])
                if all(block) or not any(block):
                    score += 3

        # Kural 3: bulucu desene benzeyen 1:1:3:1:1 dizisi
        pattern_a = [True, False, True, True, True, False, True, False, False, False, False]
        pattern_b = list(reversed(pattern_a))
        for line in list(grid) + [list(column) for column in zip(*grid)]:
            for index in range(size - 10):
                window = line[index : index + 11]
                if window == pattern_a or window == pattern_b:
                    score += 40

        # Kural 4: koyu modül oranının %50'den sapması.
        # Oran kesirli hesaplanmalı; tam sayı bölmesi %45.5 gibi değerleri
        # aşağı yuvarlayıp eşiği yanlış tarafa geçirir ve yanlış maske seçilir.
        dark = sum(cell for row in grid for cell in row)
        percent = dark * 100.0 / (size * size)
        score += 10 * int(abs(percent - 50) / 5)
        return score


def _build(bits: List[int], version: int, level: str, mask: int) -> _Canvas:
    """Verilen maske ile tam bir sembol oluşturur."""
    canvas = _Canvas(version)
    canvas.build_patterns()
    canvas.place_data(bits)
    canvas.apply_mask(mask)
    canvas.write_format_info(level, mask)
    canvas.write_version_info()
    return canvas


def _data_bits(text: str, level: str) -> Tuple[List[int], int]:
    if level not in ("L", "M"):
        raise ValueError("desteklenen hata düzeltme seviyeleri: L, M")
    data = text.encode("utf-8")
    version = choose_version(len(data), level)
    codewords = _interleave(_encode_data(data, version, level), version, level)
    bits: List[int] = []
    for codeword in codewords:
        for shift in range(7, -1, -1):
            bits.append((codeword >> shift) & 1)
    return bits, version


def make_matrix(text: str, level: str = "M", mask: Optional[int] = None) -> List[List[bool]]:
    """Metni QR matrisine çevirir (``True`` = koyu modül).

    ``mask`` verilmezse sekiz maske denenir ve en düşük okunabilirlik cezasına
    sahip olan seçilir. Maske numarası format bitlerine yazıldığı için okuyucu
    hangi maskenin kullanıldığını kendisi çözer.
    """
    bits, version = _data_bits(text, level)

    if mask is not None:
        if not 0 <= mask <= 7:
            raise ValueError("maske 0-7 aralığında olmalı")
        canvas = _build(bits, version, level, mask)
        return [[bool(cell) for cell in row] for row in canvas.cells]

    best: Optional[Tuple[int, List[List[bool]]]] = None
    for candidate in range(8):
        canvas = _build(bits, version, level, candidate)
        score = canvas.penalty()
        if best is None or score < best[0]:
            best = (score, [[bool(cell) for cell in row] for row in canvas.cells])
    assert best is not None
    return best[1]


def choose_mask(text: str, level: str = "M") -> int:
    """Seçilecek maske numarasını döner (en düşük cezalı)."""
    bits, version = _data_bits(text, level)
    scores = [(_build(bits, version, level, mask).penalty(), mask) for mask in range(8)]
    return min(scores)[1]


# ---------------------------------------------------------------------------
# Çıktı biçimleri
# ---------------------------------------------------------------------------

def to_text(text: str, level: str = "M", quiet: int = 2, compact: bool = True) -> str:
    """QR kodu terminalde gösterilecek metne çevirir.

    ``compact`` modunda her satır karakteri iki modül satırını birlikte
    gösterir (▀ ▄ █). Terminal karakterleri yüksek olduğu için kod bu şekilde
    kare görünür ve ekrana sığar.
    """
    matrix = make_matrix(text, level)
    size = len(matrix)
    padded = [[False] * (size + 2 * quiet) for _ in range(quiet)]
    for row in matrix:
        padded.append([False] * quiet + list(row) + [False] * quiet)
    padded += [[False] * (size + 2 * quiet) for _ in range(quiet)]

    lines: List[str] = []
    if not compact:
        for row in padded:
            lines.append("".join("██" if cell else "  " for cell in row))
        return "\n".join(lines)

    if len(padded) % 2:
        padded.append([False] * len(padded[0]))
    for index in range(0, len(padded), 2):
        top, bottom = padded[index], padded[index + 1]
        line = []
        for upper, lower in zip(top, bottom):
            if upper and lower:
                line.append("█")
            elif upper:
                line.append("▀")
            elif lower:
                line.append("▄")
            else:
                line.append(" ")
        lines.append("".join(line))
    return "\n".join(lines)


def to_svg(text: str, level: str = "M", quiet: int = 2, scale: int = 8) -> str:
    """QR kodu SVG olarak döner (tarayıcıda göstermek için)."""
    matrix = make_matrix(text, level)
    size = len(matrix)
    total = (size + 2 * quiet) * scale
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="{total}" '
        f'viewBox="0 0 {total} {total}" shape-rendering="crispEdges">',
        f'<rect width="{total}" height="{total}" fill="#ffffff"/>',
        '<path fill="#000000" d="',
    ]
    for row_index, row in enumerate(matrix):
        for col_index, cell in enumerate(row):
            if cell:
                x = (col_index + quiet) * scale
                y = (row_index + quiet) * scale
                parts.append(f"M{x} {y}h{scale}v{scale}h-{scale}z")
    parts.append('"/></svg>')
    return "".join(parts)
