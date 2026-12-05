"""
HızlıAktar - Güvenlik katmanı.

İki ayrı işi vardır:

1. **Kimlik doğrulama (her zaman açık, PIN verildiyse).**
   Aynı Wi-Fi ağındaki herkes alıcıya bağlanabilir. PIN'i ağda açıkça
   göndermek yerine *meydan okuma-yanıt* (challenge-response) kullanırız:
   alıcı rastgele bir ``nonce`` yollar, gönderici ``HMAC(anahtar, nonce)``
   hesaplayıp sonucu yollar. PIN hiçbir zaman ağa çıkmaz ve kaydedilen bir
   trafik tekrar oynatılamaz (nonce her bağlantıda değişir).

   Doğrulama **karşılıklıdır**: alıcı da farklı bir etiketle kanıt üretir,
   böylece gönderici "yanlış/sahte cihaza mı bağlandım?" sorusunu yanıtlar.

2. **Şifreleme (isteğe bağlı).**
   ``cryptography`` paketi kuruluysa AES-256-GCM ile parça parça şifreleme
   yapılabilir. GCM aynı anda gizlilik ve bütünlük sağlar; her parça kendi
   doğrulama etiketiyle (tag) gelir, değiştirilmiş bir parça çözülemez.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from functools import lru_cache

#: PBKDF2 tuzu. Sabit olması sorun değil; amacı ortak bir "alan" (domain)
#: belirlemek ve genel amaçlı hazır tablolarla çakışmayı önlemek.
PBKDF2_SALT = b"hizliaktar/v1/pin"
#: Tur sayısı. 6 haneli PIN'in kaba kuvvetle denenmesini pahalı hale getirir.
PBKDF2_ROUNDS = 200_000

#: AES-GCM doğrulama etiketi boyutu
TAG_SIZE = 16
#: GCM nonce boyutu
NONCE_SIZE = 12

try:  # şifreleme isteğe bağlıdır, çekirdek stdlib ile çalışır
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    AES_AVAILABLE = True
except Exception:  # pragma: no cover - paketin yokluğu normal bir durum
    AESGCM = None  # type: ignore[assignment]
    AES_AVAILABLE = False


@lru_cache(maxsize=16)
def derive_key(secret: str) -> bytes:
    """PIN / paroladan 32 baytlık anahtar üretir (PBKDF2-HMAC-SHA256).

    ``lru_cache`` sayesinde paralel akışlarda aynı PIN için pahalı türetme
    yalnızca bir kez yapılır.
    """
    if not secret:
        raise ValueError("PIN boş olamaz")
    return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), PBKDF2_SALT, PBKDF2_ROUNDS, 32)


def new_nonce(nbytes: int = 24) -> str:
    """Bağlantıya özgü rastgele nonce (onaltılık metin)."""
    return secrets.token_hex(nbytes)


def make_proof(key: bytes, nonce: str, label: bytes) -> str:
    """``HMAC-SHA256(key, label + nonce)`` kanıtını üretir."""
    return hmac.new(key, label + nonce.encode("ascii"), hashlib.sha256).hexdigest()


def check_proof(key: bytes, nonce: str, label: bytes, given: str) -> bool:
    """Kanıtı sabit zamanlı karşılaştırır (zamanlama saldırısına kapalı)."""
    if not isinstance(given, str):
        return False
    return hmac.compare_digest(make_proof(key, nonce, label), given)


def generate_pin(length: int = 6) -> str:
    """Kriptografik olarak güvenli rastgele PIN üretir."""
    return "".join(secrets.choice("0123456789") for _ in range(length))


def session_key(key: bytes, nonce: str) -> bytes:
    """PIN anahtarı + nonce'dan oturuma özel şifreleme anahtarı türetir.

    Böylece her bağlantı farklı bir AES anahtarı kullanır; aynı PIN'le yapılan
    iki aktarım birbirinin anahtarını paylaşmaz.
    """
    return hashlib.sha256(key + nonce.encode("ascii") + b"|hizliaktar-stream").digest()


class StreamCipher:
    """Sayaç tabanlı nonce ile AES-256-GCM akış şifreleyici.

    Her parça için nonce = 12 baytlık artan sayaç. Sayaç asla tekrar etmediği
    için GCM'in "nonce'u tekrar kullanma" kuralı sağlanır. Gönderme ve alma
    sayaçları ayrıdır; tek yönlü veri akışında gönderenin ``seal`` sayacı,
    alıcının ``open`` sayacıyla birebir eşleşir.
    """

    def __init__(self, key: bytes) -> None:
        if not AES_AVAILABLE:  # pragma: no cover
            raise RuntimeError("şifreleme için 'cryptography' paketi gerekli")
        self._aes = AESGCM(key)
        self._send_counter = 0
        self._recv_counter = 0

    def seal(self, data: bytes) -> bytes:
        """Parçayı şifreler, sonuna 16 baytlık doğrulama etiketi ekler."""
        nonce = self._send_counter.to_bytes(NONCE_SIZE, "big")
        self._send_counter += 1
        return self._aes.encrypt(nonce, data, None)

    def open(self, data: bytes) -> bytes:
        """Parçayı çözer. Etiket uyuşmazsa istisna yükseltir."""
        nonce = self._recv_counter.to_bytes(NONCE_SIZE, "big")
        self._recv_counter += 1
        return self._aes.decrypt(nonce, data, None)
