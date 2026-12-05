# HızlıAktar

**Aynı Wi-Fi ağındaki cihazlar arasında kablosuz, hızlı ve güvenilir dosya aktarımı.**

Dosyaları buluta yüklemeden, USB bellek taşımadan, internete çıkmadan doğrudan
cihazdan cihaza gönderir. Saf Python ile yazılmıştır ve **çalışmak için hiçbir ek
paket gerektirmez** — Python 3.9+ yeterlidir.

```
   Dizüstü                         Masaüstü
  ┌─────────┐   1. "orada kimse var mı?" (UDP)  ┌─────────┐
  │ gonder  │ ─────────────────────────────────▶│   al    │
  │         │ ◀───── 2. "ben buradayım" ────────│         │
  │         │ ═════ 3. TCP: dosyalar ══════════▶│         │
  └─────────┘                                   └─────────┘
```

---

## İçindekiler

- [Neden bu proje?](#neden-bu-proje)
- [Öne çıkan özellikler](#öne-çıkan-özellikler)
- [Kurulum](#kurulum)
- [Kullanım](#kullanım)
- [Nasıl çalışıyor?](#nasıl-çalışıyor)
- [Hız nereden geliyor?](#hız-nereden-geliyor)
- [Güvenilirlik nasıl sağlanıyor?](#güvenilirlik-nasıl-sağlanıyor)
- [Güvenlik](#güvenlik)
- [Proje yapısı](#proje-yapısı)
- [Testler](#testler)
- [Geliştirme sürecinde yapay zeka kullanımı](#geliştirme-sürecinde-yapay-zeka-kullanımı)
- [Bilinen sınırlar ve yol haritası](#bilinen-sınırlar-ve-yol-haritası)
- [Lisans](#lisans)

---

## Neden bu proje?

Telefondan bilgisayara 2 GB'lık bir video göndermek şaşırtıcı biçimde zahmetlidir:
WhatsApp sıkıştırır, e-posta boyut sınırı koyar, bulut hem yükleme hem indirme
süresi ister, USB kablosu her zaman yanınızda olmaz. Oysa iki cihaz zaten aynı
Wi-Fi ağında ve aralarında onlarca megabayt/saniyelik bir yol var.

HızlıAktar bu yolu kullanır. Üç tasarım hedefi vardır:

| Hedef | Nasıl |
|---|---|
| **Kablosuz** | UDP yayınıyla cihazlar birbirini kendiliğinden bulur; IP yazmak gerekmez. Telefon için tarayıcı portalı vardır, telefona hiçbir şey kurulmaz. |
| **Hızlı** | Ham TCP üzerinde 1 MiB'lık parçalar, kopyasız (`readinto`) okuma, büyütülmüş çekirdek tamponları, isteğe bağlı paralel akışlar. |
| **Güvenilir** | Her dosya için SHA-256 doğrulama, blok bazlı "kaldığı yerden devam", doğrulanana kadar `.hzpart` olarak yazma, PIN ile karşılıklı kimlik doğrulama. |

---

## Öne çıkan özellikler

- 🔍 **Otomatik cihaz keşfi** — `gonder` komutu ağdaki alıcıları kendi bulur.
- ✅ **SHA-256 bütünlük doğrulaması** — her dosya alıcıda yeniden özetlenir;
  özet uyuşmazsa dosya kabul edilmez ve yeniden denenir.
- ⏸️ **Kaldığı yerden devam** — aktarım kesilirse yarım dosya korunur. Yeniden
  bağlanıldığında alıcı, elindeki parçanın 4 MiB'lık bloklarını göndericinin
  blok özetleriyle karşılaştırır ve **kanıtlanmış** son doğru noktadan devam eder.
- 🔁 **Akıllı atlama** — karşı tarafta birebir aynı dosya varsa (aynı boyut *ve*
  aynı SHA-256) tekrar gönderilmez.
- 🛡️ **Veri kaybı yok** — aynı adlı farklı bir dosya varsa üzerine yazılmaz,
  `rapor (2).pdf` gibi yeni bir ad verilir (`--overwrite` ile değiştirilebilir).
- 🔐 **PIN ile karşılıklı doğrulama** — PIN ağa hiç çıkmaz (HMAC meydan
  okuma-yanıt). İsteğe bağlı **AES-256-GCM** şifreleme.
- 🚀 **Paralel akışlar** — `--streams 4` ile dosyalar dört TCP bağlantısına
  dağıtılır; özellikle çok sayıda küçük dosyada ve zayıf Wi-Fi'de belirgin fark yaratır.
- 📱 **Telefondan tek dokunuşla gönderim** — `telefon` komutu terminalde bir
  **QR kod** basar. Telefonun kamerasını tutarsın, gönderim sayfası açılır,
  parola sormaz. Adres yazmak ve PIN girmek yok.
- 🔑 **Adrese gömülü erişim anahtarı** — QR'ı görmeyen portala erişemez.
- 🧮 **QR kodu kendi ürettiğimiz** — hazır kütüphane yok; Reed-Solomon hata
  düzeltmesi dahil saf Python (`hizliaktar/qr.py`).
- 🖥️ **Üç arayüz** — komut satırı, tkinter grafik arayüz, telefon portalı.
- 🧩 **Sıfır zorunlu bağımlılık** — yalnızca Python standart kütüphanesi.
- 🧪 **119 otomatik test** — protokol, güvenlik, kaldığı yerden devam, QR
  doğruluğu, portal erişim denetimi ve uçtan uca aktarım dahil.

---

## Kurulum

### Gereken

- Python **3.9** veya üstü
- Grafik arayüz için `tkinter` (Windows ve macOS'ta Python ile birlikte gelir;
  Linux'ta `sudo apt install python3-tk`)

### Adımlar

```bash
git clone https://github.com/<kullanici-adiniz>/hizliaktar.git
cd hizliaktar
python -m hizliaktar --help
```

Kurulum gerektirmez; depoyu indirip doğrudan çalıştırabilirsiniz.
İsterseniz sisteme kurup kısa komut adını kullanabilirsiniz:

```bash
pip install -e .
hizliaktar al
```

### İsteğe bağlı: şifreleme

AES-256-GCM şifrelemesi (`--sifrele`) tek bir ek paket gerektirir:

```bash
pip install cryptography
```

Bu paket olmadan da program tam olarak çalışır; yalnızca şifreleme seçeneği devre dışı kalır.

---

## Kullanım

### 1. Telefondan dosya göndermek (en kolay yol)

Telefona hiçbir şey kurmadan, tek komutla:

```bash
python -m hizliaktar telefon
```

Terminalde bir QR kod ve adres çıkar:

```
  █▀▀▀▀▀█ ▀█▀▀█▀▄ ▀  ▄▀ █▀▀▀▀▀█
  █ ███ █ ▄▀▄▄▀▄▄▄█▀  █ █ ███ █
  █ ▀▀▀ █ █▀█▀▀▀▄▀▀▄ ▄█ █ ▀▀▀ █
  ▀▀▀▀▀▀▀ █▄█▄▀ ▀ ▀▄█▄▀ ▀▀▀▀▀▀▀
  ▀▄ ▄▀ ▀▀▀▀█ ▀▀█▄▄█▀ ▄██▀██▄▄█
       ... (kısaltıldı) ...

  HızlıAktar telefon portalı
  klasör  : .../alinanlar
  adres   : http://192.168.0.103:50507/?k=KNOWfbRr

  Telefonun kamerasını yukarıdaki QR koda tut, çıkan bağlantıyı aç.
```

**Telefonda yapılacak tek şey:** kamerayı QR koda tutmak, çıkan bağlantıya
dokunmak ve "Dosya seç ve gönder"e basmak. Parola sorulmaz — erişim anahtarı
QR'ın içindedir. Fotoğraf/video için ayrı bir "📷 Fotoğraf veya video çek"
düğmesi doğrudan kamerayı açar. Dosyalar `alinanlar` klasörüne düşer.

Anahtarı istemiyorsan (ev ağında herkese açık olsun):

```bash
python -m hizliaktar telefon --acik
```

### 2. Bilgisayarlar arası dosya almak

```bash
python -m hizliaktar al
```

```
HızlıAktar v1.0.0 - alıcı hazır
  cihaz adı : MASAUSTU
  klasör    : .../alinanlar
  dinlenen  : TCP 50506  ·  keşif UDP 50505
  güvenlik  : PIN yok (açık ağda önerilmez)
  adres     : 192.168.0.103:50506
  Durdurmak için Ctrl+C
```

Faydalı seçenekler:

| Seçenek | Anlamı |
|---|---|
| `-d, --dir KLASOR` | kayıt klasörü (öntanımlı `alinanlar`) |
| `--pin 246810` | bağlanmak için PIN zorunlu olsun |
| `-y, --yes` | gelen dosyaları sormadan kabul et |
| `--once` | tek aktarımdan sonra kapan |
| `--overwrite` | aynı adlı dosyaların üzerine yaz |
| `--no-announce` | ağda kendini duyurma (yalnızca IP ile bağlanılır) |

### 3. Dosya göndermek

```bash
# Ağdaki alıcıyı kendi bulsun:
python -m hizliaktar gonder video.mp4 belgeler/

# Belirli bir adrese, PIN ve 4 paralel akışla:
python -m hizliaktar gonder *.zip --hedef 192.168.0.103 --pin 246810 --akis 4

# Şifreli:
python -m hizliaktar gonder gizli.pdf --pin 246810 --sifrele
```

```
1 dosya · 200.0 MB → 192.168.0.103:50506
bağlandı: MASAUSTU
████████████████░░░░░░░░  64.2%  128.4 MB/200.0 MB  279.5 MB/s  kalan 00:01  [0/1]
  ✓ video.mp4
✔ 1 dosya gönderildi (200.0 MB), ortalama 279.5 MB/s
```

Klasör verirseniz özyinelemeli taranır ve ağaç yapısı karşı tarafta korunur.

### 4. Ağdaki cihazları listelemek

```bash
python -m hizliaktar bul
```

```
bu cihaz: 192.168.0.103 · 2 saniye taranıyor...
1 cihaz bulundu:
  MASAUSTU                     192.168.0.103:50506  Windows  [PIN gerekli, şifreleme var]
```

### 5. Portalın ayrıntılı seçenekleri

`telefon` komutu makul varsayılanlarla çalışır; daha fazla denetim için `web`:

| Seçenek | Anlamı |
|---|---|
| `-d, --dir KLASOR` | paylaşılacak klasör |
| `--pin 246810` | anahtar yerine tarayıcı parolası (kullanıcı adı `hizliaktar`) |
| `--anahtar ABC` | erişim anahtarını kendin belirle |
| `--acik` | anahtar kullanma |
| `--no-qr` | QR kodu gösterme |
| `--read-only` | göndermeyi kapat, yalnızca indirme |

`curl` ile de çalışır:

```bash
curl -T video.mp4 "http://192.168.0.103:50507/yukle/video.mp4?k=KNOWfbRr"
```

Tarayıcıda büyük QR görmek için: `http://192.168.0.103:50507/qr.svg`

### 6. Grafik arayüz

```bash
python -m hizliaktar arayuz
```

Üç sekme: **Gönder** (cihaz tarama, dosya/klasör seçme, paralel akış, şifreleme),
**Al** (klasör seçimi, canlı günlük, onay kutusu), **Telefon** (portalı başlat,
QR kodu pencerede göster, adresi kopyala).

---

## Nasıl çalışıyor?

### Keşif (UDP 50505)

Gönderici yerel ağa `DISCOVER` yayını atar, alıcılar adını ve TCP portunu içeren
`OFFER` yanıtını doğrudan (unicast) gönderir. Paket kaybına karşı yayın iki kez
tekrarlanır. mDNS/Zeroconf yerine düz UDP yayını seçilmiştir: harici paket
gerektirmez ve ev/okul ağlarında sorunsuz çalışır.

### Çerçeveleme (TCP 50506)

TCP bir bayt akışıdır; "mesaj" kavramı yoktur. Gönderilen 1 MiB karşı tarafa
parça parça ulaşabilir. Bu yüzden her mesaj sabit bir başlıkla sarılır:

```
+--------+------+----------+------------------+
| 'HZAK' | tür  | uzunluk  |   yük (payload)  |
| 4 bayt | 1 B  | 4 B (BE) |   uzunluk bayt   |
+--------+------+----------+------------------+
```

Kontrol mesajlarının yükü UTF-8 JSON'dur (okunabilir, genişletilebilir).
Veri mesajlarının yükü **ham dosya baytlarıdır** — base64 yok, JSON yok.
`'HZAK'` imzası yanlış porta bağlanan bir istemciyi anında ayırt eder.

### Aktarım akışı

```
Gönderici                                   Alıcı
    │                                         │
    │──── HELLO (sürüm, cihaz adı) ──────────▶│
    │◀─── CHALLENGE (rastgele nonce) ─────────│
    │──── AUTH (HMAC(anahtar, nonce)) ───────▶│  PIN'i doğrula
    │◀─── AUTH_OK (karşı HMAC kanıtı) ────────│  (karşılıklı doğrulama)
    │                                         │
    │──── MANIFEST (dosya adları, boyutlar) ─▶│  kullanıcıya sor
    │◀─── PLAN (kabul + özet istenen dosyalar)│  yarım/aynı dosyaları işaretle
    │──── BLOCK_HASHES (tam + blok SHA-256) ─▶│  elindeki parçayı doğrula
    │◀─── RESUME (her dosya için konum) ──────│
    │                                         │
    │──── FILE_START (indeks, konum) ────────▶│  .hzpart dosyasını aç
    │──── DATA × N (1 MiB ham bayt) ─────────▶│  yaz + SHA-256 güncelle
    │──── FILE_END (tam SHA-256) ────────────▶│  özeti karşılaştır
    │◀─── FILE_OK (doğrulandı mı?) ───────────│  doğruysa gerçek ada taşı
    │                                         │
    │──── DONE ──────────────────────────────▶│
```

### Telefon portalı ve QR kod

Telefon tarafında protokol yoktur; düz HTTP kullanılır:

1. `telefon` komutu rastgele bir **erişim anahtarı** üretir ve adrese gömer:
   `http://192.168.0.103:50507/?k=KNOWfbRr`
2. Bu adres bir QR koda çevrilip terminale basılır.
3. Telefon adresi açtığında sunucu anahtarı doğrular, bir çerez bırakır ve
   adresi temizlemek için `/` adresine yönlendirir. Sonraki istekler çerezle
   geçer; anahtar tarayıcı geçmişinde kalmaz.
4. Dosya seçilince JavaScript `PUT /yukle/<ad>` ile dosyayı **doğrudan gövdede**
   gönderir. Multipart ayrıştırma yoktur: sunucu veriyi belleğe değil
   doğrudan diske akıtır ve yüzde göstergesi gerçek yükleme ilerlemesini
   gösterir.

**QR kod neden kendi kodumuz?** Hazır bir kütüphane `pip install` gerektirirdi
ve projenin "indir ve çalıştır" özelliğini bozardı. `hizliaktar/qr.py` QR
kodu beş aşamada sıfırdan üretir:

1. **Kodlama** — byte modunda bitlere çevirme, dolgu baytları
2. **Hata düzeltme** — Reed-Solomon kod kelimeleri, GF(256) üzerinde
   (toplama XOR, çarpma logaritma tabloları ile)
3. **Serpiştirme** — veri ve düzeltme kelimelerini bloklara bölüp karıştırma,
   böylece tek bölgedeki hasar tüm bloklara dağılır
4. **Yerleşim** — bulucu/zamanlama/hizalama desenleri, veri bitlerinin
   zikzak çizilerek doldurulması, format bilgisi (BCH kodlu)
5. **Maskeleme** — sekiz maske denenir, standarttaki dört okunabilirlik
   cezası hesaplanır, en düşük cezalı seçilir

Destek kapsamı: sürüm 1-10, hata düzeltme seviyesi L ve M. Bir yerel ağ
adresi (~40 karakter) için fazlasıyla yeterlidir.

---

## Hız nereden geliyor?

Ölçüm (aynı makinede, geri döngü arayüzü, 200 MB tek dosya, 4 paralel akış):
**279 MB/s** gönderme hızı. Gerçek Wi-Fi'de hızı ağ belirler — amaç, yazılımın
ağı darboğaz olmaktan çıkarmasıdır.

1. **Ham bayt yolu.** Dosya içeriği hiçbir noktada metne çevrilmez. Base64
   kodlama olsaydı aktarılan veri %33 büyürdü.
2. **Kopyasız okuma.** Her parça için yeni bir `bytes` nesnesi ayırmak yerine
   tek bir 1 MiB'lık tampon ayrılır ve `handle.readinto(view)` ile doldurulur.
   200 MB'lık bir dosyada bu, 200 ayrı bellek ayırma işleminden kurtulmak demektir.
3. **Büyük çekirdek tamponları.** `SO_SNDBUF` / `SO_RCVBUF` 4 MiB'a çıkarılır.
   Wi-Fi'de gecikme yüksek olduğu için küçük tampon TCP penceresini daraltır
   ve bant genişliği boşa gider.
4. **`TCP_NODELAY`.** Nagle algoritması kapatılır; küçük kontrol mesajları
   gönderilmek için beklemez.
5. **Paralel akışlar.** `--akis N` ile N ayrı TCP bağlantısı kurulur. Tek bir
   bağlantı paket kaybında pencereyi yarıya düşürür; birden fazla bağlantı
   hattı daha dolu tutar. Dosyalar "en büyüğü en boş akışa" kuralıyla dağıtılır.
6. **Gereksiz okumadan kaçınma.** Özet, aktarım *sırasında* hesaplanır; dosya
   iki kez okunmaz. Blok özetleri yalnızca alıcı "bunun bir kısmı/aynısı bende
   var" dediğinde, yalnızca o dosyalar için hesaplanır.

---

## Güvenilirlik nasıl sağlanıyor?

Bir dosya aktarıcısında en kötü senaryo, **bozuk dosyanın sağlam görünmesidir.**
Buna karşı dört katman vardır:

**1. Uçtan uca SHA-256.** Gönderici dosyayı okurken özetini hesaplar ve sonunda
`FILE_END` ile yollar. Alıcı da yazarken kendi özetini hesaplar. İkisi
uyuşmazsa dosya **kabul edilmez**, yarım veri silinir ve dosya yeniden denenir.

**2. `.hzpart` + atomik yeniden adlandırma.** Gelen veri `video.mp4.hzpart`
adına yazılır. Yalnızca boyut *ve* özet doğrulandıktan sonra `os.replace` ile
`video.mp4` adına taşınır. Aktarım yarıda kesilirse klasörde asla tamam
görünümlü yarım bir dosya kalmaz.

**3. Blok bazlı kaldığı yerden devam.** "Boyut aynıysa devam et" tahmine
dayanır ve yanlış dosyayı birleştirebilir. Bunun yerine gönderici her 4 MiB
için ayrı bir SHA-256 yollar; alıcı elindeki parçanın bloklarını tek tek
doğrular ve **ilk bozuk bloğun başına kadar** olan kısmı kullanır:

```
.hzpart dosyası:  [blok 0 ✓][blok 1 ✓][blok 2 ✗][yarım blok 3]
                                      ▲
                          buradan devam (8 MiB)
```

Son blok tamamlanmamışsa doğrulanamaz, bu yüzden hesaba katılmaz.

**4. Yazmayı diske zorlama.** Dosya kapatılmadan `os.fsync` çağrılır; işletim
sistemi tamponunda bekleyen veri, "tamam" demeden önce diske iner.

Ek olarak: `fsync`, kısmi `recv` döngüleri, bağlantı kopmalarında yeniden
deneme (`--retries`), bildirilen boyuttan fazla veri gönderilmesine karşı koruma.

---

## Güvenlik

Aynı Wi-Fi ağındaki herkes alıcınıza bağlanmayı deneyebilir. Alınan önlemler:

- **PIN ağa hiç çıkmaz.** Alıcı rastgele bir `nonce` yollar, gönderici
  `HMAC-SHA256(anahtar, "client" + nonce)` hesaplar. Anahtar, PIN'den
  PBKDF2-HMAC-SHA256 ile **200.000 turda** türetilir; 6 haneli bir PIN'i kaba
  kuvvetle denemek pahalı hale gelir. Nonce her bağlantıda değiştiği için
  kaydedilen bir trafik tekrar oynatılamaz.
- **Karşılıklı doğrulama.** Alıcı da farklı bir etiketle (`"server" + nonce`)
  kanıt üretir; böylece gönderici yanlış/sahte bir cihaza dosya yollamadığını
  anlar. Karşılaştırmalar `hmac.compare_digest` ile sabit zamanlıdır.
- **Dizin dışına çıkma (path traversal) engeli.** Dosya adlarını karşı taraf
  belirler. `..\..\Windows\system32\x.dll` gibi adlar reddedilir; sürücü
  harfleri, kontrol karakterleri ve Windows'un ayrılmış adları (`CON`, `COM1`…)
  etkisizleştirilir. Çözülen yol hedef klasörün dışına taşarsa aktarım durur.
- **Üzerine yazmama.** Öntanımlı davranış, var olan bir dosyayı asla
  değiştirmemektir.
- **Kullanıcı onayı.** `--yes` verilmediyse her aktarım için gönderen cihaz,
  dosya sayısı ve boyut gösterilip onay istenir.
- **Kaynak sınırları.** Kontrol mesajları ve veri parçaları için üst sınır
  vardır; kötü niyetli bir istemci belleği şişiremez.
- **Sessiz port çakışması yok.** Windows'ta `SO_REUSEADDR` iki sürecin aynı
  portu paylaşmasına izin verir; bu durumda istekler rastgele dağılır ve
  anlaşılmaz hatalar çıkar. Bu yüzden Windows'ta `SO_EXCLUSIVEADDRUSE`
  kullanılır: ikinci bir portal ya da alıcı açık bir hata verir.
- **İsteğe bağlı AES-256-GCM.** Her parça kendi doğrulama etiketiyle gelir;
  değiştirilmiş bir parça çözülemez. Oturum anahtarı PIN *ve* nonce'dan
  türetilir, yani her bağlantıda farklıdır. Nonce sayaç tabanlıdır ve asla
  tekrar etmez.

> **Dürüst sınır:** PIN verilmezse kimlik doğrulama yapılmaz. Ortak/açık
> ağlarda `--pin` kullanın. Şifreleme olmadan veri ağda açık gider — ev ağında
> sorun değildir, kafe Wi-Fi'sinde `--sifrele` tercih edin.

---

## Proje yapısı

```
hizliaktar/
├── protocol.py    çerçeveleme, mesaj türleri, soket ayarları       (212 satır)
├── crypto.py      PBKDF2, HMAC meydan okuma-yanıt, AES-256-GCM     (118 satır)
├── discovery.py   UDP yayınıyla cihaz keşfi                        (260 satır)
├── transfer.py    dosya tarama, SHA-256/blok özetleri, yol          (325 satır)
│                  güvenliği, ilerleme ve hız hesabı
├── qr.py          QR kod üreticisi: Reed-Solomon, yerleşim,         (563 satır)
│                  maskeleme; terminal ve SVG çıktısı
├── sender.py      gönderici: paralel akışlar, manifest, akış        (444 satır)
├── receiver.py    alıcı: çok iş parçacıklı sunucu, onay, kaldığı    (637 satır)
│                  yerden devam, doğrulama, atomik taşıma
├── cli.py         komut satırı arayüzü, ilerleme çubuğu             (559 satır)
├── gui.py         tkinter arayüz (QR'ı Canvas'a çizer)              (593 satır)
└── webportal.py   telefon portalı (HTTP, token, Range, PUT)         (639 satır)

tests/
├── test_protocol.py    çerçeveleme + kriptografi            (16 test)
├── test_transfer.py    özetleme, yol güvenliği, dağıtım     (26 test)
├── test_uctan_uca.py   gerçek soketlerle uçtan uca aktarım  (27 test)
├── test_qr.py          QR doğruluğu + çözücüyle geri okuma  (23 test)
└── test_portal.py      portal erişim denetimi ve yükleme    (27 test)
```

Toplam yaklaşık 4.400 satır uygulama kodu ve 1.250 satır test.

Katmanlar tek yönlü bağımlıdır: `protocol`/`crypto`/`transfer` alt katmandır,
`sender`/`receiver` bunların üzerine oturur, `cli`/`gui`/`webportal` en üstte
yer alır. Bu yüzden arayüzlerden biri değişse çekirdek etkilenmez.

---

## Testler

```bash
python -m unittest discover -s tests -t .
```

```
Ran 119 tests in 10.3s
OK
```

Testler yalnızca "mutlu yol"u değil, bozulma senaryolarını da kapsar:

- yanlış PIN, eksik PIN, sahte alıcı
- dizin dışına çıkma denemesi (`../../kacak.txt`)
- yanlış SHA-256 gönderilmesi → dosya oluşmamalı
- bildirilen boyuttan fazla veri gönderilmesi
- bozuk, yarı bozuk ve tamamlanmış `.hzpart` dosyaları
- aynı boyutta farklı içerik (veri kaybı olmaması)
- Türkçe karakterli dosya adları, boş dosya, klasör ağacı, 4 paralel akış
- portalda anahtarsız/yanlış anahtarlı erişim, çerez akışı, Range istekleri
- QR kodun bağımsız bir kütüphaneyle **modül modül** karşılaştırılması
  (sürüm 1-10, L ve M seviyeleri, sekiz maskenin her biri) ve üretilen
  kodun bir QR **çözücüsüyle** geri okunarak metnin aynı çıkması

QR ve portal testlerinin bir kısmı isteğe bağlı paketler ister
(`qrcode` referans olarak, `opencv-python-headless` çözücü olarak). Kurulu
değillerse o testler atlanır, geri kalan her şey çalışır:

```bash
pip install qrcode opencv-python-headless cryptography
```

---

## Geliştirme sürecinde yapay zeka kullanımı

Bu proje **Claude (Anthropic)** ile birlikte geliştirilmiştir. Süreç,
yapay zekânın hangi aşamada ne işe yaradığıyla birlikte
[AI_KULLANIMI.md](AI_KULLANIMI.md) dosyasında ayrıntılı anlatılmıştır. Kısaca:

| Aşama | Yapay zekânın katkısı |
|---|---|
| Fikir ve kapsam | "Hangi proje hem öğretici hem gösterilebilir olur?" tartışması; dosya aktarıcısında *hangi* zor problemlerin olduğunun çıkarılması (çerçeveleme, devam, doğrulama). |
| Tasarım | Protokol mesajlarının belirlenmesi; "boyut karşılaştırma" yerine **blok bazlı doğrulama** fikrinin tartışılarak seçilmesi. |
| Kodlama | Modüllerin yazılması; `recv_into_exact` gibi hataya açık döngülerin doğru kurulması; tkinter'ın tek iş parçacığı kuralına uygun kuyruk tasarımı; QR kodun standarda göre sıfırdan yazılması. |
| Hata ayıklama | Başarısız el sıkışmada sızan soketin bulunup kapatılması; Windows konsolunda Türkçe karakter bozulmasının UTF-8 ayarıyla çözülmesi; QR'daki üç hatanın (format bitlerinin transpoze yerleşimi, dolgu baytı sırası, ceza kuralının tam sayı bölmesi) referansla karşılaştırarak bulunması. |
| Test | Saldırı senaryolarının (traversal, yanlış özet, boyut taşması) teste dönüştürülmesi; QR'ın bağımsız kütüphane ve gerçek çözücüyle doğrulanması. |
| Belgeleme | Bu README ve kod içi açıklamaların yazılması. |

Yapay zeka bir **yardımcı** olarak kullanılmıştır; mimari kararlar
(UDP yayını mı mDNS mi, blok doğrulama mı boyut karşılaştırma mı, şifrelemenin
zorunlu mu isteğe bağlı mı olacağı) tartışılarak verilmiş ve her kod parçası
çalıştırılıp test edilerek doğrulanmıştır.

---

## Bilinen sınırlar ve yol haritası

**Şu anki sınırlar**

- Yalnızca IPv4. UDP keşfi `/24` yayın adresleri varsayar.
- Keşif yayınının geçmesi için güvenlik duvarı izni gerekebilir (Windows ilk
  çalıştırmada sorar). İzin verilmezse `--hedef IP` ile doğrudan bağlanılır.
- PIN verilmezse kimlik doğrulama yoktur.
- Sembolik bağlantılar (symlink) izlenmez, atlanır.
- Boş klasörler aktarılmaz (yalnızca dosyalar gönderilir).

**Yol haritası**

- [ ] Sıkıştırılabilir dosyalar için akış sıkıştırma (zlib), içerik türüne göre
- [ ] Android/iOS için küçük bir istemci (protokol zaten belgeli)
- [ ] Sürükle-bırak desteği (tkdnd ile grafik arayüzde)
- [ ] IPv6 ve mDNS desteği
- [ ] Panoya kopyalanan metni/görüntüyü gönderme

Katkılar memnuniyetle karşılanır: hata bildirimi veya pull request açabilirsiniz.

---

## Lisans

[MIT](LICENSE) — özgürce kullanabilir, değiştirebilir ve dağıtabilirsiniz.
