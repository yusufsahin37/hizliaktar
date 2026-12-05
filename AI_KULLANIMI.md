# Geliştirme sürecinde yapay zeka kullanımı

Bu belge, HızlıAktar projesinin yapay zeka (**Claude / Anthropic**) ile birlikte
nasıl geliştirildiğini adım adım anlatır. Ödevin zorunlu şartı olan "yapay zekayı
verimli bir yardımcı olarak kullanma" kısmının kaydıdır.

Temel yaklaşım şuydu: **yapay zeka kod yazdı, ben ne yazdığına ve neden öyle
yazdığına karar verdim.** Üretilen her parça çalıştırıldı, test edildi ve
anlaşılmayan yerler "bu satır tam olarak ne yapıyor?" diye sorularak açıldı.

---

## 1. Fikir aşaması

**Sorduğum:** Programlamaya Giriş dersi için hem öğretici hem sunumda canlı
gösterilebilir bir Python projesi ne olabilir?

Birkaç seçenek tartışıldı (not uygulaması, oyun, dosya aktarıcısı). Dosya
aktarıcısında karar kılınmasının sebebi, yapay zekânın şu soruyu açması oldu:

> "Bir dosya aktarıcısı yüzeyde basit görünür ama içinde gerçek bilgisayar
> bilimi problemleri var: TCP'de mesaj sınırı olmaması, yarıda kesilen
> aktarımın nasıl sürdürüleceği, verinin bozulmadığının nasıl kanıtlanacağı.
> Sunumda bunların her biri anlatılabilir bir hikâye."

Bu, "dosya kopyalayan bir betik" ile "protokol tasarlayan bir proje" arasındaki
farkı görmemi sağladı ve kapsamı belirledi.

## 2. Tasarım aşaması — en çok işe yaradığı yer

Burada yapay zeka kod yazmaktan çok **seçenekleri karşılaştırmak** için kullanıldı.
Üç önemli karar:

**a) Cihaz keşfi: mDNS/Zeroconf mı, düz UDP yayını mı?**
Zeroconf daha "doğru" çözüm ama `pip install zeroconf` gerektiriyor. Projenin
"indir ve çalıştır" olması önemliydi, bu yüzden standart kütüphaneyle UDP
yayını seçildi. Karşılığında IPv6 ve mDNS desteğinden vazgeçildi — bu ödünç
README'de açıkça yazılı.

**b) Kaldığı yerden devam: boyut karşılaştırma mı, blok özeti mi?**
İlk aklıma gelen "yarım dosya 40 MB, o zaman 40. MB'tan devam et" idi.
Yapay zekaya bunun ne zaman yanlış sonuç verdiğini sordum. Verdiği karşı örnek
belirleyici oldu: hedef klasörde aynı adlı *başka* bir dosyanın yarısı
duruyorsa, bu yöntem iki farklı dosyayı birleştirir ve ortaya sessizce bozuk
bir dosya çıkar. Bunun üzerine her 4 MiB için ayrı SHA-256 gönderen ve alıcıda
blok blok doğrulayan tasarıma geçildi. `verify_prefix` fonksiyonu bu kararın
sonucudur.

**c) Şifreleme zorunlu mu olsun?**
Zorunlu olsa `cryptography` paketi zorunlu bağımlılık olurdu. Çözüm: kimlik
doğrulama her zaman standart kütüphaneyle (HMAC), şifreleme ise isteğe bağlı.

## 3. Kodlama aşaması

Modüller alttan yukarı yazdırıldı: `protocol` → `crypto` → `transfer` →
`sender`/`receiver` → `cli`/`gui`/`webportal`.

Yapay zekânın belirgin biçimde zaman kazandırdığı yerler:

- **`recv_into_exact` döngüsü.** TCP'de `recv` istediğinizden az bayt
  döndürebilir. Bunu bilmeden yazılan kod, küçük dosyalarda çalışıp büyük
  dosyalarda bozulur — fark edilmesi çok zor bir hatadır. Yapay zeka hem doğru
  döngüyü kurdu hem de bunu doğrulayan testi yazdı
  (`test_recv_into_exact_handles_partial_reads`: veri 7.000 baytlık parçalar
  hâlinde gönderilir, okuma yine de tam olmalıdır).
- **tkinter'ın tek iş parçacığı kuralı.** Arayüzü ağ işlemleri kilitlemesin
  diye `threading` gerekiyor, ama tkinter widget'larına yalnızca ana iş
  parçacığından dokunulabilir. Önerilen `queue.Queue` + `after(100, ...)`
  deseni bu çelişkiyi çözdü.
- **Yol güvenliği.** Karşı tarafın gönderdiği dosya adının tehlikeli olabileceği
  (`..\..\Windows\...`) ve Windows'ta `CON`, `COM1` gibi ayrılmış adların sorun
  yarattığı yapay zeka tarafından hatırlatıldı; `sanitize_rel` bu yüzden var.

Bilinçli olarak **reddettiğim** öneriler de oldu: `socket.sendfile` ile
"sıfır kopya" gönderim önerildi, ancak Windows'ta CPython bunu zaten normal
gönderim döngüsüne düşürdüğü için tek kazanç kodun karmaşıklaşması olurdu.
`readinto` + `sendall` yolunda kalındı.

## 4. Hata ayıklama — yapay zekanın hata yaptığı ve düzelttiği yerler

Bu bölüm önemli, çünkü süreç ilk seferde çalışmadı:

| Sorun | Nasıl ortaya çıktı | Çözüm |
|---|---|---|
| `tests` klasörü içe aktarılamıyor | `unittest discover` "Start directory is not importable" hatası verdi | `tests/__init__.py` eklendi |
| Testlerde `ResourceWarning: unclosed socket` | Yanlış PIN testlerinde soket açık kalıyordu: alıcı hata gönderince `recv_control` istisna atıyor ve `sock.close()` satırına hiç ulaşılmıyordu | El sıkışma `_handshake` olarak ayrıldı ve `try/except BaseException` ile sarıldı; hangi adımda hata olursa olsun soket kapanıyor |
| Türkçe karakterler bozuk görünüyordu (`HÄ±zlÄ±Aktar`) | Çıktı bir dosyaya yönlendirilince Windows'un ANSI kod sayfası devreye giriyordu | `setup_console()` eklendi: `SetConsoleOutputCP(65001)` + akışların UTF-8'e yeniden yapılandırılması |
| Blok doğrulamada ince bir mantık hatası riski | Bozuk bloğu tam özete eklemeden geri alma yolu yoktu | Her blok önce ayrı özetlenir, **doğrulandıktan sonra** tam özete eklenir |

Son iki satır, yapay zekânın ürettiği kodu olduğu gibi kabul etmemenin neden
gerekli olduğunu gösteriyor: ikisi de testler çalıştırılmadan görünmeyen
sorunlardı.

## 4b. İkinci tur: telefondan gönderimi basitleştirmek

İlk sürümü denedikten sonra telefon tarafının fazla adımlı olduğunu gördüm:
adresi elle yazmak, sonra tarayıcının parola kutusunu doldurmak. Yapay zekâya
"bunu tek dokunuşa nasıl indiririm?" diye sordum. Çıkan çözüm iki parçalı
oldu: adrese gömülü **erişim anahtarı** (parola kutusu kalkar) ve terminale
basılan bir **QR kod** (adres yazmak kalkar).

QR kodu için hazır kütüphane (`qrcode`) yerine sıfırdan yazmaya karar verdim,
çünkü projenin "ek paket gerektirmez" özelliği benim için önemliydi. Bu, tüm
projenin en zor kısmı oldu ve iyi bir hata ayıklama örneği çıkardı.

**Doğrulama stratejisi.** "QR kod üretildi, herhalde doğrudur" denemez; yanlış
bir QR hiç okunmaz. İki bağımsız doğrulama kurdum:
1. `qrcode` kütüphanesini **yalnızca testte** kullanıp matrisi modül modül
   karşılaştırmak,
2. OpenCV'nin QR **çözücüsüyle** ürettiğimiz kodu geri okuyup metnin aynı
   çıktığını görmek.

İlk çalıştırmada 383 modül farklıydı. Hatayı tek seferde bulmak yerine
farkların *nerede* olduğunu yazdıran küçük bir teşhis betiği yazdım; sorunlar
sırayla ortaya çıktı:

| Sorun | Nasıl bulundu | Sebep |
|---|---|---|
| Sürümler uyuşmuyordu | referans 25x25, bizimki 29x29 | Referans kütüphane veriyi alfanumerik/sayısal parçalara bölerek optimize ediyordu, biz yalnız byte modu kullanıyoruz. Hata değil; karşılaştırmada referansı byte moduna zorlamak gerekti. |
| 21 farkın tamamı format alanındaydı | teşhis betiği farkları alanlara göre grupladı | Format bilgisinin iki kopyası **satır/sütun olarak terstir**: bizim satır 8'imiz referansın sütun 8'iydi. Kaynak olarak aldığım imzada ilk parametre sütundu, bende satır. |
| Sürüm 1 doğru, sürüm 3 tamamen yanlış | sürümleri tek tek tarayınca ortaya çıktı | Dolgu baytları `0xEC` yerine `0x11` ile başlıyordu. Sıra, kod kelimesi sayısının tekliğine bağlanmıştı; sürüm 1'de bu sayı çift olduğu için hata **tesadüfen** görünmüyordu. |
| Bazı sürümlerde farklı maske seçiliyordu | farklarda "FORMAT: 14" deseni | Maske seçimi politikası farkı: biz cezayı gerçek format bitleri yazıldıktan sonra hesaplıyoruz (standardın yaklaşımı), referans kütüphane format alanını sıfır kabul ediyor. **Bu bir hata değil** — kullanılan maske format bitlerine yazıldığı için okuyucu onu kendisi çözer. |

Son satır önemli bir ders oldu: referansla fark, otomatik olarak "benim kodum
yanlış" demiyor. Doğru tepki, farkın *sebebini* anlayıp testi yeniden
tasarlamak oldu — maskeyi sabitleyip karşılaştırmak (kodlamanın doğruluğunu
kanıtlar) ve ayrıca gerçek bir çözücüyle okumak (okunabilirliği kanıtlar).

## 4c. Gerçek kullanımda çıkan hata: sessiz port çakışması

Projeyi telefonla ilk denediğimde "Erişim anahtarı geçersiz" hatası aldım.
Anahtar doğruydu, QR doğruydu; yine de olmuyordu. Hatayı bulmamı sağlayan şey
portalın kendi erişim kaydı oldu:

```
192.168.0.122 "GET /?k=nkZI-5H5 HTTP/1.1" 403 -
192.168.0.122 "GET /?k=WZuyuQn8 HTTP/1.1" 403 -
```

Telefon iki farklı anahtarla gelmişti, portal ise üçüncü bir anahtar
bekliyordu. `netstat` durumu netleştirdi:

```
TCP  0.0.0.0:50507  LISTENING  13264
TCP  0.0.0.0:50507  LISTENING   8256
```

**İki süreç aynı portu birlikte dinliyordu.** Sebep, `SO_REUSEADDR` seçeneğinin
Linux ve Windows'ta farklı anlama gelmesi:

- POSIX'te: kapanmış bir sunucunun portunu TIME_WAIT beklemeden yeniden
  açmaya yarar; başka bir sürecin aynı porta bağlanmasına **izin vermez**.
- Windows'ta: başka bir süreç aynı adrese **sessizce** bağlanabilir ve gelen
  bağlantılar süreçler arasında paylaşılır.

Yani ikinci portalı başlattığımda "port kullanımda" hatası almamıştım; istekler
rastgele iki portal arasında dağılıyor, yarısı yanlış anahtar bekleyen sürece
düşüyordu. Çözüm, Windows'ta `SO_EXCLUSIVEADDRUSE` kullanmak oldu
(`protocol.set_address_reuse`); artık ikinci portal açık bir hata veriyor:

```
Portal açılamadı: [WinError 10048] ...
  50507 portu kullanımda görünüyor. Muhtemelen başka bir portal
  hâlâ çalışıyor. Onu Ctrl+C ile kapat ya da farklı bir port seç:
      python -m hizliaktar telefon --port 50508
```

Bu, projede **yapay zekânın yazdığı kodun testlerden geçmesine rağmen gerçek
kullanımda bozulduğu** tek örnek oldu ve iyi bir ders verdi: testler aynı
süreç içinde `port=0` kullandığı için iki ayrı sürecin çakışması hiç
denenmemişti. Düzeltmeyle birlikte bu senaryo için de test yazdım
(`PortConflictTest`, `ReceiverPortConflictTest`). Aynı hata dosya alıcısında
da vardı; iki alıcı aynı portta sessizce çalışabiliyordu.

Yan çıktı olarak iki küçük kusur daha düzeltildi: port dolu olduğunda soketin
sızması ve anahtar hatası mesajının sebebi açıklamaması (artık "portal
yeniden başlatıldı" ve "birden fazla portal çalışıyor" ihtimallerini sayıyor).
Ayrıca anahtar yalnızca çereze değil sayfaya da gömülüyor; bazı uygulama içi
tarayıcılar çerez tutmadığı için bu, akışı daha dayanıklı hale getirdi.

## 4d. Portalın yükleme hatası

Bu turda bulunan bir kusur daha: portal, reddedilen bir yüklemede istek
gövdesini okumadan hata dönüyordu. İstemci göndermeye devam ettiği için
bağlantı sıfırlanıyor ve telefon hata mesajını hiç görmüyordu. Çözüm, hata
yanıtından önce gövdeyi makul bir sınıra kadar boşaltmak oldu
(`_drain_body`). Bunu da testler yakaladı: Windows'ta `ConnectionAbortedError`
olarak düştü.

## 5. Test aşaması

Yapay zekaya "bu kodu nasıl kırarsın?" diye soruldu ve verdiği senaryolar
teste dönüştürüldü:

- `../../kacak.txt` adlı dosya göndererek hedef klasörün dışına yazma denemesi
- doğru veriyi gönderip **yanlış** SHA-256 bildirme (dosya oluşmamalı)
- 10 bayt bildirip 100 bayt gönderme (bağlantı kesilmeli)
- bozuk / yarı bozuk / tamamlanmış `.hzpart` dosyaları
- aynı boyutta farklı içerik (var olan dosya korunmalı)

Toplam 119 test; tamamı geçiyor.

## 6. Sunumda anlatacaklarım

Kodun hangi kısmını neden yazdığımı açıklayabilmem değerlendirmenin temel
kriteri olduğu için, sunumda şu beş noktaya odaklanacağım:

1. **Neden çerçeveleme gerekiyor?** TCP'nin mesaj sınırı olmaması ve 9 baytlık
   başlığın (`HZAK` + tür + uzunluk) bu sorunu nasıl çözdüğü.
2. **PIN neden ağa çıkmıyor?** Meydan okuma-yanıt (challenge-response)
   mantığının canlı gösterimi; `nonce` değişince eski kanıtın neden işe yaramadığı.
3. **Yarıda kesilen aktarım nasıl sürdürülüyor?** `.hzpart` dosyasını elle
   bozup aktarımı yeniden başlatarak blok doğrulamasının devreye girişinin
   canlı gösterimi.
4. **Hız için ne yapıldı?** Ham bayt yolu, `readinto` ile kopyasız okuma,
   4 MiB soket tamponu ve paralel akışların etkisi.
5. **Telefondan gönderim neden tek dokunuş?** QR kodun içinde erişim
   anahtarının olması ve QR kodun nasıl üretildiği (Reed-Solomon ile hata
   düzeltme, maske seçimi). Canlı gösterim: terminaldeki QR'ı telefonla
   okutup bir fotoğraf göndermek.

## 7. Değerlendirme: yapay zeka ne işe yaradı, ne işe yaramadı

**Yaradı:**
- Bilmediğim tuzakları önceden söyledi (kısmi `recv`, tkinter iş parçacığı
  kuralı, Windows ayrılmış dosya adları).
- Seçenekleri ödünçleriyle birlikte sunarak karar vermemi kolaylaştırdı.
- Test senaryoları üretmekte, özellikle "kötü niyetli istemci" senaryolarında
  çok hızlıydı.
- Yazarken kod içi açıklamaları da ürettiği için kodun okunabilirliği yüksek kaldı.

**Yaramadı / dikkat gerektirdi:**
- Testler çalıştırılmadan görünmeyen hatalar üretti (soket sızıntısı).
- Her zaman en basit çözümü önermedi; `sendfile` örneğinde olduğu gibi
  "gereksiz karmaşıklık" filtresini benim koymam gerekti.
- Ortamla ilgili sorunları (Python kurulu değil, `tests/__init__.py` yok)
  ancak hata mesajını gördükten sonra fark etti.

**Sonuç:** Yapay zeka, kod yazma hızını belirgin biçimde artırdı ama projenin
"ne olacağına" ve "hangi ödünçlerin kabul edilebilir olduğuna" dair kararlar
benim sorumluluğumda kaldı. Bu belgedeki her tasarım gerekçesini sunumda
savunabiliyorum.
