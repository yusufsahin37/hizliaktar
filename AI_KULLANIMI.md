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

## 5. Test aşaması

Yapay zekaya "bu kodu nasıl kırarsın?" diye soruldu ve verdiği senaryolar
teste dönüştürüldü:

- `../../kacak.txt` adlı dosya göndererek hedef klasörün dışına yazma denemesi
- doğru veriyi gönderip **yanlış** SHA-256 bildirme (dosya oluşmamalı)
- 10 bayt bildirip 100 bayt gönderme (bağlantı kesilmeli)
- bozuk / yarı bozuk / tamamlanmış `.hzpart` dosyaları
- aynı boyutta farklı içerik (var olan dosya korunmalı)

Toplam 69 test; tamamı geçiyor.

## 6. Sunumda anlatacaklarım

Kodun hangi kısmını neden yazdığımı açıklayabilmem değerlendirmenin temel
kriteri olduğu için, sunumda şu dört noktaya odaklanacağım:

1. **Neden çerçeveleme gerekiyor?** TCP'nin mesaj sınırı olmaması ve 9 baytlık
   başlığın (`HZAK` + tür + uzunluk) bu sorunu nasıl çözdüğü.
2. **PIN neden ağa çıkmıyor?** Meydan okuma-yanıt (challenge-response)
   mantığının canlı gösterimi; `nonce` değişince eski kanıtın neden işe yaramadığı.
3. **Yarıda kesilen aktarım nasıl sürdürülüyor?** `.hzpart` dosyasını elle
   bozup aktarımı yeniden başlatarak blok doğrulamasının devreye girişinin
   canlı gösterimi.
4. **Hız için ne yapıldı?** Ham bayt yolu, `readinto` ile kopyasız okuma,
   4 MiB soket tamponu ve paralel akışların etkisi.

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
