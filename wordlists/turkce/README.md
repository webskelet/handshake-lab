# Türkçe Birleşik Wordlist

Türkçe parola ve kelime kaynaklarının normalize edilip tekilleştirildiği tek dosyalık bir aday listesi. Handshake Lab'de kelime listesi olarak kullanılabilir; Hashcat ve Aircrack-ng ile de doğrudan çalışır.

## GitHub sürümü

- **Depo:** [webskelet/handshake-lab](https://github.com/webskelet/handshake-lab)
- **Belgeler ve üretici:** [`wordlists/turkce/`](https://github.com/webskelet/handshake-lab/tree/main/wordlists/turkce)
- **Sürüm:** [Türkçe Wordlist v1.0.0](https://github.com/webskelet/handshake-lab/releases/tag/turkce-wordlist-v1.0.0)
- **Düz metin indir:** [turkce-wordlist.txt](https://github.com/webskelet/handshake-lab/releases/download/turkce-wordlist-v1.0.0/turkce-wordlist.txt) (59,5 MiB)
- **Sıkıştırılmış indir:** [turkce-wordlist.txt.gz](https://github.com/webskelet/handshake-lab/releases/download/turkce-wordlist-v1.0.0/turkce-wordlist.txt.gz) (19,5 MiB; SHA-256: `3395db51ba79dcc743e4b2e761252742922481778cc65ef3cdc364d896d69a4e`)

## Sonuç

| | |
| --- | --- |
| Dosya | `turkce-wordlist.txt` |
| Satır | **5.993.497** tekil aday |
| Boyut | **62.359.398 bayt** (59,5 MiB) |
| Kodlama | UTF-8 (BOM yok), LF satır sonu |
| SHA-256 | `7692ce96fe0c41f4787e9a3b1ce2a0d97fa4553d66a993c3da22377666dc437b` |
| Doğrudan WPA uyumlu ASCII (8–63 bayt) | **3.391.365** aday |
| Türkçe/Latin özel karakter içeren satır | 820.035 |
| Kaynak manifesti | [`sources.json`](sources.json) |

Satırlar 3–63 bayt uzunluğundadır. 3–7 baytlık kısa kelimeler doğrudan WPA parolası olamaz; Hashcat kurallarıyla (ör. sonuna yıl/rakam ekleyerek) genişletmek için listeye dahil edilmiştir. Aircrack-ng bu kısa satırları otomatik atlar.

## Neler birleştirildi?

| Kaynak | Katkı (tekil satır) | Lisans |
| --- | ---: | --- |
| [utkusen/turkce-wordlist](https://github.com/utkusen/turkce-wordlist) — `count.txt` ilk 100.000 sıklık satırı + `wordlist.txt` | 368.435 | Lisans dosyası yok |
| [kaganoglu/turkce-pass-wordlist](https://github.com/kaganoglu/turkce-pass-wordlist) | 1.641.964 | Lisans dosyası yok |
| [UtkuBasarann/turkish-wordlist-100k](https://github.com/UtkuBasarann/turkish-wordlist-100k) | 142.162 | README'de MIT beyan ediliyor; ayrı LICENSE dosyası yok |
| [mkozturk/turkishnames](https://github.com/mkozturk/turkishnames) + [Blackh4n/Turkish_firstname-and-lastname_wordlist](https://github.com/Blackh4n/Turkish_firstname-and-lastname_wordlist) — adlar ve soyadlar | 946.845 | MIT / MIT |
| [denizsnet/turkce-parola-kelime-listesi](https://github.com/denizsnet/turkce-parola-kelime-listesi) — Türkçe + ASCII | 880 | CC BY 4.0 |
| [csariyildiz/turkish-wordlist](https://github.com/csariyildiz/turkish-wordlist) — Vikipedi kaynaklı genel sözlük | 2.893.211 | MIT |
| **Toplam** | **5.993.497** | |

Her kaynak sabit bir Git commit'ine ve SHA-256 özetine bağlanmıştır; tam liste, indirme adresleri, lisans notları ve katkı dağılımı [`sources.json`](sources.json) içindedir.

### Sıralama

1. `utkusen/count.txt` ilk 100.000 satır — sıklık sırası (en olası parolalar önce)
2. `utkusen/turkce-wordlist` — Türkçe parolalar
3. `kaganoglu/turkce-pass-wordlist` — Türkiye platformlarından toplu parola listesi
4. `UtkuBasarann/turkish-wordlist-100k` — hazır ad/yıl/sembol varyantları
5. Adlar — küçük harf, Başlık ve BÜYÜK harf biçimleri
6. Soyadlar — küçük harf, Başlık ve BÜYÜK harf biçimleri
7. `denizsnet` günlük Türkçe kelimeler ve ASCII karşılıkları
8. `csariyildiz` genel Türkçe sözlük ve ASCII katlanmış biçimleri

### Normalizasyon

- Unicode NFC; baştaki/sondaki boşluklar kırpılır; boş satırlar atılır.
- Yalnızca yazdırılabilir ASCII ve Latin harfler (Türkçe karakterler dahil) kalır; Kiril, Arapça, emoji ve kontrol karakterleri atılır.
- **Türkçe karakterler ASCII'ye katlanır:** `ç→c, ğ→g, ı→i, ö→o, ş→s, ü→u, â→a, î→i, û→u` (büyük harfler dahil). Özgün biçim de korunur; iki biçim ayrı adaydır. WPA2-PSK parolaları tipik olarak ASCII olduğundan bu önemlidir.
- Ad ve soyadlar `lower`, `Title`, `UPPER` olarak eklenir. `mkozturk` sıklık verisi olan adlar önce gelir.
- E-posta adresine benzeyen adaylar atılır.
- Tekilleştirme büyük/küçük harfe duyarlıdır: `mehmet`, `Mehmet`, `MEHMET` ayrı adaylardır.
- Genel sözlük yalnızca küçük harf Türkçe alfabeden oluşan 3–30 karakterlik kelimeleri alır.

### Neden bazı listeler yok?

- `nuriguney/Turkey_Wordlist`: `utkusen` listesiyle neredeyse birebir aynı; yalnızca 1 ek satır.
- `bahadir-bagoglu/...`: `utkusen` dosyalarının kopyası.
- `Blackh4n` 12,8 milyonluk `ad.soyad` kombinasyon dosyası (181 MB): tek başına aşırı büyük; ad ve soyad bileşenleri ayrı ayrı dahil.
- `k074m4n/tr-wordlist` tohumları (1.193 kelime): lisans dosyası yok, katkısı sınırlı.
- `utkusen/corpus.txt`: mevcut sözlük kaynaklarıyla büyük ölçüde örtüşüyor.

## Handshake Lab'de kullanım

1. `turkce-wordlist.txt` dosyasını Kali'ye kopyala.
2. Uygulamada **Listeler → Kelime listesi yükle** ile dosyayı seç (boyut sınırı 2 GB; bu dosya 60 MB).
3. Çalışma masasında hedef ağı seç, **Kelime listesi** olarak `turkce-wordlist.txt`'yi işaretle.
4. **Hashcat** seçiliyse kural da ekleyebilirsin; kısa adlar ve gövde kelimeler için önerilir:
   `/usr/share/hashcat/rules/best66.rule` gibi.

CLI ile doğrudan kullanım (dosya uygulamanın veri klasörüne kopyalanır):

```bash
python3 app.py crack ~/ev.hc22000 \
  --bssid AA:BB:CC:DD:EE:FF --essid "Evim_5G" \
  --wordlist ~/turkce-wordlist.txt --method hashcat
```

Çalışma masasında **Hashcat** seçiliyken “Hashcat kuralı” açılır listesinden bir kural seçebilirsin. CLI'da aynı komuta `--rule /usr/share/hashcat/rules/best66.rule` eklenir.

### Yalnızca doğrudan WPA adaylarını almak

```bash
LC_ALL=C grep -E '^[ -~]{8,63}$' turkce-wordlist.txt > wpa-uyumlu.txt
```

Bu, 5.993.497 satırdan 3.391.365 satırlık doğrudan WPA2-PSK uyumlu ASCII alt kümeyi çıkarır.

### Hashcat / Aircrack ile

```bash
hashcat -m 22000 target.hc22000 turkce-wordlist.txt
hashcat -m 22000 target.hc22000 turkce-wordlist.txt \
  -r /usr/share/hashcat/rules/best66.rule
aircrack-ng -w turkce-wordlist.txt -b AA:BB:CC:DD:EE:FF yakalama.cap
```

## Lisans ve kaynak notu

Bu birleşik veri **farklı lisanslara** dayanır:

- `csariyildiz/turkish-wordlist`, `mkozturk/turkishnames` ve `Blackh4n/Turkish_firstname-and-lastname_wordlist`: **MIT**.
- `denizsnet/turkce-parola-kelime-listesi`: **CC BY 4.0** — kaynak: denizsnet / rastgelesifre.com.tr; değiştirilmiş ve birleştirilmiş biçimde kullanılmıştır.
- `utkusen/turkce-wordlist` ve `kaganoglu/turkce-pass-wordlist`: depolarda belirgin bir lisans dosyası yok; hakları yazarlarında saklıdır.
- `UtkuBasarann/turkish-wordlist-100k`: README'de MIT beyan edilmiş, ayrı LICENSE dosyası eklenmemiş.

Bu sürüm, kaynaklarına atıf verilerek yayımlanmıştır. Lisansı belirtilmemiş kaynakların hakları yazarlarında saklıdır; özellikle ticari kullanım veya yeniden dağıtım öncesinde ilgili yazarlardan izin alınması önerilir. Yalnızca MIT/CC BY lisanslı açık bir sürüm üretmek istersen `sources.json` içindeki lisans satırlarına göre `utkusen`, `kaganoglu` ve `UtkuBasarann` katmanlarını çıkarıp yeniden üretebilirsin. Bu klasördeki özgün `build_wordlist.py` ve bu README metni MIT lisanslıdır; bu lisans birleşik veri dosyasının tamamına uygulanmaz.

## Kaynaklar ve teşekkür

Bu wordlist aşağıdaki geliştiricilerin açık kaynak çalışmalarındaki veriler ve emekleriyle hazırlanmıştır. Kendilerine teşekkür ederiz. Bu proje kaynak yazarların resmî onayını iddia etmez; yalnızca atıf ve kaynak bağlantıları verilmiştir. Bir düzeltme veya hak talebi için GitHub üzerinden iletişime geçilebilir.

- [@utkusen](https://github.com/utkusen) (Utku Sen) — [utkusen/turkce-wordlist](https://github.com/utkusen/turkce-wordlist): Türkiye kaynaklı sızıntılardan filtrelenmiş Türkçe parolalar ve sıklık verisi.
- [@kaganoglu](https://github.com/kaganoglu) — [kaganoglu/turkce-pass-wordlist](https://github.com/kaganoglu/turkce-pass-wordlist): Türkiye'deki platformların sızdırılmış parolalarından oluşturulmuş toplu liste.
- [@UtkuBasarann](https://github.com/UtkuBasarann) (Utku Başaran) — [UtkuBasarann/turkish-wordlist-100k](https://github.com/UtkuBasarann/turkish-wordlist-100k): ad, yıl, sembol ve harf varyantları içeren aday listesi.
- [@mkozturk](https://github.com/mkozturk) (Kaan Öztürk) — [mkozturk/turkishnames](https://github.com/mkozturk/turkishnames): toplulaştırılmış Türkçe ad ve soyad sıklıkları.
- [@Blackh4n](https://github.com/Blackh4n) (Oğuzhan Kara) — [Blackh4n/Turkish_firstname-and-lastname_wordlist](https://github.com/Blackh4n/Turkish_firstname-and-lastname_wordlist): Türkçe ad ve soyad listeleri.
- [@denizsnet](https://github.com/denizsnet) (Deniz Sengul) — [denizsnet/turkce-parola-kelime-listesi](https://github.com/denizsnet/turkce-parola-kelime-listesi): günlük Türkçe kelimeler ve ASCII karşılıkları (CC BY 4.0).
- [@csariyildiz](https://github.com/csariyildiz) (Çağrı Sarıyıldız) — [csariyildiz/turkish-wordlist](https://github.com/csariyildiz/turkish-wordlist): Vikipedi metinlerinden çıkarılmış genel Türkçe sözlük.

Değerlendirilip dahil edilmeyen kaynaklar ve gerekçeleri `sources.json` içindeki `excluded_or_not_used` alanında listelenmiştir.

Yalnızca sahibi olduğun veya yazılı test iznin bulunan ağlarda kullan.

## Yeniden üretme

Gerekli: Python 3.9+ ve internet bağlantısı. Ek paket gerekmez.

```bash
python3 build_wordlist.py --cache-dir /tmp/tr-wordlist-cache
```

Betik kaynakları sabit commit'lerden indirir, boyut ve SHA-256 doğrular, yukarıdaki sırayla birleştirir; `turkce-wordlist.txt` ve `sources.json` dosyalarını betiğin yanına yazar. İndirme önbelleği `cache/` altında tutulur (yaklaşık 128 MB); çıktı 60 MB'tır. Aynı commit'ler ve betik sürümüyle çıktı SHA-256 değeri tekrarlanabilir olmalıdır.
