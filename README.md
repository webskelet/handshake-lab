# Handshake Lab

Kali Linux üzerinde çalışan, **kendi WPA/WPA2 el sıkışma yakalamalarını** çevrimdışı denemek için hazırlanmış yerel bir uygulama. Yakalamayı yükler, ağları analiz eder, hedefi seçmeni sağlar; kelime listesi, Hashcat kuralı veya maske ile çevrimdışı testi başlatır. Kırma işini sistemdeki güvenilir araçlara devreder: `aircrack-ng`, `hashcat` ve `hcxpcapngtool`.

![Handshake Lab çalışma masası](docs/arayuz.png)

> Görsel, uygulamanın örnek verilerle çalışan önizlemesinden alınmıştır.

## Neler yapar?

- **Yakalama kütüphanesi:** `.cap`, `.pcap`, `.pcapng`, `.hc22000` ve `.22000` dosyalarını ekler, içeriği doğrular, aynı dosyayı tekrar eklemeyi engeller.
- **Ağ analizi:** `aircrack-ng` ağ tablosu ile `hcxpcapngtool` çıktısını birleştirir; ESSID, BSSID, el sıkışma sayısı, PMKID ve kullanılabilir hash sayısını gösterir. Türkçe karakterli SSID'ler 22000 kaydından doğru çözülür.
- **İki motor:**
  - **Aircrack-ng:** CPU üzerinde kelime listesi dener. Hızlı başlangıç için idealdir; kural ve maske desteklemez.
  - **Hashcat:** 22000 formatında kelime listesi, kural ve maske dener. CAP/PCAP dosyaları gerektiğinde `hcxpcapngtool` ile otomatik dönüştürülür. GPU varsa belirgin biçimde hızlıdır.
  - **Otomatik:** Hedef ve kurulu araçlara göre uygun motoru seçer.
- **Kelime listeleri:** Kali'deki sistem listelerini bulur; `rockyou.txt.gz` gibi sıkıştırılmış sistem listelerini yalnızca kullanıldığında uygulama veri klasörüne açar. Kendi `.txt`, `.lst`, `.dict`, `.gz` listelerini yükleyebilirsin.
- **Kurallar ve maskeler:** sistemdeki Hashcat kurallarını listeler, `.rule` yüklemene izin verir; maske için aday sayısı tahmini ve büyük arama alanı uyarısı gösterir.
- **İş kuyruğu:** tek işçili FIFO kuyruğu, canlı ilerleme/hız, araç günlüğü, iptal, yeniden deneme, iş kaydı silme.
- **Sonuç kasası:** bulunan parolaları gizle/göster, panoya kopyala, JSON olarak dışa aktar. Parolalar iş günlüğüne yazılmaz.
- **Komut satırı:** `serve`, `doctor`, `analyze`, `crack` komutları aynı çekirdeği kullanır.

Uygulama **ağ kartını dinleme moduna almaz, deauth göndermez, yakalama yapmaz**. Yalnızca senin verdiğin dosyalar üzerinde çalışır. Yalnızca sahibi olduğun veya yazılı test iznin bulunan ağlarda kullan.

## Gereksinimler

- Kali Linux (güncel sürüm önerilir) ve Python **3.9+** (Kali'de hazır gelir; ek pip paketi gerekmez)
- `aircrack-ng` (CPU kelime listesi motoru)
- `hashcat` **6.0+** ve `hcxtools` (`hcxpcapngtool`; Hashcat için 22000 dönüşümü)
- İsteğe bağlı: `wordlists` paketi (`rockyou.txt.gz` ve diğer sistem listeleri)

Kurulum komutları:

```bash
sudo apt update
sudo apt install -y aircrack-ng hashcat hcxtools
sudo apt install -y wordlists          # isteğe bağlı: sistem kelime listeleri
```

## Hızlı başlangıç (Kali)

Arşivi Kali'ye kopyalayıp aç:

```bash
tar -xzf handshake-lab-kali.tar.gz
cd handshake-lab
chmod +x install-kali.sh
./install-kali.sh
```

Kurulum betiği:

1. `aircrack-ng`, `hashcat` ve `hcxtools` paketlerini `apt` ile kurar.
2. `~/.local/bin/handshake-lab` başlatıcısını oluşturur.
3. Uygulama menüsüne ve masaüstüne **Handshake Lab** kısayolu ekler (terminalde açılır).
4. Araç durumunu `doctor` ile raporlar.

Seçenekler:

```bash
./install-kali.sh --skip-deps        # apt adımını atla
./install-kali.sh --with-wordlists   # wordlists paketini de kur
./install-kali.sh --no-desktop       # kısayol oluşturma
```

Kurulumdan sonra:

```bash
handshake-lab
# veya doğrudan:
python3 app.py serve
```

Arayüz **http://127.0.0.1:8765** adresinde açılır ve tarayıcı otomatik başlatılır. Terminalde `Ctrl+C` ile kapatılır. Farklı port: `python3 app.py serve --port 8766 --no-browser`. Masaüstü kısayolu ilk tıklamada "Güven ve Başlat" derse onaylaman yeterli.

## Kullanım akışı

1. **Yakalama yükle:** Çalışma masasında “Yakalama yükle”ye bas ya da dosyayı yakalama paneline sürükle. Uygulama dosyayı veri klasörüne kopyalar ve ağları otomatik analiz eder.
2. **Hedef seç:** Yakalama kartındaki kullanılabilir ağlardan birine bas. Yalnızca el sıkışması veya PMKID'i olan ağlar seçilebilir. `Kimlik doğrulama / veri yok` olan satırlar devre dışıdır.
3. **Testi kur:**
   - **Motor:** Otomatik, Aircrack-ng veya Hashcat.
   - **Kelime listesi:** sistem listesi ya da yüklediğin liste. Hashcat seçiliyse isteğe bağlı kural ekleyebilirsin.
   - **Maske (yalnızca Hashcat):** ör. `?d?d?d?d?d?d?d?d` = 8 haneli rakam. `?d` rakam, `?l` küçük harf, `?u` büyük harf, `?s` sembol, `?a` tüm ASCII. Özel karakter setleri (`?1`–`?4`) bu arayüzde tanımlı değildir.
4. **Testi başlat:** İş kuyruğa alınır. “İşler ve canlı günlük” bölümünde durum, yüzde, hız ve araç çıktısı görünür. `İptal et` çalışan süreci sonlandırır.
5. **Sonucu gör:** Bulunan parola iş kartında ve **Bulunanlar** bölümünde maskeli gelir; `Göster` ile açabilir, `Kopyala` ile panoya alabilirsin.

### Hangi motor ne zaman?

| Durum | Öneri |
| --- | --- |
| Hızlı başlangıç, GPU yok, düz kelime listesi | **Aircrack-ng** veya Otomatik |
| 22000 dosyası | **Hashcat** (Aircrack-ng bu biçimi açamaz) |
| GPU var, büyük kelime listesi | **Hashcat** |
| Kural veya maske kullanmak | **Hashcat** |
| Aircrack-ng “tam el sıkışma yok” diyor ama dönüştürücü hash buluyor | **Hashcat** (Otomatik bunu seçer) |

Notlar:

- Aircrack-ng modern sürümlerde PMKID de deneyebilir. Yalnızca M1+M2 gibi eksik bir çift içeren yakalamalarda Aircrack-ng hedefi kullanılamaz sayabilir; `hcxpcapngtool` yine de Hashcat için kullanılabilir hash üretebilir. Bu durumda Hashcat seçilebilir.
- **WPA3-SAE yalnızca** ağlar bu akışla kırılmaz; el sıkışma PSK doğrulayıcısı içermez. WEP ve açık ağlar da bu uygulamanın konusu değildir.
- `.hccapx` doğrudan kabul edilmez; `.cap`/`.pcap`/`.pcapng` ya da `.hc22000` kullan.
- Aynı anda tek iş çalışır; diğerleri sırada bekler. Uygulama kapanırsa yarım kalan işler yeniden açılışta “Kesildi” olur; `Tekrar dene` yeni bir iş başlatır. İş duraklatma/devam ettirme yoktur.

## Komut satırı

Tüm komutlar `--help` destekler. Ortak `--data-dir` seçeneği veri klasörünü değiştirir.

```bash
# Araçları, sürümleri ve bulunan sistem listelerini kontrol et
python3 app.py doctor

# Yerel arayüzü başlat (tarayıcıyı açmadan)
python3 app.py serve --no-browser --port 8765

# Bir yakalamayı içe aktar, analiz et ve ağları tablo olarak gör
python3 app.py analyze ~/yakalamalar/ev.cap
python3 app.py analyze ~/yakalamalar/ev.hc22000 --json

# Tek kullanılabilir hedef varsa otomatik seçilir; liste verilmezse rockyou bulunur
python3 app.py crack ~/yakalamalar/ev.cap

# Açık hedef ve kelime listesi
python3 app.py crack ~/yakalamalar/ev.cap \
  --bssid AA:BB:CC:DD:EE:FF --essid "Evim_5G" \
  --wordlist ~/kelimeler.txt --method aircrack

# Hashcat ile kural
python3 app.py crack ~/yakalamalar/ev.hc22000 \
  --wordlist /usr/share/wordlists/rockyou.txt \
  --rule /usr/share/hashcat/rules/best66.rule --method hashcat

# Hashcat ile maske (kelime listesi gerekmez)
python3 app.py crack ~/yakalamalar/ev.cap \
  --bssid AA:BB:CC:DD:EE:FF --mask '?d?d?d?d?d?d?d?d' --method hashcat
```

`crack` komutunda birden çok kullanılabilir ağ varsa çıktıdaki listeden `--bssid` (ve gerekirse `--essid`) seçilir. Çıkış kodları: `0` parola bulundu, `1` hata, `2` aday alanı tükendi, `3` iptal. `Ctrl+C` çalışan aracı nazikçe sonlandırır.

Kendi kelime listeni CLI'da `--wordlist /yol/dosya` ile doğrudan verebilirsin; uygulama onu veri klasörüne kopyalar (veya zaten ekliyse mevcut kaydı kullanır).

## Türkçe wordlist sürümü

Türkçe odaklı açık kaynak kelime listelerinden derlenmiş, tekilleştirilmiş ek wordlist ayrı bir sürüm olarak yayımlanır:

- **Sürüm:** [Türkçe Wordlist v1.0.0](https://github.com/webskelet/handshake-lab/releases/tag/turkce-wordlist-v1.0.0)
- **Düz metin:** [turkce-wordlist.txt](https://github.com/webskelet/handshake-lab/releases/download/turkce-wordlist-v1.0.0/turkce-wordlist.txt) — 5.993.497 satır, 59,5 MiB; 3.391.365 satır doğrudan WPA uyumlu ASCII (8–63 bayt)
- **Sıkıştırılmış:** [turkce-wordlist.txt.gz](https://github.com/webskelet/handshake-lab/releases/download/turkce-wordlist-v1.0.0/turkce-wordlist.txt.gz) — 19,5 MiB
- **Kaynaklar, atıflar ve lisans notları:** [`wordlists/turkce/README.md`](wordlists/turkce/README.md)
- **Yeniden üretme betiği:** [`wordlists/turkce/build_wordlist.py`](wordlists/turkce/build_wordlist.py)
- **Makine okunur kaynak künyesi:** [`wordlists/turkce/sources.json`](wordlists/turkce/sources.json)

Wordlist; `utkusen/turkce-wordlist`, `kaganoglu/turkce-pass-wordlist`, `UtkuBasarann/turkish-wordlist-100k`, `mkozturk/turkishnames`, `Blackh4n/Turkish_firstname-and-lastname_wordlist`, `denizsnet/turkce-parola-kelime-listesi` ve `csariyildiz/turkish-wordlist` kaynaklarından yararlanılarak hazırlanmıştır. Kaynak yazarlarının GitHub hesapları ve lisans durumları ilgili belgede etiketlenmiştir. Kaynak lisansları farklıdır; veri dosyası bu projenin MIT lisansı kapsamında değildir.

Kurulumu iki adımda yapabilirsin:

```bash
curl -L -O https://github.com/webskelet/handshake-lab/releases/download/turkce-wordlist-v1.0.0/turkce-wordlist.txt
# Uygulamada: Listeler → Kelime listesi yükle → turkce-wordlist.txt
```

## Veriler, sınırlar ve güvenlik

Varsayılan veri klasörü: `~/.local/share/handshake-lab` (`XDG_DATA_HOME` desteklenir; `HANDSHAKE_LAB_DATA` ile de değiştirilebilir).

```text
~/.local/share/handshake-lab/
├── .lock                      # aynı veri klasörüne ikinci süreci engelleyen kilit
├── state.json                  # yakalamalar, listeler, işler ve bulunan parolalar (0600)
├── captures/                   # yüklenen yakalama dosyaları
├── wordlists/                  # yüklenen listeler; system/ altında açılmış sistem arşivleri
├── rules/                      # yüklenen Hashcat kuralları
├── logs/                       # iş günlükleri (parolalar yazılmaz)
├── work/                       # 22000 dönüşümleri ve iş çalışma klasörleri
├── hashcat.potfile             # Hashcat'in kendi pot dosyası (bulunan parolalar burada da olabilir)
└── tmp/                        # geçici yüklemeler
```

- Sunucu yalnızca `127.0.0.1` adresine bağlanır; `Host` ve `Origin` doğrulaması ile özel istek başlığı (`X-Handshake-Lab`) kullanılır. CORS açık değildir; uzak cihazlardan erişilemez.
- **Bulunan parolalar düz metin olarak** durum dosyasında ve Hashcat kullanıldıysa pot dosyasında saklanır. Dosya izinleri POSIX'te `0600`, klasörler `0700` yapılır. Veri klasörünü paylaşmadan önce temizle. Uygulamadaki `Göster` düğmesi yalnızca görsel maskeleme sağlar.
- Yükleme sınırları: yakalama **500 MB**, kelime listesi yüklemesi **2 GB** (sıkışığı açılmış hali en fazla **3 GB**), kural **5 MB**. Listeler akış halinde diske yazılır; gzip arşivleri yükleme sırasında güvenli sınırlarla açılır.
- Ağ kartı, deauth veya monitor mode kodu yoktur. Dış araçlar parametre dizisiyle (`shell=False`) çalıştırılır; kullanıcı girdileri komut satırına ham eklenmez.
- Sistem kelime listeleri yalnızca izin verilen dizinlerden taranır: `/usr/share/wordlists`, `/usr/share/seclists/Passwords`, kurallar için `/usr/share/hashcat/rules`. Tarayıcıdan rastgele yerel dosya yolu okutulamaz.
- Veri klasörü POSIX'te dosya kilidiyle korunur; sunucu açıkken aynı klasörle ikinci bir `crack` çalıştırma “veri klasörü başka bir süreç tarafından kullanılıyor” hatası alır. Önce açık uygulamayı kapat.

## Sorun giderme

| Belirti | Çözüm |
| --- | --- |
| Sistem sekmesinde araçlar “Eksik” | `sudo apt install -y aircrack-ng hashcat hcxtools`, sonra **Yeniden tara**. `hcx` eksikse paket adı `hcxtools`'tur. |
| “Bu ağ için kırılabilir WPA/WPA2 el sıkışması ya da PMKID yok” | Yakalama tam el sıkışma içermiyor olabilir. Yeni yakalama al ya da ağı yeniden analiz et. Arayüzde yalnızca kullanılabilir işaretli ağlar seçilebilir. |
| Aircrack-ng “tam el sıkışma veya PMKID bulamadı” diyor | Hashcat + `hcxpcapngtool` kuruluysa **Hashcat** yöntemini dene. `Yakalamayı yeniden analiz et` dönüşüm önbelleğini yeniler. |
| Hashcat “uygun OpenCL/CUDA aygıtı bulamadı” | Kali'de OpenCL sürücünü/`pocl-opencl-icd` paketini kontrol et veya **Aircrack-ng** kullan. Sanal makinede CPU OpenCL gerekir. |
| “Kelime listesi tükendi; parola bu listede yok” | Bu sonuç parolanın bulunamadığı anlamına gelmez; yalnızca denenen aday kümesinde yoktur. Başka liste, kural veya maske dene. |
| Sistem listesi boş görünüyor | `sudo apt install -y wordlists` kur ve Sistem sekmesinde **Yeniden tara**. Kendi listeni Listeler bölümünden de yükleyebilirsin. |
| `rockyou.txt.gz` seçiliyor ama iş hemen başlamıyor | İlk kullanımda arşiv uygulama veri klasörüne açılır; 50–140 MB'lık dosyada birkaç saniye sürebilir. Sistemdeki özgün dosya değişmez. |
| Kısayol tıklanınca açılmıyor | Dosya yöneticisinde masaüstü kısayoluna sağ tıklayıp “Güven ve Başlat” seçeneğini onayla ya da terminalde `handshake-lab` çalıştır. |
| Port kullanımda | `python3 app.py serve --port 8766` |
| “Durum dosyası okunamadı” uyarısı | Bozuk `state.json` zaman damgalı bir yedek adıyla saklanır, uygulama boş durumla açılır. Önceki veriler için yedek dosyayı inceleyebilirsin. |

## Geliştirme ve test

Uygulama yalnızca Python standart kütüphanesini kullanır. Arayüz saf HTML/CSS/JS'dir; Manrope ve JetBrains Mono yazı tipleri lisanslarıyla birlikte uygulama içinde gömülüdür (SIL OFL; bkz. `handshake_lab/web/fonts/OFL-*.txt`).

```bash
# Arka uç testleri (78 test: ayrıştırıcılar, depolama, motor, süreç çalıştırıcı, HTTP API)
python3 -m unittest discover -s tests -t .

# Arayüz sözdizimi denetimi
node --check handshake_lab/web/app.js 2>/dev/null || true

# Gerçek Kali araçları olmadan sahte verilerle arayüz önizlemesi
python3 -m tests.preview_server --port 8771
# tarayıcıda: http://127.0.0.1:8771
```

`tests/preview_server.py` **yalnızca önizleme** içindir; sahte araçlar ve sahte sonuçlarla çalışır, gerçek kırma yapmaz. `tests/ui_smoke.cjs`, `tests/ui_flows.cjs` ve `tests/ui_race.cjs`, isteğe bağlı Playwright-core + Chrome arayüz testleridir (`UI_BASE` ve gerekirse `CHROME_PATH` ortam değişkenleriyle çalıştırılır).

### Proje yapısı

```text
handshake-lab/
├── app.py                      # başlatıcı
├── install-kali.sh             # Kali kurulum ve kısayol betiği
├── handshake_lab/
│   ├── cli.py                  # serve / doctor / analyze / crack
│   ├── server.py               # yerel HTTP API + statik dosyalar
│   ├── manager.py              # iş kuyruğu, iptal, günlükler
│   ├── engine.py               # analiz, motor seçimi, dönüştürme, iş yürütme
│   ├── tools.py                # Kali araçlarını bulma
│   ├── catalog.py              # sistem kelime listeleri/kuralları
│   ├── storage.py              # kalıcı durum ve yüklemeler
│   ├── parsers.py              # aircrack/hashcat/22000/pot ayrıştırma
│   ├── runner.py               # PTY/boru alt süreç yöneticisi
│   ├── utils.py, errors.py
│   └── web/                    # index.html, app.js, style.css, fonts/
├── tests/                      # unittest + önizleme + isteğe bağlı UI duman testi
├── docs/arayuz.png
└── README.md
```

### Tasarım notları

- **Neden web arayüzü?** Kali'de pip paketi veya Tk/GTK bağımlılığı gerektirmez; masaüstünde de, başka bir makineden SSH tüneliyle de aynı yerel adres kullanılabilir (tünel örneği: `ssh -L 8765:127.0.0.1:8765 kullanici@kali`).
- **Neden ayrı `aircrack-ng` ve `hashcat`?** Aircrack-ng CPU'da düz kelime listesinde hızlı ve kurulumu kolaydır; Hashcat ise GPU, kural, maske ve 22000'i destekler. Uygulama hangisinin seçildiğini ve neden kullanılamadığını açıkça söyler.
- **İlerleme ve günlük:** Araçlar PTY üzerinden çalıştırılır; ANSI kaçış dizileri temizlenir, `\r` ile yenilenen ilerleme ekranı satırlara ayrılır. İlerleme alanları iş durumuna yazılırken gürültülü durum satırları günlükten ayıklanır; bulunan anahtar günlüğe yazılmaz.
- **Hashcat sonucu:** 22000 modunda pot dosyası ham WPA satırı değil `PMK*ESSID_HEX:parola` biçimindedir. Uygulama sonucu `hashcat -m 22000 --show --outfile-format 1,2` çıktısından okur; kırma sırasında stdout'a sızabilecek parolalar `--outfile` ile özel iş klasörüne yönlendirilir ve günlüğe alınmaz. Aircrack-ng anahtarı özel `-l` dosyasından okunur, bulunan parola iş sonunda silinir.
- **Yeniden başlatma:** Durum dosyası atomik olarak yazılır. Uygulama kapanırken çalışan işin alt süreci sonlandırılır; sert kapanmada yeniden açılışta etkin işler “Kesildi” olarak işaretlenir.

## Bilinen sınırlar

- WPA3-SAE, WEP, WPS ve açık ağ kırma yoktur.
- Canlı yakalama, monitor mode, kanal değiştirme, deauth, kelime listesi indirme veya çevrimiçi sorgulama yoktur.
- İş duraklatma/devam ettirme yoktur; yalnızca tamamlanmamış işi yeni iş olarak tekrar başlatma vardır.
- Hashcat 22000 modu için `WPA*01` (PMKID) ve `WPA*02` (EAPOL) satırları işlenir; FT-PSK `WPA*03`/`WPA*04` kayıtları yok sayılır.
- Sistemdeki araçların gerçek sürümlerine göre çıktı biçimleri değişebilir. Uygulama aircrack-ng 1.6/1.7, hashcat 6/7 ve güncel hcxtools çıktılarına göre tasarlanmıştır; sorun olursa iş günlüğündeki araç çıktısını incele.

Bu araç yalnızca yetkili güvenlik testleri ve kendi ağının parola gücünü ölçmek içindir.
