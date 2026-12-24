#!/usr/bin/env python3
"""Türkçe Birleşik Wordlist üreticisi.

Kaynakları sabitlenmiş GitHub commit'lerinden indirir, SHA-256 ile doğrular,
Türkçe/Latin karakterleri normalize eder, tekrarları kaldırır ve tek bir
metin dosyasına yazar. Yalnızca Python standart kütüphanesini kullanır.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import sys
import time
import unicodedata
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

VERSION = "1.0.0"
GENERATED_NAME = "turkce-wordlist.txt"
MANIFEST_NAME = "sources.json"

RAW = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"
MEDIA = "https://media.githubusercontent.com/media/{repo}/{commit}/{path}"

SOURCES = [
    {
        "key": "utkusen-count",
        "repo": "utkusen/turkce-wordlist",
        "author": "Utku Sen (@utkusen)",
        "profile": "https://github.com/utkusen",
        "commit": "38f756b7f403b07c138cd264261b6b119ce0eaff",
        "path": "count.txt",
        "file": "utkusen-count.txt",
        "bytes": 90747795,
        "sha256": "c3ce5a678126c12e87953b86752be2d1f0cc645adbe8a80dae78530f3de53e49",
        "license": "Belirtilmemiş (depoda lisans dosyası yok)",
        "license_url": None,
        "role": "Sıklık sıralaması: yalnızca ilk 100.000 satır",
        "url": RAW.format(repo="utkusen/turkce-wordlist", commit="38f756b7f403b07c138cd264261b6b119ce0eaff", path="count.txt"),
    },
    {
        "key": "utkusen-wordlist",
        "repo": "utkusen/turkce-wordlist",
        "author": "Utku Sen (@utkusen)",
        "profile": "https://github.com/utkusen",
        "commit": "38f756b7f403b07c138cd264261b6b119ce0eaff",
        "path": "wordlist.txt",
        "file": "utkusen-wordlist.txt",
        "bytes": 2787951,
        "sha256": "8cfabd6c9c59fc89bc6b4c883462141f074359a00bdd07507c073c3d32767c88",
        "license": "Belirtilmemiş (depoda lisans dosyası yok)",
        "license_url": None,
        "role": "Türkiye kaynaklı sızıntılardan filtrelenmiş Türkçe parolalar",
        "url": RAW.format(repo="utkusen/turkce-wordlist", commit="38f756b7f403b07c138cd264261b6b119ce0eaff", path="wordlist.txt"),
    },
    {
        "key": "kaganoglu",
        "repo": "kaganoglu/turkce-pass-wordlist",
        "author": "kaganoglu (@kaganoglu)",
        "profile": "https://github.com/kaganoglu",
        "commit": "1db7c8b6d6a59ed4ea097508e125524be4917a68",
        "path": "turkce-wordlist.txt",
        "file": "kaganoglu-wordlist.txt",
        "bytes": 18189616,
        "sha256": "1c782f9ee95a8ab7cf55fd8fe566720b68da89d3d789accec01fd9f0df376b96",
        "license": "Belirtilmemiş (depoda lisans dosyası yok)",
        "license_url": None,
        "role": "Türkiye'deki platformların sızdırılmış parolalarından birleştirilmiş liste",
        "url": RAW.format(repo="kaganoglu/turkce-pass-wordlist", commit="1db7c8b6d6a59ed4ea097508e125524be4917a68", path="turkce-wordlist.txt"),
    },
    {
        "key": "utkubasarann",
        "repo": "UtkuBasarann/turkish-wordlist-100k",
        "author": "Utku Başaran (@UtkuBasarann)",
        "profile": "https://github.com/UtkuBasarann",
        "commit": "0b76f0262879f7e6fe2b3ea290b015ace44d2963",
        "path": "wordlist.txt",
        "file": "utkubasarann-100k.txt",
        "bytes": 1082661,
        "sha256": "82e426f784e2964d05888d259638993519ac48dad1224ff7879ac2f165ed1738",
        "license": "README'de MIT beyan ediliyor; ayrı LICENSE dosyası yok",
        "license_url": "https://github.com/UtkuBasarann/turkish-wordlist-100k/blob/main/README.md",
        "role": "Türkçe ad, yıl, sembol ve büyük/küçük harf varyantları içeren aday listesi",
        "url": RAW.format(repo="UtkuBasarann/turkish-wordlist-100k", commit="0b76f0262879f7e6fe2b3ea290b015ace44d2963", path="wordlist.txt"),
    },
    {
        "key": "csariyildiz",
        "repo": "csariyildiz/turkish-wordlist",
        "author": "Çağrı Sarıyıldız (@csariyildiz)",
        "profile": "https://github.com/csariyildiz",
        "commit": "042c406ebc1536ecbc6eb8c17fb22c0fe3a6507f",
        "path": "tr_wordlist.zip",
        "file": "csariyildiz-tr_wordlist.zip",
        "bytes": 14578315,
        "sha256": "763f682854802fcd5fcfdf132a408444e3aca69842e7ae32bcff7924acd19300",
        "license": "MIT (Copyright (c) 2024 Çağrı Sarıyıldız)",
        "license_url": "https://github.com/csariyildiz/turkish-wordlist/blob/main/LICENSE",
        "role": "Vikipedi metinlerinden çıkarılmış 2,5 milyon kelimelik genel Türkçe sözlük",
        "url": RAW.format(repo="csariyildiz/turkish-wordlist", commit="042c406ebc1536ecbc6eb8c17fb22c0fe3a6507f", path="tr_wordlist.zip"),
    },
    {
        "key": "mkozturk",
        "repo": "mkozturk/turkishnames",
        "author": "Kaan Öztürk (@mkozturk)",
        "profile": "https://github.com/mkozturk",
        "commit": "9c0a8de8dbcbcb47d1ced587b7d53522953a2b2b",
        "path": "turkishnames.zip",
        "file": "mkozturk-turkishnames.zip",
        "bytes": 1242427,
        "sha256": "7184f1d6ae5973d93c775e18c1c07707640599eed1e656c5c10273fa7aeb0d4c",
        "license": "MIT (Copyright (c) 2021 Kaan Öztürk)",
        "license_url": "https://github.com/mkozturk/turkishnames/blob/master/LICENSE",
        "role": "Türkiye nüfus kayıtlarından toplulaştırılmış ad ve soyad sıklıkları",
        "url": RAW.format(repo="mkozturk/turkishnames", commit="9c0a8de8dbcbcb47d1ced587b7d53522953a2b2b", path="turkishnames.zip"),
    },
    {
        "key": "denizsnet-tr",
        "repo": "denizsnet/turkce-parola-kelime-listesi",
        "author": "Deniz Sengul (@denizsnet)",
        "profile": "https://github.com/denizsnet",
        "commit": "1f29e2dc42068c6f9e8e6df285abb9b74e1ecf2e",
        "path": "kelimeler.txt",
        "file": "denizsnet-kelimeler.txt",
        "bytes": 14987,
        "sha256": "57ab44ff0d2a0415eeea1e74349c632ecb13de4137cf9dd8412ef5b19deda927",
        "license": "CC BY 4.0 (denizsnet / rastgelesifre.com.tr)",
        "license_url": "https://github.com/denizsnet/turkce-parola-kelime-listesi/blob/main/LICENSE",
        "role": "2.162 günlük Türkçe kelime (Türkçe karakterli)",
        "url": RAW.format(repo="denizsnet/turkce-parola-kelime-listesi", commit="1f29e2dc42068c6f9e8e6df285abb9b74e1ecf2e", path="kelimeler.txt"),
    },
    {
        "key": "denizsnet-ascii",
        "repo": "denizsnet/turkce-parola-kelime-listesi",
        "author": "Deniz Sengul (@denizsnet)",
        "profile": "https://github.com/denizsnet",
        "commit": "1f29e2dc42068c6f9e8e6df285abb9b74e1ecf2e",
        "path": "kelimeler-ascii.txt",
        "file": "denizsnet-ascii.txt",
        "bytes": 13924,
        "sha256": "3b4b1a25b399eb7d2116f2f9e04051d4c563f2a2fb2596df8c97fffbf51fc266",
        "license": "CC BY 4.0 (denizsnet / rastgelesifre.com.tr)",
        "license_url": "https://github.com/denizsnet/turkce-parola-kelime-listesi/blob/main/LICENSE",
        "role": "Aynı 2.162 kelimenin ASCII karşılıkları",
        "url": RAW.format(repo="denizsnet/turkce-parola-kelime-listesi", commit="1f29e2dc42068c6f9e8e6df285abb9b74e1ecf2e", path="kelimeler-ascii.txt"),
    },
    {
        "key": "blackh4n-firstnames",
        "repo": "Blackh4n/Turkish_firstname-and-lastname_wordlist",
        "author": "Oğuzhan Kara (@Blackh4n)",
        "profile": "https://github.com/Blackh4n",
        "commit": "336de3db37509bbe900deca33cc59fffdf471495",
        "path": "a-z_firstnames_uniq.txt",
        "file": "blackh4n-firstnames.txt",
        "bytes": 1223944,
        "sha256": "7eeda51bc609c20262a62ccbdb2ff7051413de4ab3cd2f9437cec1d8b79598d1",
        "license": "MIT (Copyright (c) 2021 Oğuzhan Kara)",
        "license_url": "https://github.com/Blackh4n/Turkish_firstname-and-lastname_wordlist/blob/main/LICENSE",
        "role": "157.898 tekil ad (küçük harf, ASCII)",
        "url": MEDIA.format(repo="Blackh4n/Turkish_firstname-and-lastname_wordlist", commit="336de3db37509bbe900deca33cc59fffdf471495", path="a-z_firstnames_uniq.txt"),
    },
    {
        "key": "blackh4n-lastnames",
        "repo": "Blackh4n/Turkish_firstname-and-lastname_wordlist",
        "author": "Oğuzhan Kara (@Blackh4n)",
        "profile": "https://github.com/Blackh4n",
        "commit": "336de3db37509bbe900deca33cc59fffdf471495",
        "path": "a-z_lastnames_uniq.txt",
        "file": "blackh4n-lastnames.txt",
        "bytes": 1698339,
        "sha256": "02bc0ab83f1828ca61f1c5cf16ed2c95bd413792ffbe1f0a2e3819904c187cae",
        "license": "MIT (Copyright (c) 2021 Oğuzhan Kara)",
        "license_url": "https://github.com/Blackh4n/Turkish_firstname-and-lastname_wordlist/blob/main/LICENSE",
        "role": "198.871 tekil soyad (küçük harf, ASCII)",
        "url": MEDIA.format(repo="Blackh4n/Turkish_firstname-and-lastname_wordlist", commit="336de3db37509bbe900deca33cc59fffdf471495", path="a-z_lastnames_uniq.txt"),
    },
]

EXCLUDED = [
    {
        "repo": "nuriguney/Turkey_Wordlist",
        "reason": "utkusen/turkce-wordlist ile neredeyse birebir aynı; yalnızca 1 ek satır (telefon numarası benzeri) içeriyor.",
    },
    {
        "repo": "bahadir-bagoglu/turkce-cok-kullanilan-parolalar---turkish-most-used-passwords",
        "reason": "utkusen/turkce-wordlist dosyalarının çatalı/kopyası; ayrı kaynak sayılmadı.",
    },
    {
        "repo": "Blackh4n/Turkish_firstname-and-lastname_wordlist/a-z_firstname_lastname_uniq.txt",
        "reason": "12,8 milyon ad.soyad kombinasyonu (181 MB); tek başına dosyayı gereksiz büyütüyor. Ad ve soyad bileşenleri ayrı ayrı dahil edildi.",
    },
    {
        "repo": "k074m4n/tr-wordlist",
        "reason": "Yalnızca 1.193 tohum kelime; belirgin lisans dosyası yok ve mevcut kaynaklara kayda değer katkısı yok.",
    },
    {
        "repo": "utkusen/turkce-wordlist/corpus.txt",
        "reason": "Genel Türkçe kelime derlemi; csariyildiz sözlüğü ve denizsnet kelimeleriyle büyük ölçüde örtüşüyor.",
    },
]

TR_FOLD = str.maketrans(
    {
        "ç": "c",
        "ğ": "g",
        "ı": "i",
        "ö": "o",
        "ş": "s",
        "ü": "u",
        "â": "a",
        "î": "i",
        "û": "u",
        "Ç": "C",
        "Ğ": "G",
        "İ": "I",
        "Ö": "O",
        "Ş": "S",
        "Ü": "U",
        "Â": "A",
        "Î": "I",
        "Û": "U",
    }
)
_FOLD_CHARS = set("çğıöşüâîûÇĞİÖŞÜÂÎÛ")
_TR_LOWER = set("abcçdefgğhıijklmnoöprsştuüvyz")
_ASCII_WORD = re.compile(r"^[a-z]+$")
_TR_WORD = re.compile(r"^[a-zçğıöşü]+$")
_EMAIL_LIKE = re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}")


def log(message: str) -> None:
    print(message, flush=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_cached(source: dict, cache_dir: Path) -> Path:
    destination = cache_dir / source["file"]
    if destination.is_file() and destination.stat().st_size == source["bytes"] and sha256_file(destination) == source["sha256"]:
        return destination
    cache_dir.mkdir(parents=True, exist_ok=True)
    part = destination.with_suffix(destination.suffix + ".part")
    last_error: Exception | None = None
    for attempt in range(1, 4):
        try:
            log(f"  indiriliyor ({attempt}/3): {source['file']} ({source['bytes'] / 1048576:.1f} MB)")
            request = urllib.request.Request(
                source["url"], headers={"User-Agent": "HandshakeLab-TurkishWordlistBuilder/1.0"}
            )
            with urllib.request.urlopen(request, timeout=90) as response, part.open("wb") as out:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            if part.stat().st_size != source["bytes"] or sha256_file(part) != source["sha256"]:
                raise ValueError("boyut veya SHA-256 beklenenle uyuşmuyor")
            os.replace(part, destination)
            return destination
        except (OSError, ValueError, urllib.error.URLError) as exc:
            last_error = exc
            part.unlink(missing_ok=True)
            time.sleep(1.0)
    raise RuntimeError(f"Kaynak indirilemedi: {source['file']}: {last_error}")


def clean_candidate(value: str, *, min_len: int = 3, max_bytes: int = 63) -> str | None:
    """Adayı NFC'ye getirir; kontrol karakterlerini ve Latin dışı harfleri atar."""
    candidate = value.replace("\ufeff", "").strip()
    if not candidate:
        return None
    candidate = unicodedata.normalize("NFC", candidate)
    if len(candidate) < min_len:
        return None
    try:
        encoded = candidate.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if len(encoded) > max_bytes:
        return None
    for char in candidate:
        code = ord(char)
        if 32 <= code <= 126:
            continue
        category = unicodedata.category(char)
        if category[0] in ("L", "M") and "LATIN" in unicodedata.name(char, ""):
            continue
        return None
    return candidate


def ascii_fold(value: str) -> str:
    return value.translate(TR_FOLD)


def load_names(zf: zipfile.ZipFile) -> tuple[list[str], list[str]]:
    """Ad ve soyadları sıklık sırasına göre döndürür (mkozturk + Blackh4n)."""
    name_counts: dict[str, int] = {}
    surname_counts: dict[str, int] = {}

    def bump(target: dict[str, int], word: str, count: int) -> None:
        target[word] = max(target.get(word, 0), count)

    for filename in ("female_name_tally", "male_name_tally"):
        for line in zf.read(filename).decode("utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and _ASCII_WORD.fullmatch(parts[0].lower()) and parts[1].isdigit():
                bump(name_counts, parts[0].lower(), int(parts[1]))
    for line in zf.read("unisex_name_tally_filtered").decode("utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 4 and _ASCII_WORD.fullmatch(parts[0].lower()) and parts[-1].isdigit():
            bump(name_counts, parts[0].lower(), int(parts[-1]))
    for line in zf.read("lastname_tally.csv").decode("utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and _ASCII_WORD.fullmatch(parts[0].lower()) and parts[1].isdigit():
            bump(surname_counts, parts[0].lower(), int(parts[1]))
    return sorted(name_counts, key=lambda w: (-name_counts[w], w)), sorted(
        surname_counts, key=lambda w: (-surname_counts[w], w)
    )


def read_flag_dictionary(zf: zipfile.ZipFile) -> list[str]:
    words: list[str] = []
    with zf.open("tr_wordlist.csv") as raw:
        text = io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline="")
        reader = csv.reader(text)
        header = next(reader, None)
        if header != ["word", "id"]:
            raise ValueError("tr_wordlist.csv beklenen başlıkla başlamıyor")
        for row in reader:
            if len(row) != 2 or not row[1].strip().isdigit():
                continue
            word = row[0].strip().strip("\"'’‘“”").strip()
            word = word.replace("’", "'").replace("‘", "'").replace("'", "")
            if _TR_WORD.fullmatch(word) and 3 <= len(word) <= 30:
                words.append(word)
    return words


def build(cache_dir: Path, output_dir: Path) -> dict:
    by_key = {item["key"]: item for item in SOURCES}
    log(f"[1/4] Kaynaklar indiriliyor / doğrulanıyor ({len(SOURCES)} dosya)")
    files: dict[str, Path] = {}
    for source in SOURCES:
        files[source["key"]] = download_cached(source, cache_dir)
    log("[2/4] Adaylar okunuyor, normalize ediliyor, katmanlar sırayla ekleniyor…")

    ordered: list[str] = []
    seen: set[str] = set()
    added: Counter[str] = Counter()

    def add_candidate(value: str, bucket: str, *, fold: bool = True) -> bool:
        candidate = clean_candidate(value)
        if candidate is None:
            return False
        if _EMAIL_LIKE.fullmatch(candidate):
            return False
        is_new = False
        if candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
            added[bucket] += 1
            is_new = True
        if fold and any(char in _FOLD_CHARS for char in candidate):
            folded = clean_candidate(ascii_fold(candidate))
            if folded and folded not in seen:
                seen.add(folded)
                ordered.append(folded)
                added[f"{bucket}:ascii_fold"] += 1
        return is_new

    # 1) Sıklık sıralaması: utkusen count.txt ilk 100.000 satır.
    count_rows = 0
    with files["utkusen-count"].open("r", encoding="utf-8-sig", errors="replace") as handle:
        for line in handle:
            count_rows += 1
            if count_rows > 100000:
                break
            parts = line.rstrip("\r\n").split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                add_candidate(parts[1], "utkusen-count:ilk_100k")
    log(f"  sıklık ilk 100k sonrası: {len(ordered):,} aday")

    # 2) Utkusen Turkish wordlist (README'deki e-posta biçimi dosyada yok; @ içerenler gerçek parola).
    for line in files["utkusen-wordlist"].read_text(encoding="utf-8-sig", errors="replace").splitlines():
        add_candidate(line, "utkusen-wordlist")
    log(f"  utkusen sonrası: {len(ordered):,} aday")

    # 3) Kaganoglu birleşik Türkiye platformları parola listesi.
    for line in files["kaganoglu"].read_text(encoding="utf-8-sig", errors="replace").splitlines():
        add_candidate(line, "kaganoglu")
    log(f"  kaganoglu sonrası: {len(ordered):,} aday")

    # 4) Utku Basaran 100k aday listesi (README'sinde MIT beyanı var).
    for line in files["utkubasarann"].read_text(encoding="utf-8-sig", errors="replace").splitlines():
        add_candidate(line, "utkubasarann")
    log(f"  utkubasarann sonrası: {len(ordered):,} aday")

    # 5) Adlar ve soyadlar: mkozturk sıklık sırası + Blackh4n birleşimi.
    with zipfile.ZipFile(files["mkozturk"]) as zf:
        names_mk, surnames_mk = load_names(zf)
    black_names = {
        line.strip().lower()
        for line in files["blackh4n-firstnames"].read_text(encoding="utf-8-sig", errors="replace").splitlines()
        if _ASCII_WORD.fullmatch(line.strip().lower())
    }
    black_surnames = {
        line.strip().lower()
        for line in files["blackh4n-lastnames"].read_text(encoding="utf-8-sig", errors="replace").splitlines()
        if _ASCII_WORD.fullmatch(line.strip().lower())
    }
    name_rank = {word: -index for index, word in enumerate(names_mk)}
    surname_rank = {word: -index for index, word in enumerate(surnames_mk)}
    all_names = sorted(set(names_mk) | black_names, key=lambda w: (name_rank.get(w, 1), w))
    all_surnames = sorted(set(surnames_mk) | black_surnames, key=lambda w: (surname_rank.get(w, 1), w))
    for kind, words in (("adlar", all_names), ("soyadlar", all_surnames)):
        for word in words:
            add_candidate(word, f"{kind}:lower", fold=False)
            add_candidate(word[:1].upper() + word[1:], f"{kind}:title", fold=False)
            add_candidate(word.upper(), f"{kind}:upper", fold=False)
    log(f"  ad/soyad sonrası: {len(ordered):,} aday")

    # 6) Denizsnet günlük kelimeler (Türkçe + ASCII).
    for line in files["denizsnet-tr"].read_text(encoding="utf-8-sig", errors="replace").splitlines():
        add_candidate(line, "denizsnet:tr")
    for line in files["denizsnet-ascii"].read_text(encoding="utf-8-sig", errors="replace").splitlines():
        add_candidate(line, "denizsnet:ascii")
    log(f"  denizsnet sonrası: {len(ordered):,} aday")

    # 7) Genel Türkçe sözlük (Vikipedi kaynaklı, MIT) + ASCII katlama.
    with zipfile.ZipFile(files["csariyildiz"]) as zf:
        dictionary = read_flag_dictionary(zf)
    for word in dictionary:
        add_candidate(word, "csariyildiz:sozluk")
    log(f"  sözlük sonrası: {len(ordered):,} aday")

    # Çıktı + istatistikler
    log("[3/4] Tekilleştirilmiş wordlist yazılıyor…")
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / GENERATED_NAME
    temp_path = output_path.with_suffix(".txt.tmp")
    digest = hashlib.sha256()
    total_bytes = 0
    wpa_ascii = 0
    non_ascii = 0
    with temp_path.open("w", encoding="utf-8", newline="\n") as out:
        for candidate in ordered:
            line_bytes = (candidate + "\n").encode("utf-8")
            out.write(candidate)
            out.write("\n")
            digest.update(line_bytes)
            total_bytes += len(line_bytes)
            b = candidate.encode("utf-8")
            if any(value > 127 for value in b):
                non_ascii += 1
            if 8 <= len(b) <= 63 and all(32 <= value <= 126 for value in b):
                wpa_ascii += 1
    os.replace(temp_path, output_path)
    output_sha = digest.hexdigest()

    log("[4/4] Kaynak manifesti yazılıyor…")
    manifest = {
        "name": "Türkçe Birleşik Wordlist",
        "version": VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generator": "build_wordlist.py",
        "output": {
            "filename": GENERATED_NAME,
            "lines": len(ordered),
            "bytes": total_bytes,
            "sha256": output_sha,
            "non_ascii_lines": non_ascii,
            "wpa_ascii_8_63_lines": wpa_ascii,
        },
        "normalization": {
            "encoding": "UTF-8 (BOM yok), LF satır sonu",
            "unicode": "NFC",
            "length": "3–63 UTF-8 bayt; adayların baştaki/sondaki boşlukları kırpılır",
            "characters": "Yazdırılabilir ASCII + Latin harfler (Türkçe dahil); diğer yazı sistemleri ve kontrol karakterleri atılır",
            "email_like": "E-posta adresine benzeyen adaylar atılır",
            "dedupe": "Büyük/küçük harfe duyarlı, tam bayt eşitliği",
            "ascii_fold": "ç→c, ğ→g, ı→i, ö→o, ş→s, ü→u, â→a, î→i, û→u (büyük harf karşılıklarıyla); Türkçe karakter içeren adaylar için ek aday",
            "names": "Ad ve soyadlar lower / Title / UPPER olarak eklenir",
            "dictionary": "Yalnızca küçük harf Türkçe alfabe kelimeleri; 3–30 karakter",
            "count_ranking": "Yalnızca ilk 100.000 satır (sıklık sırası)",
        },
        "order": [
            "utkusen-count ilk 100k (sıklık sırası)",
            "utkusen-wordlist",
            "kaganoglu",
            "utkubasarann",
            "adlar (lower, Title, UPPER; mkozturk sıklık sırası önce)",
            "soyadlar (lower, Title, UPPER; mkozturk sıklık sırası önce)",
            "denizsnet Türkçe + ASCII",
            "csariyildiz sözlük + ASCII katlama",
        ],
        "added_by_bucket": dict(added),
        "sources": SOURCES,
        "excluded_or_not_used": EXCLUDED,
        "license_notice": (
            "Birleşik veri, farklı lisanslara ve lisansı belirtilmemiş kaynaklara dayanır. "
            "MIT/CC BY 4.0 kaynakları için atıf bilgileri kaynak kayıtlarındadır; "
            "lisans dosyası olmayan kaynakların hakları ilgili yazarlarında saklıdır."
        ),
    }
    (output_dir / MANIFEST_NAME).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Türkçe Birleşik Wordlist üreticisi")
    parser.add_argument(
        "--output-dir", default=str(Path(__file__).resolve().parent), help="Çıktı klasörü (varsayılan: betiğin yanı)"
    )
    parser.add_argument(
        "--cache-dir", default=str(Path(__file__).resolve().parent / "cache"), help="İndirilen kaynakların önbelleği"
    )
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass
    try:
        manifest = build(Path(args.cache_dir).expanduser(), Path(args.output_dir).expanduser())
    except Exception as exc:
        print(f"HATA: {exc}", file=sys.stderr)
        return 1
    out = manifest["output"]
    print()
    print(f"Tamamlandı: {out['filename']}")
    print(f"Satır         : {out['lines']:,}".replace(",", "."))
    print(f"Boyut         : {out['bytes'] / 1048576:.1f} MB ({out['bytes']:,} bayt)".replace(",", "."))
    print(f"SHA-256       : {out['sha256']}")
    print(f"WPA uyumlu ASCII (8–63 bayt): {out['wpa_ascii_8_63_lines']:,}".replace(",", "."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
