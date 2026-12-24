"""Küçük, bağımlılıksız yardımcı fonksiyonlar."""

from __future__ import annotations

import datetime as _dt
import hashlib
import os
import re
import secrets
from pathlib import Path
from typing import Any, Iterable

from .errors import ValidationError


def utc_now() -> str:
    return (
        _dt.datetime.now(_dt.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def new_id(prefix: str, nbytes: int = 6) -> str:
    return f"{prefix}_{secrets.token_hex(nbytes)}"


def sanitize_display_filename(name: str, *, fallback: str = "dosya") -> str:
    """Dosya sistemine değil, yalnızca arayüze giden bir ad üretir."""
    name = str(name or "").replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ord(ch) >= 32 and ch != "\x7f").strip()
    if not name:
        return fallback
    if len(name) > 160:
        dot = name.rfind(".")
        suffix = name[dot:] if dot > 0 and len(name) - dot <= 12 else ""
        name = name[: max(1, 160 - len(suffix))] + suffix
    return name


def shell_safe_name(name: str) -> str:
    """Sistem listelerinden türeyen dosya adları için güvenli bir sonek."""
    stem = Path(name).name
    if stem.lower().endswith(".gz"):
        stem = stem[:-3]
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._") or "wordlist"
    return stem[:80]


def normalize_bssid(value: str) -> str:
    raw = re.sub(r"[^0-9A-Fa-f]", "", str(value or ""))
    if len(raw) != 12:
        raise ValidationError("BSSID 12 haneli bir MAC adresi olmalı (ör. AA:BB:CC:DD:EE:FF).")
    raw = raw.upper()
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


def bssid_to_hex(bssid: str) -> str:
    return normalize_bssid(bssid).replace(":", "").lower()


def hex_to_bssid(value: str) -> str:
    raw = re.sub(r"[^0-9A-Fa-f]", "", str(value or "")).upper()
    if len(raw) != 12:
        raise ValidationError("Geçersiz BSSID.")
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


def clean_essid(value: str) -> str:
    text = str(value or "")
    text = "".join(ch if ord(ch) >= 32 and ch != "\x7f" else "?" for ch in text)
    return text[:128]


def decode_essid(hex_value: str) -> str:
    try:
        raw = bytes.fromhex(hex_value)
    except ValueError:
        return "(geçersiz ESSID)"
    text = raw.decode("utf-8", errors="replace")
    text = clean_essid(text)
    return text if text else "(gizli ağ)"


def safe_join(root: Path, *parts: str) -> Path:
    """Kök dizin dışına çıkmayan yol birleştirme."""
    root_r = root.resolve()
    candidate = root_r.joinpath(*parts).resolve()
    if candidate != root_r and root_r not in candidate.parents:
        raise ValidationError("Geçersiz dosya yolu.")
    return candidate


def default_data_dir() -> Path:
    env = os.environ.get("HANDSHAKE_LAB_DATA")
    if env:
        return Path(env).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg).expanduser() / "handshake-lab"
    return Path.home() / ".local" / "share" / "handshake-lab"


def human_size(num: float | int | None) -> str:
    if num is None:
        return "—"
    size = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}".replace(".", ",")
        size /= 1024
    return f"{size:.1f} TB"


def human_duration(seconds: float | int | None) -> str:
    if seconds is None:
        return "—"
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h} sa {m} dk"
    if m:
        return f"{m} dk {s} sn"
    return f"{s} sn"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_unlink(path: Path | None) -> None:
    if path is None:
        return
    try:
        Path(path).unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def chmod_best_effort(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def truncate_text(text: Iterable[str], limit: int = 2000) -> str:
    value = "".join(text) if not isinstance(text, str) else text
    value = value.replace("\x00", "").rstrip("\r\n")
    if len(value) > limit:
        value = value[: limit - 1] + "…"
    return value


def estimate_mask_keyspace(mask: str) -> int | None:
    """Desteklenen yerleşik mask placeholder'ları için aday sayısı."""
    sizes = {"l": 26, "u": 26, "d": 10, "h": 16, "H": 16, "s": 33, "a": 95, "b": 256}
    total = 1
    i = 0
    while i < len(mask):
        ch = mask[i]
        if ch == "?":
            if i + 1 >= len(mask):
                return None
            nxt = mask[i + 1]
            if nxt == "?":
                i += 2
                continue
            if nxt not in sizes:
                return None
            total *= sizes[nxt]
            i += 2
            continue
        total *= 1
        i += 1
    return total


_MASK_PLACEHOLDERS = set("ludhHsa?b")


def validate_mask(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Maske bir metin olmalı.")
    mask = value.strip(" \t")
    if not mask:
        raise ValidationError("Maske boş olamaz.")
    if len(mask) > 64:
        raise ValidationError("Maske en fazla 64 karakter olabilir.")
    if mask.startswith("-"):
        raise ValidationError("Maske tire (-) ile başlayamaz.")
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in mask):
        raise ValidationError("Maske yalnızca yazdırılabilir ASCII karakterler içerebilir.")
    i = 0
    while i < len(mask):
        if mask[i] == "?":
            if i + 1 >= len(mask):
                raise ValidationError("Eksik maske placeholder'ı: soru işaretinden sonra bir karakter olmalı (ör. ?d).")
            nxt = mask[i + 1]
            if nxt in "1234":
                raise ValidationError("Özel karakter setleri (?1–?4) bu arayüzde tanımlı değil.")
            if nxt not in _MASK_PLACEHOLDERS:
                raise ValidationError(
                    "Geçersiz maske placeholder'ı. Desteklenenler: ?l ?u ?d ?h ?H ?s ?a ?b ??."
                )
            i += 2
        else:
            i += 1
    return mask


def validate_essid(value: Any, *, required: bool = False) -> str | None:
    if value is None:
        if required:
            raise ValidationError("ESSID belirtilmedi.")
        return None
    if not isinstance(value, str):
        raise ValidationError("ESSID bir metin olmalı.")
    value = value.replace("\x00", "")
    if len(value.encode("utf-8", errors="replace")) > 32:
        raise ValidationError("ESSID en fazla 32 bayt olabilir.")
    if required and value == "":
        return ""
    return value
