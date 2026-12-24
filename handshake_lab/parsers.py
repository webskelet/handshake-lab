"""Harici araç çıktıları ve 22000 hash biçimi için ayrıştırıcılar."""

from __future__ import annotations

import codecs
import re
from typing import Iterable, Iterator

from .utils import clean_essid, decode_essid, hex_to_bssid

ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_]|[()*+./-][0-9A-Za-z])"
)


def strip_ansi(value: str) -> str:
    return ANSI_RE.sub("", value)


class TerminalLineBuffer:
    """PTY çıktısını ANSI dizilerinden ve satır sonlarından bağımsız parçalara böler."""

    def __init__(self, *, max_line: int = 65536) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._chars: list[str] = []
        self._state = "normal"
        self._max_line = max_line

    def _emit(self, out: list[str]) -> None:
        if self._chars:
            out.append("".join(self._chars))
            self._chars = []

    def feed(self, data: bytes) -> list[str]:
        return self.feed_text(self._decoder.decode(data))

    def feed_text(self, text: str) -> list[str]:
        out: list[str] = []
        for ch in text:
            state = self._state
            if state == "normal":
                if ch == "\x1b":
                    self._state = "esc"
                elif ch == "\r" or ch == "\n":
                    self._emit(out)
                elif ch == "\b":
                    if self._chars:
                        self._chars.pop()
                elif ch == "\t":
                    self._chars.append("    ")
                elif ord(ch) >= 32 and ch != "\x7f":
                    self._chars.append(ch)
                    if len(self._chars) >= self._max_line:
                        self._emit(out)
            elif state == "esc":
                if ch == "[":
                    self._state = "csi"
                elif ch == "]":
                    self._state = "osc"
                elif ch in ("P", "^", "_"):
                    self._state = "st"
                elif ch in "()*+-./":
                    self._state = "charset"
                elif ch == "\x1b":
                    self._state = "esc"
                else:
                    self._state = "normal"
            elif state == "csi":
                if "@" <= ch <= "~":
                    self._state = "normal"
            elif state == "osc":
                if ch == "\x07":
                    self._state = "normal"
                elif ch == "\x1b":
                    self._state = "osc_esc"
            elif state == "osc_esc":
                if ch == "\\":
                    self._state = "normal"
                elif ch != "\x1b":
                    self._state = "osc"
            elif state == "st":
                if ch == "\x1b":
                    self._state = "st_esc"
            elif state == "st_esc":
                if ch == "\\":
                    self._state = "normal"
                elif ch != "\x1b":
                    self._state = "st"
            elif state == "charset":
                self._state = "normal"
        return out

    def flush(self) -> list[str]:
        out: list[str] = []
        self._emit(out)
        return out


_NETWORK_ROW_RE = re.compile(
    r"^\s*\d+\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s{2,}(.*?)\s{2,}"
    r"(?:EAPOL\+)?(No data - WEP or WPA|WPA|WEP|None|Unknown)(?:\s+\((.*)\))?\s*$"
)


def _iter_lines(value: str | Iterable[str]) -> Iterator[str]:
    if isinstance(value, str):
        yield from value.splitlines()
    else:
        yield from value


def parse_aircrack_networks(value: str | Iterable[str]) -> list[dict]:
    """`aircrack-ng` ağ tablosunu yapılandırılmış hedeflere dönüştürür."""
    networks: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for raw in _iter_lines(value):
        for piece in str(raw).replace("\r", "\n").splitlines() or [str(raw)]:
            clean = strip_ansi(piece)
            match = _NETWORK_ROW_RE.match(clean)
            if not match:
                continue
            bssid, essid, kind, detail = match.groups()
            bssid = bssid.upper()
            essid = clean_essid(essid)
            detail = detail or ""
            handshake = 0
            pmkid = False
            if kind == "WPA":
                hs = re.search(r"(\d+)\s+handshake", detail)
                if hs:
                    handshake = int(hs.group(1))
                pmkid = "PMKID" in detail.upper()
            usable = bool(kind == "WPA" and (handshake > 0 or pmkid))
            key = (bssid, essid)
            if key in seen:
                continue
            seen.add(key)
            networks.append(
                {
                    "bssid": bssid,
                    "essid": essid,
                    "encryption": kind,
                    "detail": detail,
                    "handshake": handshake,
                    "pmkid": pmkid,
                    "hashes": 0,
                    "usable": usable,
                    "aircrack_usable": usable,
                    "source": "aircrack-ng",
                }
            )
    return networks


def parse_hc22000(value: str | Iterable[str]) -> dict:
    """22000 satırlarını doğrular; ağları ve hash kayıtlarını döndürür."""
    hashes: list[dict] = []
    invalid = 0
    seen_lines: set[str] = set()
    for raw in _iter_lines(value):
        line = str(raw).strip()
        if not line:
            continue
        if not line.startswith("WPA*"):
            continue
        parts = line.split("*")
        valid_fields = (
            len(parts) >= 9
            and parts[0] == "WPA"
            and parts[1] in ("01", "02")
            and re.fullmatch(r"[0-9A-Fa-f]{32}", parts[2] or "") is not None
            and re.fullmatch(r"[0-9A-Fa-f]{12}", parts[3] or "") is not None
            and re.fullmatch(r"[0-9A-Fa-f]{12}", parts[4] or "") is not None
            and re.fullmatch(r"(?:[0-9A-Fa-f]{2}){0,32}", parts[5] or "") is not None
            and re.fullmatch(r"[0-9A-Fa-f]{2}", (parts[8] or "").strip()) is not None
        )
        if valid_fields and parts[1] == "02":
            valid_fields = (
                re.fullmatch(r"[0-9A-Fa-f]{64}", parts[6] or "") is not None
                and re.fullmatch(r"(?:[0-9A-Fa-f]{2}){4,}", parts[7] or "") is not None
            )
        elif valid_fields and parts[1] == "01":
            valid_fields = (parts[6] or "") == "" and (parts[7] or "") == ""
        valid = valid_fields
        if not valid or line in seen_lines:
            if not valid:
                invalid += 1
            continue
        seen_lines.add(line)
        bssid_hex = parts[3].upper()
        essid_hex = parts[5].lower()
        hashes.append(
            {
                "line": line,
                "kind": "pmkid" if parts[1] == "01" else "eapol",
                "bssid": hex_to_bssid(bssid_hex),
                "bssid_hex": bssid_hex.lower(),
                "essid_hex": essid_hex,
                "essid": decode_essid(essid_hex),
            }
        )
    groups: dict[tuple[str, str], dict] = {}
    for item in hashes:
        key = (item["bssid"], item["essid_hex"])
        group = groups.setdefault(
            key,
            {
                "bssid": item["bssid"],
                "essid": item["essid"],
                "essid_hex": item["essid_hex"],
                "pmkid_count": 0,
                "eapol_count": 0,
            },
        )
        group["pmkid_count" if item["kind"] == "pmkid" else "eapol_count"] += 1
    networks: list[dict] = []
    for group in groups.values():
        count = group["pmkid_count"] + group["eapol_count"]
        detail = f"{group['eapol_count']} EAPOL, {group['pmkid_count']} PMKID"
        networks.append(
            {
                "bssid": group["bssid"],
                "essid": group["essid"],
                "essid_hex": group["essid_hex"],
                "encryption": "WPA",
                "detail": detail,
                "handshake": group["eapol_count"],
                "pmkid": group["pmkid_count"] > 0,
                "hashes": count,
                "usable": count > 0,
                "aircrack_usable": False,
                "source": "hc22000",
            }
        )
    networks.sort(key=lambda n: (n["essid"].lower(), n["bssid"]))
    return {"networks": networks, "hashes": hashes, "invalid": invalid}


def filter_hashes(hashes: Iterable[dict], *, bssid_hex: str, essid_hex: str | None = None) -> list[dict]:
    bssid_hex = bssid_hex.lower()
    if essid_hex is not None:
        essid_hex = essid_hex.lower()
    return [
        item
        for item in hashes
        if item["bssid_hex"] == bssid_hex
        and (essid_hex is None or item["essid_hex"] == essid_hex)
    ]


class AircrackOutputParser:
    """aircrack-ng ilerleme, anahtar ve hata satırlarını yorumlar."""

    KEY_LINE_RE = re.compile(r"^\s*KEY FOUND! \[ (.*) \][ \t]*$")
    HEX_ROW_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}[ \t]+){7,}[0-9A-Fa-f]{2}$")
    PROGRESS_RE = re.compile(
        r"\[\s*(\d+):(\d+):(\d+)\]\s+(\d+)\s*/\s*(\d+)\s+keys tested\s*\(([^)]*)\)"
    )

    def __init__(self) -> None:
        self.key: str | None = None
        self.tested = 0
        self.total = 0
        self.speed = ""
        self.error_code: str | None = None
        self.error_line: str | None = None
        self.exhausted = False

    def _set_issue(self, code: str, line: str) -> None:
        if self.error_code is None:
            self.error_code = code
            self.error_line = line

    def feed(self, line: str) -> str | None:
        clean = strip_ansi(line).replace("\x00", "")
        key_match = self.KEY_LINE_RE.match(clean)
        if key_match:
            self.key = key_match.group(1)
            return None
        progress = self.PROGRESS_RE.findall(clean)
        if progress:
            _, _, _, tested, total, speed = progress[-1]
            self.tested = int(tested)
            self.total = int(total)
            self.speed = speed.strip()
            return None
        stripped = clean.strip()
        if not stripped:
            return None
        lower = stripped.lower()
        if (
            "key not found" in lower
            or "passphrase not in dictionary" in lower
            or "failed. passphrase not in" in lower
        ):
            self.exhausted = True
        if "no valid wpa handshakes found" in lower:
            self._set_issue("no_handshake", stripped)
        elif "no matching network found" in lower:
            self._set_issue("no_matching", stripped)
        elif "no networks found" in lower:
            self._set_issue("no_networks", stripped)
        elif "please specify a dictionary" in lower:
            self._set_issue("no_wordlist", stripped)
        elif "error: opening dictionary" in lower or "error: processing dictionary" in lower:
            self._set_issue("dictionary", stripped)
        elif "failed to open" in lower or ("no such file or directory" in lower and "dictionary" not in lower):
            self._set_issue("cannot_open", stripped)
        elif "invalid packet capture length" in lower or "read error" in lower:
            self._set_issue("bad_capture", stripped)
        # Aircrack-ng'in durum ekranı aday/anahtar materyalini içerebilir; günlüğe yazma.
        if (
            "keys tested" in lower
            or "current passphrase:" in lower
            or "master key" in lower
            or "transient key" in lower
            or "eapol hmac" in lower
            or "time left:" in lower
            or self.HEX_ROW_RE.match(stripped)
        ):
            return None
        return stripped[:2000]


_HASHCAT_IGNORE_PREFIXES = (
    "Status.",
    "Progress.",
    "Candidates.",
    "Bitmaps",
    "Salts.",
    "Hashes.",
    "Rejected.",
    "Restore.",
    "Recovered.",
    "Speed.",
    "Time.",
    "Guess.",
    "Hardware.",
    "HWMon.",
    "Memory.",
    "Temp.",
    "Fan.",
    "Util.",
    "Kernel.",
    "Workload",
    "Watchdog",
    "Iteration",
    "Hash.",
    "Started.",
    "Stopped.",
    "Session.",
    "Runtime.",
    "Estimated.",
    "Queue.",
    "Autoversion.",
    "Version.",
    "Build.",
    "Host.",
    "Profile.",
    "Optimized.",
    "Brain.",
    "Dictionary cache hit",
    "* Filename",
    "* Passwords",
    "* Runtime",
    "* Time",
    "Applicable optimizations",
)


class HashcatOutputParser:
    """Hashcat durum ekranını ve hata ipuçlarını ayrıştırır."""

    STATUS_RE = re.compile(r"^Status\.+:\s*(.+?)\s*$")
    PROGRESS_RE = re.compile(r"^Progress\.+:\s*(\d+)/(\d+)\s*\(([\d.]+)%\)")
    SPEED_RE = re.compile(r"^Speed\.[^:]+:\s*(.+?)\s*$")
    RECOVERED_RE = re.compile(r"^Recovered\.+:\s*(\d+)/(\d+)")
    PMK_POT_LINE_RE = re.compile(r"^[0-9a-fA-F]{64}\*[0-9a-fA-F]{0,64}:")

    def __init__(self) -> None:
        self.status = ""
        self.tested = 0
        self.total = 0
        self.percent: float | None = None
        self.speed = ""
        self.recovered = 0
        self.error_lines: list[str] = []

    def _remember_issue(self, raw: str) -> None:
        lower = raw.lower()
        needles = (
            "no devices found",
            "no devices left",
            "cl_platform_not_found",
            "token length exception",
            "separator unmatched",
            "no hashes loaded",
            "hashfile",
            "not enough",
            "out of memory",
            "cannot",
            "error",
            "failed",
            "invalid",
            "unsupported",
            "exhausted",
        )
        if any(n in lower for n in needles) and raw not in self.error_lines:
            self.error_lines.append(raw[:500])
            if len(self.error_lines) > 8:
                self.error_lines = self.error_lines[-8:]

    def feed(self, line: str) -> str | None:
        clean = strip_ansi(line).replace("\x00", "").rstrip()
        stripped = clean.strip()
        if not stripped:
            return None
        status = self.STATUS_RE.match(stripped)
        if status:
            value = status.group(1).strip().lower()
            self.status = value
            for known in ("cracked", "exhausted", "aborted", "running", "paused", "init"):
                if value.startswith(known):
                    self.status = known
                    break
            return None
        prog = self.PROGRESS_RE.match(stripped)
        if prog:
            self.tested = int(prog.group(1))
            self.total = int(prog.group(2))
            try:
                self.percent = float(prog.group(3))
            except ValueError:
                self.percent = None
            return None
        speed = self.SPEED_RE.match(stripped)
        if speed:
            self.speed = speed.group(1).strip()
            return None
        rec = self.RECOVERED_RE.match(stripped)
        if rec:
            self.recovered = int(rec.group(1))
            return None
        if stripped.startswith(_HASHCAT_IGNORE_PREFIXES):
            return None
        # Cracked satırlar parola içerebilir; --outfile kullanılsa bile savunmalı olarak yut.
        if stripped.startswith("WPA*") or self.PMK_POT_LINE_RE.match(stripped):
            return None
        self._remember_issue(stripped)
        return stripped[:2000]


def parse_hashcat_show_output(lines: Iterable[str]) -> str | None:
    """`hashcat --show --outfile-format 1,2` çıktısından parolayı okur.

    Hashcat 22000 pot dosyasında hash'i ``<PMK>*<ESSID_HEX>`` biçiminde saklar;
    bu yüzden pot dosyasını kendimiz eşleştirmek yerine Hashcat'in --show
    sonucunu kullanırız. Dönen parolanın baştaki/sondaki boşlukları korunur.
    """
    for raw in lines:
        line = strip_ansi(str(raw)).rstrip("\r\n").lstrip(" \t")
        if not line.startswith("WPA*") or ":" not in line:
            continue
        hash_part, password = line.split(":", 1)
        if re.match(r"^WPA\*0[12]\*", hash_part):
            return password
    return None
