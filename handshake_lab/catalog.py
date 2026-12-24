"""Sistemdeki hazır kelime listeleri ve Hashcat kural dosyalarını bulur."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Iterable

from .errors import NotFoundError
from .utils import human_size

SYSTEM_WORDLIST_DIRS = (
    "/usr/share/wordlists",
    "/usr/share/seclists/Passwords",
)
SYSTEM_RULE_DIRS = (
    "/usr/share/hashcat/rules",
    "/usr/share/doc/hashcat/rules",
)

_SKIP_WORDLIST_DIR_NAMES = {
    "dirb",
    "dirbuster",
    "wfuzz",
    "sqlmap",
    "nikto",
    "feroxbuster",
    "gobuster",
    "wfuzz",
}
_WORDLIST_SUFFIXES = {".txt", ".lst", ".dict", ".gz"}
_RULE_SUFFIXES = {".rule"}
_MAX_WORDLIST_BYTES = 2 * 1024**3
_MAX_RULE_BYTES = 5 * 1024**2


def _catalog_id(prefix: str, path: Path) -> str:
    raw = str(path.resolve()).encode("utf-8", errors="surrogateescape")
    return f"sys-{prefix}-{hashlib.sha256(raw).hexdigest()[:14]}"


def _wordlist_priority(name: str) -> tuple[int, int, str]:
    lower = name.lower()
    base = Path(lower).name
    if base in ("rockyou.txt", "rockyou.txt.gz"):
        return (0, len(name), lower)
    if base in ("fasttrack.txt",):
        return (1, len(name), lower)
    if "password" in base or "pass" in base:
        return (2, len(name), lower)
    return (3, len(name), lower)


def _rule_priority(name: str) -> tuple[int, str]:
    base = Path(name).name.lower()
    preferred = [
        "best66.rule",
        "best64.rule",
        "rockyou-30000.rule",
        "d3ad0ne.rule",
        "dive.rule",
        "top5000.rule",
        "hob064.rule",
        "t0xlc.rule",
        "oneruletorulethemall.rule",
        "generated2.rule",
    ]
    try:
        return (preferred.index(base), name.lower())
    except ValueError:
        return (len(preferred), name.lower())


class SystemCatalog:
    """Sistem listelerini yalnızca izin verilen dizinlerden tarar."""

    def __init__(
        self,
        *,
        wordlist_dirs: Iterable[str | Path] = SYSTEM_WORDLIST_DIRS,
        rule_dirs: Iterable[str | Path] = SYSTEM_RULE_DIRS,
        max_wordlists: int = 80,
        max_rules: int = 60,
    ) -> None:
        self.wordlist_dirs = [Path(p) for p in wordlist_dirs]
        self.rule_dirs = [Path(p) for p in rule_dirs]
        self.max_wordlists = max_wordlists
        self.max_rules = max_rules
        self._wordlists: dict[str, dict] = {}
        self._rules: dict[str, dict] = {}
        self.refresh()

    def _walk(self, roots: Iterable[Path]) -> Iterable[Path]:
        for root in roots:
            try:
                if not root.is_dir():
                    continue
            except OSError:
                continue
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if not d.startswith(".") and d.lower() not in _SKIP_WORDLIST_DIR_NAMES
                )
                for filename in sorted(filenames):
                    if filename.startswith("."):
                        continue
                    yield Path(dirpath) / filename

    def refresh(self) -> None:
        wordlists: dict[str, dict] = {}
        seen_paths: set[str] = set()
        candidates: list[tuple[tuple, Path, os.stat_result]] = []
        for path in self._walk(self.wordlist_dirs):
            if path.suffix.lower() not in _WORDLIST_SUFFIXES:
                continue
            if path.name.lower().endswith(".tar.gz"):
                continue
            try:
                real = path.resolve(strict=True)
                resolved = str(real)
                if resolved in seen_paths:
                    continue
                stat = real.stat()
            except OSError:
                continue
            if not real.is_file() or stat.st_size <= 0 or stat.st_size > _MAX_WORDLIST_BYTES:
                continue
            seen_paths.add(resolved)
            label = label_for(real, self.wordlist_dirs)
            candidates.append((_wordlist_priority(label), real, stat))
        candidates.sort(key=lambda item: item[0])
        for _, real, stat in candidates[: self.max_wordlists]:
            cid = _catalog_id("w", real)
            wordlists[cid] = {
                "id": cid,
                "name": real.name,
                "label": label_for(real, self.wordlist_dirs),
                "size": stat.st_size,
                "size_label": human_size(stat.st_size),
                "source": "system",
                "compressed": real.suffix.lower() == ".gz",
                "path": str(real),
            }

        rules: dict[str, dict] = {}
        seen_rule_paths: set[str] = set()
        rule_candidates: list[tuple[tuple, Path, os.stat_result]] = []
        for path in self._walk(self.rule_dirs):
            if path.suffix.lower() not in _RULE_SUFFIXES:
                continue
            try:
                real = path.resolve(strict=True)
                resolved = str(real)
                if resolved in seen_rule_paths:
                    continue
                stat = real.stat()
            except OSError:
                continue
            if not real.is_file() or stat.st_size <= 0 or stat.st_size > _MAX_RULE_BYTES:
                continue
            seen_rule_paths.add(resolved)
            display = label_for(real, self.rule_dirs)
            rule_candidates.append((_rule_priority(display), real, stat))
        rule_candidates.sort(key=lambda item: item[0])
        for _, real, stat in rule_candidates[: self.max_rules]:
            cid = _catalog_id("r", real)
            display = label_for(real, self.rule_dirs)
            rules[cid] = {
                "id": cid,
                "name": display,
                "label": display,
                "size": stat.st_size,
                "size_label": human_size(stat.st_size),
                "source": "system",
                "path": str(real),
            }
        self._wordlists = wordlists
        self._rules = rules

    def public_wordlists(self) -> list[dict]:
        return [public_item(item) for item in self._wordlists.values()]

    def public_rules(self) -> list[dict]:
        return [public_item(item) for item in self._rules.values()]

    def get_wordlist(self, cid: str) -> dict:
        item = self._wordlists.get(cid)
        if item is None:
            raise NotFoundError("Seçilen sistem kelime listesi bulunamadı. Listeyi yenileyip tekrar dene.", code="wordlist_not_found")
        return dict(item)

    def get_rule(self, cid: str) -> dict:
        item = self._rules.get(cid)
        if item is None:
            raise NotFoundError("Seçilen sistem kural dosyası bulunamadı. Listeyi yenileyip tekrar dene.", code="rule_not_found")
        return dict(item)


def label_for(real: Path, roots: Iterable[Path]) -> str:
    for root in roots:
        try:
            rel = real.relative_to(root.resolve())
            return str(rel).replace(os.sep, "/")
        except (ValueError, OSError):
            continue
    return real.name


def public_item(item: dict) -> dict:
    """İç dosya yolunu API yanıtından çıkarır."""
    return {k: v for k, v in item.items() if k != "path"}
