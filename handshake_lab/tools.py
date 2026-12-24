"""Kali araçlarının keşfi ve sürüm bilgileri."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from typing import Mapping


_ENV_OVERRIDES = {
    "aircrack": "HANDSHAKE_LAB_AIRCRACK",
    "hashcat": "HANDSHAKE_LAB_HASHCAT",
    "hcxpcapngtool": "HANDSHAKE_LAB_HCXPCAPNGTOOL",
}


def _probe_version(path: str, args: list[str], pattern: str) -> str:
    try:
        done = subprocess.run(
            [path, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=4,
            check=False,
        )
        text = (done.stdout or b"").decode("utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.search(pattern, text)
    if match:
        return match.group(1)
    for line in text.splitlines():
        token = re.search(r"\b(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?)\b", line)
        if token:
            return token.group(1)
    return ""


@dataclass(frozen=True)
class ToolInfo:
    key: str
    name: str
    executable: str | None
    available: bool
    path: str | None = None
    version: str = ""
    role: str = ""
    install_hint: str = ""
    env_var: str = ""

    def public(self) -> dict:
        return asdict(self)


@dataclass
class Toolchain:
    aircrack: ToolInfo
    hashcat: ToolInfo
    hcxpcapngtool: ToolInfo

    def public(self) -> dict:
        return {
            "aircrack": self.aircrack.public(),
            "hashcat": self.hashcat.public(),
            "hcxpcapngtool": self.hcxpcapngtool.public(),
            "ready_aircrack": self.aircrack.available,
            "ready_hashcat": self.hashcat.available and self.hcxpcapngtool.available,
            "ready_hc22000": self.hashcat.available,
        }

    @classmethod
    def detect(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        probe_versions: bool = True,
    ) -> "Toolchain":
        source = os.environ if env is None else env

        def locate(key: str, default: str) -> tuple[str | None, str | None]:
            env_key = _ENV_OVERRIDES[key]
            override = source.get(env_key)
            candidate = override if override is not None else default
            if not candidate:
                return None, None
            found = shutil.which(candidate)
            if not found and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                found = candidate
            return found, env_key

        def build(key: str, name: str, default: str, role: str, version_args: list[str], pattern: str) -> ToolInfo:
            path, env_key = locate(key, default)
            version = ""
            if path and probe_versions:
                version = _probe_version(path, version_args, pattern)
            return ToolInfo(
                key=key,
                name=name,
                executable=path,
                available=bool(path),
                path=path,
                version=version,
                role=role,
                install_hint=f"sudo apt install -y {'hcxtools' if key == 'hcxpcapngtool' else name}",
                env_var=env_key,
            )

        return cls(
            aircrack=build(
                "aircrack",
                "aircrack-ng",
                "aircrack-ng",
                "CPU üzerinde WPA/WPA2 el sıkışması ve PMKID kelime listesi denemesi",
                ["--help"],
                r"Aircrack-ng\s+([0-9][^\s]*)",
            ),
            hashcat=build(
                "hashcat",
                "hashcat",
                "hashcat",
                "GPU/CPU üzerinde 22000 formatı, kural ve maske desteği",
                ["--version"],
                r"v?([0-9]+(?:\.[0-9]+)+(?:-[^\s]+)?)",
            ),
            hcxpcapngtool=build(
                "hcxpcapngtool",
                "hcxpcapngtool",
                "hcxpcapngtool",
                "CAP/PCAP/PCAPNG dosyalarını Hashcat 22000 formatına dönüştürür",
                ["--version"],
                r"hcxpcapngtool\s+([0-9][^\s]*)",
            ),
        )
