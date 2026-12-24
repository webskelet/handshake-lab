from __future__ import annotations

from pathlib import Path

from handshake_lab.catalog import SystemCatalog
from handshake_lab.runner import ProcessOutcome
from handshake_lab.storage import DataStore
from handshake_lab.tools import Toolchain, ToolInfo


def make_toolchain(*, aircrack: bool = True, hashcat: bool = True, hcx: bool = True) -> Toolchain:
    def tool(key: str, name: str, enabled: bool) -> ToolInfo:
        path = f"/usr/bin/{name}" if enabled else None
        return ToolInfo(
            key=key,
            name=name,
            executable=path,
            available=enabled,
            path=path,
            version="test" if enabled else "",
            env_var=f"HANDSHAKE_LAB_{key.upper()}",
        )

    return Toolchain(
        aircrack=tool("aircrack", "aircrack-ng", aircrack),
        hashcat=tool("hashcat", "hashcat", hashcat),
        hcxpcapngtool=tool("hcxpcapngtool", "hcxpcapngtool", hcx),
    )


def empty_catalog() -> SystemCatalog:
    return SystemCatalog(wordlist_dirs=[], rule_dirs=[])


def new_store(tmp: Path) -> DataStore:
    return DataStore(tmp / "data")


def pcap_bytes() -> bytes:
    # 24 baytlık klasik pcap başlığı; testlerde yalnızca biçim algılama için yeterli.
    return bytes.fromhex("d4c3b2a1") + b"\x00" * 20


def hc_line(
    *,
    kind: str = "02",
    bssid_hex: str = "a1b2c3d4e5f6",
    essid: str = "Ev Ağı",
    key: str = "b",
) -> str:
    essid_hex = essid.encode("utf-8").hex()
    mic = (key * 32)[:32]
    if kind == "01":
        return f"WPA*01*{mic}*{bssid_hex}*001122334455*{essid_hex}***00"
    nonce = (key * 64)[:64]
    eapol = (key * 100)[:100]
    return f"WPA*02*{mic}*{bssid_hex}*001122334455*{essid_hex}*{nonce}*{eapol}*00"


def hc_capture_bytes(essid: str = "Ev Ağı", bssid_hex: str = "a1b2c3d4e5f6") -> bytes:
    lines = [
        hc_line(kind="02", bssid_hex=bssid_hex, essid=essid, key="a"),
        hc_line(kind="01", bssid_hex=bssid_hex, essid=essid, key="c"),
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def sample_network(**overrides) -> dict:
    network = {
        "bssid": "A1:B2:C3:D4:E5:F6",
        "essid": "Ev Ağı",
        "essid_hex": "Ev Ağı".encode("utf-8").hex(),
        "encryption": "WPA",
        "detail": "1 handshake, with PMKID",
        "handshake": 1,
        "pmkid": True,
        "hashes": 2,
        "usable": True,
        "aircrack_usable": True,
        "source": "aircrack-ng+hc22000",
    }
    network.update(overrides)
    return network


class FakeRunner:
    """Dış süreç başlatmadan çıktı ve dosya yan etkilerini taklit eder."""

    def __init__(self, handler=None) -> None:
        self.handler = handler
        self.calls: list[dict] = []

    def run(
        self,
        command,
        *,
        cwd,
        on_line,
        cancel_event=None,
        stdin_text=None,
        env=None,
        timeout=None,
    ):
        call = {
            "command": [str(item) for item in command],
            "cwd": Path(cwd),
            "stdin_text": stdin_text,
            "timeout": timeout,
        }
        self.calls.append(call)
        if self.handler is None:
            return ProcessOutcome(0)
        return self.handler(call["command"], Path(cwd), on_line, cancel_event, call)


def find_arg(command: list[str], flag: str) -> str | None:
    try:
        return command[command.index(flag) + 1]
    except (ValueError, IndexError):
        return None


class FakeHashcatHandler:
    """`hashcat --show` ve kırma çağrılarını gerçek potfile biçiminden bağımsız taklit eder.

    Gerçek Hashcat pot dosyası 22000 modunda PMK*ESSID biçimindedir; uygulama
    eşleştirmeyi `--show` ile yapar. Bu sahte işleyici de aynı sözleşmeyi
    (show komutu hash:parola döndürür, kırma komutu stdout'a sızdırır) uygular.
    """

    def __init__(self, key: str = "api-parolasi") -> None:
        self.key = key
        self.keys: dict[str, str] = {}
        self.cracking_calls = 0
        self.show_calls = 0
        self.cracking_commands: list[list[str]] = []
        self.show_commands: list[list[str]] = []

    def __call__(self, command, cwd, on_line, cancel_event, call):
        if not command[0].endswith("hashcat"):
            raise AssertionError(f"Beklenmeyen komut: {command}")
        pot = find_arg(command, "--potfile-path") or ""
        if "--show" in command:
            self.show_calls += 1
            self.show_commands.append(list(command))
            hash_file = Path(command[-1])
            key = self.keys.get(pot)
            if key is not None:
                for line in hash_file.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        on_line(f"{line}:{key}")
            return ProcessOutcome(0)
        self.cracking_calls += 1
        self.cracking_commands.append(list(command))
        on_line("* Device #1: Fake GPU")
        on_line("Status...........: Running")
        on_line("Progress.........: 5/10 (50.00%)")
        on_line("Speed.#1.........: 42 H/s")
        self.keys[pot] = self.key
        hash_file = Path(command[-2])
        first_line = hash_file.read_text(encoding="utf-8").strip().splitlines()[0]
        # Gerçek Hashcat'in stdout'a parola sızdırmasını taklit et: günlükte görünmemeli.
        on_line(first_line + ":" + self.key)
        on_line("Status...........: Cracked")
        return ProcessOutcome(0)
