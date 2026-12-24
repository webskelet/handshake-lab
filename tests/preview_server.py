"""Geliştirme önizlemesi: gerçek Kali araçları olmadan sahte verilerle arayüz sunar.

Yalnızca arayüzü görsel olarak denemek içindir; gerçek kırma yapmaz.
"""

from __future__ import annotations

import argparse
import gzip
import http.client
import json
import shutil
import time
import urllib.parse
from pathlib import Path

from handshake_lab.catalog import SystemCatalog
from handshake_lab.runner import ProcessOutcome
from handshake_lab.server import LabApplication
from handshake_lab.utils import utc_now

from tests.helpers import FakeRunner, find_arg, hc_capture_bytes, hc_line, make_toolchain, pcap_bytes

ROOT = Path(__file__).resolve().parent.parent
PREVIEW_HASHCAT_KEYS: dict[str, str] = {}


def make_preview_catalog(base: Path) -> SystemCatalog:
    worddir = base / "system" / "wordlists"
    ruledir = base / "system" / "rules"
    worddir.mkdir(parents=True, exist_ok=True)
    ruledir.mkdir(parents=True, exist_ok=True)
    words = ("yanlis\n" * 200 + "ev-gizli-parola\nkahve2026!\nyeni-parola-42\n").encode("utf-8")
    (worddir / "rockyou.txt.gz").write_bytes(gzip.compress(words))
    (worddir / "fasttrack.txt").write_text("123456\npassword\n" * 4, encoding="utf-8")
    (ruledir / "best66.rule").write_text(":\nc\n$\n", encoding="utf-8")
    (ruledir / "dive.rule").write_text("c\n$1\n$!\n", encoding="utf-8")
    return SystemCatalog(wordlist_dirs=[worddir], rule_dirs=[ruledir])


def preview_handler(command, cwd, on_line, cancel_event, call):
    name = Path(command[0]).name
    if name == "hcxpcapngtool":
        out = Path(find_arg(command, "-o"))
        essid = "Evim_5G"
        out.write_text(
            hc_line(kind="01", bssid_hex="aabbccddee02", essid=essid, key="c")
            + "\n"
            + hc_line(kind="02", bssid_hex="aabbccddee02", essid=essid, key="a")
            + "\n",
            encoding="utf-8",
        )
        return ProcessOutcome(0)
    if name == "hashcat":
        pot = find_arg(command, "--potfile-path") or ""
        if "--show" in command:
            key = PREVIEW_HASHCAT_KEYS.get(pot)
            if key is not None:
                hash_file = Path(command[-1])
                for line in hash_file.read_text(encoding="utf-8").strip().splitlines():
                    on_line(f"{line}:{key}")
            return ProcessOutcome(0)
        on_line("* Device #1: Fake GPU (yalnızca önizleme)")
        on_line("Status...........: Running")
        on_line("Progress.........: 42/100 (42.00%)")
        on_line("Speed.#1.........: 184.2 kH/s")
        time.sleep(0.7)
        if cancel_event is not None and cancel_event.is_set():
            return ProcessOutcome(None, cancelled=True)
        PREVIEW_HASHCAT_KEYS[pot] = "yeni-parola-42"
        on_line("Status...........: Cracked")
        return ProcessOutcome(0)
    if name == "aircrack-ng":
        on_line("Opening yakalama...")
        on_line("[00:00:00] 10/100 keys tested (2.20 k/s)")
        on_line("[00:00:01] 42/100 keys tested (3.10 k/s)")
        time.sleep(0.7)
        on_line("KEY FOUND! [ yeni-parola-42 ]")
        return ProcessOutcome(0)
    raise AssertionError(f"Beklenmeyen önizleme komutu: {command}")


def api(port: int, method: str, path: str, body=None, headers=None, raw_response=False):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"X-Handshake-Lab": "1"}
    if headers:
        h.update(headers)
    data = None
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        h["Content-Type"] = "application/json"
    elif isinstance(body, (bytes, bytearray)):
        data = bytes(body)
    if data is not None:
        h["Content-Length"] = str(len(data))
    conn.request(method, path, body=data, headers=h)
    response = conn.getresponse()
    payload = response.read()
    status = response.status
    conn.close()
    if raw_response:
        return status, payload
    return status, json.loads(payload.decode("utf-8"))


def seed(app: LabApplication) -> None:
    port = app.port
    catalog = app.catalog
    wordlist = next(item for item in catalog.public_wordlists() if item["label"] == "rockyou.txt.gz")

    # 1) HC22000 yakalaması: hemen çözülen bir iş.
    status, upload = api(port, "POST", "/api/captures/upload?filename=" + urllib.parse.quote("Ev Ağı.hc22000"), hc_capture_bytes())
    assert status == 201, upload
    cap1 = upload["capture"]["id"]
    status, analyzed = api(port, "POST", f"/api/captures/{cap1}/analyze")
    assert status == 200, analyzed
    status, created = api(
        port,
        "POST",
        "/api/jobs",
        {
            "capture_id": cap1,
            "bssid": "A1:B2:C3:D4:E5:F6",
            "essid": "Ev Ağı",
            "method": "hashcat",
            "mode": "wordlist",
            "wordlist_id": wordlist["id"],
        },
    )
    assert status == 201, created
    wait_job(port, created["job"]["id"])
    # Çözülen işin parolasını önizleme için sabitle.
    app.store.update_job(created["job"]["id"], key="ev-gizli-parola", error=None, message="Parola bulundu ve doğrulandı.")

    # 2) CAP yakalaması: iki ağ; biri kullanılamayan komşu ağı.
    status, upload = api(
        port,
        "POST",
        "/api/captures/upload?filename=" + urllib.parse.quote("Mahalle.cap"),
        pcap_bytes() + b"\x99",
    )
    assert status == 201, upload
    cap2 = upload["capture"]["id"]
    networks = [
        {
            "bssid": "AA:BB:CC:DD:EE:02",
            "essid": "Evim_5G",
            "essid_hex": "Evim_5G".encode().hex(),
            "encryption": "WPA",
            "detail": "1 handshake, with PMKID",
            "handshake": 1,
            "pmkid": True,
            "hashes": 2,
            "usable": True,
            "aircrack_usable": True,
            "source": "aircrack-ng+hc22000",
        },
        {
            "bssid": "AA:BB:CC:DD:EE:03",
            "essid": "Komsu_WiFi",
            "essid_hex": "Komsu_WiFi".encode().hex(),
            "encryption": "WPA",
            "detail": "0 handshake",
            "handshake": 0,
            "pmkid": False,
            "hashes": 0,
            "usable": False,
            "aircrack_usable": False,
            "source": "aircrack-ng",
        },
    ]
    app.store.set_capture_analysis(
        cap2,
        networks,
        {
            "ok": True,
            "message": "2 ağ bulundu; 1 tanesi WPA/WPA2 el sıkışması veya PMKID içeriyor.",
            "at": utc_now(),
            "tool": "önizleme",
        },
    )
    # Hashcat ile de denenebilmesi için dönüştürme önbelleği.
    cache = app.store.capture_work_dir(cap2) / "all.hc22000"
    cache.write_text(
        hc_line(kind="01", bssid_hex="aabbccddee02", essid="Evim_5G", key="c")
        + "\n"
        + hc_line(kind="02", bssid_hex="aabbccddee02", essid="Evim_5G", key="a")
        + "\n",
        encoding="utf-8",
    )
    status, created2 = api(
        port,
        "POST",
        "/api/jobs",
        {
            "capture_id": cap2,
            "bssid": "AA:BB:CC:DD:EE:02",
            "essid": "Evim_5G",
            "method": "aircrack",
            "mode": "wordlist",
            "wordlist_id": wordlist["id"],
        },
    )
    assert status == 201, created2
    wait_job(port, created2["job"]["id"])
    app.store.update_job(created2["job"]["id"], key="kahve2026!", error=None, message="Parola bulundu ve doğrulandı.")
    app.manager.append_log(created2["job"]["id"], "[lab] aircrack-ng başlatılıyor · hedef AA:BB:CC:DD:EE:02 · rockyou.txt.gz")
    app.manager.append_log(created2["job"]["id"], "[lab] Parola bulundu ve doğrulandı. Sonuç iş kartında gösteriliyor.")

    # 3) Tükenmiş bir iş kaydı (görsel çeşitlilik için).
    exhausted = app.store.add_job(
        {
            "capture_id": cap2,
            "capture_name": "Mahalle.cap",
            "bssid": "AA:BB:CC:DD:EE:02",
            "essid": "Evim_5G",
            "essid_hex": "Evim_5G".encode().hex(),
            "method": "aircrack",
            "requested_method": "aircrack",
            "mode": "wordlist",
            "wordlist_id": wordlist["id"],
            "wordlist_label": "rockyou.txt.gz",
            "rule_id": None,
            "rule_label": None,
            "mask": "",
            "keyspace": None,
        }
    )
    app.store.update_job(
        exhausted["id"],
        status="exhausted",
        progress=100,
        tested=14344392,
        total=14344392,
        speed="2.41 k/s",
        message="Kelime listesi tükendi; parola bu listede yok.",
        started_at=utc_now(),
        finished_at=utc_now(),
    )
    app.manager.append_log(exhausted["id"], "[lab] aircrack-ng başlatılıyor · hedef AA:BB:CC:DD:EE:02 · rockyou.txt.gz")
    app.manager.append_log(exhausted["id"], "[lab] Aday alanı tükendi; parola bu kümede yok.")


def wait_job(port: int, job_id: str) -> None:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        _, state = api(port, "GET", "/api/state")
        job = next(item for item in state["jobs"] if item["id"] == job_id)
        if job["status"] not in ("queued", "running"):
            return
        time.sleep(0.05)
    raise TimeoutError(job_id)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8771)
    parser.add_argument("--work", default=str(Path.home() / ".cache" / "handshake-lab-preview"))
    args = parser.parse_args()
    work = Path(args.work)
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    catalog = make_preview_catalog(work)
    tools = make_toolchain()
    app = LabApplication(
        work / "data",
        port=args.port,
        tools=tools,
        runner=FakeRunner(preview_handler),
        catalog=catalog,
        web_dir=ROOT / "handshake_lab" / "web",
    )
    app.start_background()
    try:
        seed(app)
        print(f"PREVIEW_READY http://127.0.0.1:{app.port}", flush=True)
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        app.shutdown()


if __name__ == "__main__":
    main()
