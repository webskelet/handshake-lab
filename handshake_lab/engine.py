"""Yakalama analizi, motor seçimi, dönüştürme ve iş yürütme."""

from __future__ import annotations

import copy
import gzip
import os
import secrets
import threading
import time
import zlib
from pathlib import Path
from typing import Callable

from .catalog import SystemCatalog
from .errors import AppError, DependencyError, NotFoundError, ValidationError
from .parsers import (
    AircrackOutputParser,
    HashcatOutputParser,
    filter_hashes,
    parse_aircrack_networks,
    parse_hc22000,
    parse_hashcat_show_output,
)
from .runner import ProcessRunner, ProcessStartError
from .storage import (
    MAX_WORDLIST_UNPACKED_BYTES,
    DataStore,
)
from .tools import Toolchain
from .utils import (
    bssid_to_hex,
    chmod_best_effort,
    normalize_bssid,
    safe_unlink,
    shell_safe_name,
    truncate_text,
    utc_now,
    validate_essid,
    validate_mask,
)

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[dict], None]


class JobCancelled(Exception):
    """Kullanıcı isteğiyle iş kesildi."""


def _check_cancel(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise JobCancelled()


def _write_text_atomic(path: Path, text: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        with open(temp, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(temp, path)
        chmod_best_effort(path, mode)
    finally:
        safe_unlink(temp)


def aircrack_command(
    tools: Toolchain,
    capture_path: Path,
    wordlist_path: Path,
    bssid: str,
    *,
    key_path: Path | None = None,
) -> list[str]:
    if not tools.aircrack.available or not tools.aircrack.executable:
        raise DependencyError("aircrack-ng bulunamadı. Kurulum için: sudo apt install -y aircrack-ng")
    command = [
        tools.aircrack.executable,
        "-a",
        "2",
        "-b",
        normalize_bssid(bssid),
        "-w",
        str(wordlist_path),
    ]
    if key_path is not None:
        command.extend(["-l", str(key_path)])
    command.append(str(capture_path))
    return command


def hashcat_command(
    tools: Toolchain,
    hash_path: Path,
    potfile_path: Path,
    session: str,
    *,
    mode: str,
    wordlist_path: Path | None = None,
    mask: str | None = None,
    rule_path: Path | None = None,
    outfile_path: Path | None = None,
) -> list[str]:
    if not tools.hashcat.available or not tools.hashcat.executable:
        raise DependencyError("hashcat bulunamadı. Kurulum için: sudo apt install -y hashcat")
    command = [
        tools.hashcat.executable,
        "-m",
        "22000",
        "--potfile-path",
        str(potfile_path),
        "--session",
        session,
        "--restore-disable",
        "--status",
        "--status-timer=2",
        "--force",
    ]
    if outfile_path is not None:
        command.extend(["--outfile", str(outfile_path)])
    command.extend(["-a", "0" if mode == "wordlist" else "3"])
    if mode == "wordlist":
        if rule_path is not None:
            command.extend(["-r", str(rule_path)])
        if wordlist_path is None:
            raise ValidationError("Kelime listesi seçilmedi.")
        command.extend([str(hash_path), str(wordlist_path)])
    else:
        if not mask:
            raise ValidationError("Maske boş olamaz.")
        command.extend([str(hash_path), mask])
    return command


def hashcat_show_command(tools: Toolchain, hash_path: Path, potfile_path: Path) -> list[str]:
    """Pot dosyasındaki eşleşmeleri Hashcat'in kendi mantığıyla sorgular."""
    if not tools.hashcat.available or not tools.hashcat.executable:
        raise DependencyError("hashcat bulunamadı. Kurulum için: sudo apt install -y hashcat")
    return [
        tools.hashcat.executable,
        "-m",
        "22000",
        "--show",
        "--outfile-format",
        "1,2",
        "--potfile-path",
        str(potfile_path),
        str(hash_path),
    ]


def _extract_system_gzip(
    store: DataStore,
    entry: dict,
    *,
    cancel_event: threading.Event | None = None,
) -> Path:
    source = Path(entry["path"])
    if not source.is_file():
        raise ValidationError("Sistem kelime listesi artık mevcut değil.", code="wordlist_missing")
    slug = shell_safe_name(entry.get("name", "wordlist"))
    destination = store.system_wordlists_dir / f"{entry['id']}-{slug}"
    try:
        if destination.is_file() and destination.stat().st_size > 0:
            return destination
    except OSError:
        pass
    temp = store.system_wordlists_dir / f".{entry['id']}-{secrets.token_hex(4)}.tmp"
    total = 0
    try:
        with gzip.open(source, "rb") as gz, open(temp, "wb") as out:
            while True:
                _check_cancel(cancel_event)
                chunk = gz.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_WORDLIST_UNPACKED_BYTES:
                    raise AppError(
                        "Sıkışığı açılmış kelime listesi 3 GB sınırını aşıyor.",
                        status=413,
                        code="too_large",
                    )
                out.write(chunk)
        if total <= 0:
            raise ValidationError("Sıkıştırılmış kelime listesi boş.", code="wordlist_empty")
        chmod_best_effort(temp, 0o600)
        os.replace(temp, destination)
        return destination
    except JobCancelled:
        raise
    except AppError:
        raise
    except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        raise ValidationError(
            "Sistemdeki sıkıştırılmış kelime listesi açılamadı; dosya bozuk olabilir.",
            code="wordlist_unreadable",
        ) from exc
    finally:
        safe_unlink(temp)


def resolve_wordlist_path(
    store: DataStore,
    catalog: SystemCatalog,
    wordlist_id: str | None,
    *,
    cancel_event: threading.Event | None = None,
) -> tuple[Path, str]:
    """Kelime listesini çözer; sistemdeki .gz dosyalarını uygulama alanına açar."""
    if not wordlist_id or not isinstance(wordlist_id, str):
        raise ValidationError("Bir kelime listesi seç.", code="wordlist_required")
    if wordlist_id.startswith("sys-"):
        try:
            entry = catalog.get_wordlist(wordlist_id)
        except NotFoundError as exc:
            raise ValidationError(exc.message, code=exc.code) from exc
        path = Path(entry["path"])
        if entry.get("compressed"):
            path = _extract_system_gzip(store, entry, cancel_event=cancel_event)
        if not path.is_file() or path.stat().st_size <= 0:
            raise ValidationError("Seçilen kelime listesi boş ya da okunamıyor.", code="wordlist_missing")
        return path, str(entry.get("label") or entry.get("name") or "kelime listesi")
    try:
        record = store.get_wordlist(wordlist_id)
        path = store.wordlist_path(wordlist_id)
    except NotFoundError as exc:
        raise ValidationError(exc.message, code="wordlist_missing") from exc
    if not path.is_file() or path.stat().st_size <= 0:
        raise ValidationError("Seçilen kelime listesi diskte bulunamadı ya da boş.", code="wordlist_missing")
    return path, str(record.get("name") or "kelime listesi")


def resolve_rule_path(
    store: DataStore, catalog: SystemCatalog, rule_id: str | None
) -> tuple[Path | None, str | None]:
    if not rule_id:
        return None, None
    if not isinstance(rule_id, str):
        raise ValidationError("Geçersiz kural seçimi.")
    if rule_id.startswith("sys-"):
        try:
            entry = catalog.get_rule(rule_id)
        except NotFoundError as exc:
            raise ValidationError(exc.message, code=exc.code) from exc
        path = Path(entry["path"])
        label = str(entry.get("label") or entry.get("name") or "kural")
    else:
        try:
            record = store.get_rule(rule_id)
            path = store.rule_path(rule_id)
        except NotFoundError as exc:
            raise ValidationError(exc.message, code="rule_missing") from exc
        label = str(record.get("name") or "kural")
    if not path.is_file() or path.stat().st_size <= 0:
        raise ValidationError("Seçilen kural dosyası okunamıyor ya da boş.", code="rule_missing")
    return path, label


def find_network(capture: dict, bssid_raw: object, essid: object = None) -> dict:
    bssid = normalize_bssid(str(bssid_raw or ""))
    networks = capture.get("networks") or []
    if not networks:
        raise ValidationError(
            "Yakalama henüz analiz edilmemiş. Önce yakalamayı analiz et.",
            code="analysis_required",
        )
    wanted_essid = validate_essid(essid) if essid is not None else None
    candidates = [n for n in networks if n.get("bssid") == bssid]
    if not candidates:
        raise ValidationError("Seçilen BSSID bu yakalamada bulunamadı.", code="network_not_found")
    if wanted_essid is None:
        if len(candidates) == 1:
            return copy.deepcopy(candidates[0])
        raise ValidationError(
            "Bu BSSID için birden çok ağ var; ESSID de belirtilmeli.",
            code="network_ambiguous",
        )
    for network in candidates:
        if network.get("essid") == wanted_essid:
            return copy.deepcopy(network)
    raise ValidationError(
        "Seçilen ağ (BSSID + ESSID) yakalamada bulunamadı.",
        code="network_not_found",
    )


def _last_meaningful(lines: list[str], limit: int = 240) -> str:
    for raw in reversed(lines):
        text = raw.strip()
        if not text:
            continue
        if text.startswith("Reading packets") or text.startswith("Opening "):
            continue
        return text[:limit]
    return ""


def air_error_message(code: str, detail: str | None = None) -> str:
    messages = {
        "no_handshake": (
            "aircrack-ng bu ağ için tam WPA/WPA2 el sıkışması veya PMKID bulamadı. "
            "Hashcat yöntemi farklı bir el sıkışma çiftini deneyebilir."
        ),
        "no_matching": "Seçilen BSSID bu yakalamada bulunamadı.",
        "no_networks": "Yakalamada ağ bulunamadı; dosya bozuk olabilir ya da beklenen paketleri içermiyor.",
        "no_wordlist": "Kelime listesi belirtilmedi.",
        "dictionary": "Kelime listesi aircrack-ng tarafından açılamadı ya da boş.",
        "cannot_open": "Yakalama dosyası açılamadı; dosya bozuk ya da okunamıyor olabilir.",
        "bad_capture": "Yakalama dosyası okunamadı; paket yapısı bozuk görünüyor.",
    }
    if code in messages:
        return messages[code]
    if detail:
        return f"aircrack-ng hata verdi: {detail[:300]}"
    return "aircrack-ng beklenmedik bir hatayla sonlandı. Ayrıntılar için günlüğe bak."


def hc22000_error_for_missing_target() -> str:
    return (
        "Seçilen ağ için 22000 formatında kullanılabilir hash bulunamadı. "
        "Yakalamayı yeniden analiz etmeyi ya da başka bir el sıkışma kullanmayı dene."
    )


def convert_to_hc22000(
    tools: Toolchain,
    capture_path: Path,
    output_path: Path,
    workdir: Path,
    runner: ProcessRunner,
    *,
    log: LogCallback | None = None,
    cancel_event: threading.Event | None = None,
    timeout: float = 240.0,
) -> dict:
    if not tools.hcxpcapngtool.available or not tools.hcxpcapngtool.executable:
        raise DependencyError(
            "CAP/PCAP dosyasını Hashcat için dönüştürmek üzere hcxpcapngtool gerekli. "
            "Kurulum için: sudo apt install -y hcxtools"
        )
    workdir.mkdir(parents=True, exist_ok=True)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp = output_path.parent / f".{output_path.stem}-{secrets.token_hex(4)}.tmp.hc22000"
    safe_unlink(temp)
    lines: list[str] = []

    def on_line(line: str) -> None:
        text = line.strip()
        if not text:
            return
        lines.append(text[:500])
        if len(lines) > 80:
            del lines[:20]

    try:
        try:
            outcome = runner.run(
                [tools.hcxpcapngtool.executable, "-o", str(temp), str(capture_path)],
                cwd=workdir,
                on_line=on_line,
                cancel_event=cancel_event,
                timeout=timeout,
            )
        except ProcessStartError as exc:
            raise DependencyError(
                "hcxpcapngtool başlatılamadı. Kurulumu kontrol et: sudo apt install -y hcxtools"
            ) from exc
        _check_cancel(cancel_event)
        if outcome.cancelled:
            raise JobCancelled()
        if outcome.timed_out:
            raise AppError(
                "Dönüştürme işlemi zaman aşımına uğradı; yakalama çok büyük olabilir.",
                code="conversion_timeout",
            )
        parsed = {"hashes": [], "networks": [], "invalid": 0}
        if temp.is_file():
            text = temp.read_text(encoding="utf-8", errors="replace")
            parsed = parse_hc22000(text)
        if not parsed["hashes"]:
            hint = _last_meaningful(lines, 200)
            message = "hcxpcapngtool bu yakalamadan kullanılabilir 22000 hash'i üretemedi."
            if hint:
                message += f" Araç çıktısı: {hint}"
            raise AppError(message, code="conversion_empty")
        os.replace(temp, output_path)
        chmod_best_effort(output_path, 0o600)
        if log and outcome.returncode not in (0, None):
            log(f"hcxpcapngtool uyarıyla tamamlandı (çıkış kodu {outcome.returncode}); hash dosyası doğrulandı.")
        return parsed
    finally:
        safe_unlink(temp)


def merge_network_sources(air_networks: list[dict], hc_networks: list[dict]) -> list[dict]:
    """aircrack-ng ağ listesi ile 22000 hash'lerini BSSID/ESSID üzerinden birleştirir."""
    hc_by_bssid: dict[str, list[dict]] = {}
    for item in hc_networks:
        hc_by_bssid.setdefault(item["bssid"], []).append(item)
    air_bssids = {n["bssid"] for n in air_networks}
    merged: list[dict] = []
    for air in air_networks:
        group = hc_by_bssid.get(air["bssid"], [])
        if len(group) == 1:
            hc = group[0]
            combined = copy.deepcopy(air)
            combined["essid"] = hc.get("essid") or air.get("essid", "")
            combined["essid_hex"] = hc.get("essid_hex", "")
            combined["hashes"] = hc.get("hashes", 0)
            combined["pmkid"] = bool(air.get("pmkid") or hc.get("pmkid"))
            combined["usable"] = bool(air.get("usable") or hc.get("usable"))
            combined["aircrack_usable"] = bool(air.get("aircrack_usable", air.get("usable")))
            combined["source"] = "aircrack-ng+hc22000"
            if not combined.get("detail") and hc.get("detail"):
                combined["detail"] = hc["detail"]
            merged.append(combined)
        elif not group:
            merged.append(copy.deepcopy(air))
        # Aynı BSSID için birden çok ESSID varsa aşağıda dönüştürücü kayıtları eklenir.
    for bssid, group in hc_by_bssid.items():
        if bssid in air_bssids and len(group) == 1:
            continue
        merged.extend(copy.deepcopy(group))
    deduped: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for network in merged:
        key = (network.get("bssid", ""), network.get("essid", ""))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(network)
    return deduped


def _ensure_dummy_wordlist(store: DataStore) -> Path:
    path = store.work_dir / "_analysis_candidate.txt"
    if path.is_file() and path.stat().st_size > 0:
        return path
    _write_text_atomic(path, "hs-lab-analysis-candidate\n")
    return path


def analyze_capture(
    store: DataStore,
    catalog: SystemCatalog,
    tools: Toolchain,
    capture_id: str,
    runner: ProcessRunner | None = None,
    *,
    timeout: float = 120.0,
) -> dict:
    """Yakalamayı analiz eder; ağları, hash sayılarını ve kullanılabilirliği kaydeder."""
    runner = runner or ProcessRunner()
    capture = store.get_capture(capture_id)
    capture_path = store.capture_path(capture_id)
    fmt = capture.get("format")
    if fmt == "hc22000":
        try:
            text = capture_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            parsed = {"networks": [], "hashes": [], "invalid": 0}
            message = "22000 dosyası okunamadı."
            ok = False
        else:
            parsed = parse_hc22000(text)
            ok = bool(parsed["networks"])
            if ok:
                message = (
                    f"{len(parsed['networks'])} ağ, {len(parsed['hashes'])} kullanılabilir hash bulundu."
                )
                if parsed["invalid"]:
                    message += f" {parsed['invalid']} geçersiz satır atlandı."
            else:
                message = "22000 dosyasında geçerli WPA*01 veya WPA*02 satırı bulunamadı."
        analysis = {
            "ok": ok,
            "message": message,
            "at": utc_now(),
            "tool": "yerel 22000 ayrıştırıcı",
        }
        return store.set_capture_analysis(capture_id, parsed["networks"], analysis)

    workdir = store.capture_work_dir(capture_id)
    base_hash_path = workdir / "all.hc22000"
    safe_unlink(base_hash_path)
    air_networks: list[dict] = []
    air_lines: list[str] = []
    air_error: str | None = None
    if tools.aircrack.available and tools.aircrack.executable:
        try:
            dummy = _ensure_dummy_wordlist(store)
            outcome = runner.run(
                [
                    tools.aircrack.executable,
                    "-w",
                    str(dummy),
                    "-a",
                    "2",
                    str(capture_path),
                ],
                cwd=workdir,
                on_line=air_lines.append,
                stdin_text="1\n",
                timeout=timeout,
            )
            if outcome.timed_out:
                air_error = "aircrack-ng analizi zaman aşımına uğradı."
            else:
                air_networks = parse_aircrack_networks(air_lines)
                if not air_networks:
                    joined = "\n".join(air_lines).lower()
                    if "no networks found" in joined:
                        air_error = "Yakalamada ağ bulunamadı."
                    elif "failed to open" in joined or "no such file or directory" in joined:
                        air_error = "Yakalama dosyası açılamadı."
                    elif "invalid packet capture length" in joined or "read error" in joined:
                        air_error = "Yakalama dosyası bozuk görünüyor."
                    else:
                        air_error = "aircrack-ng ağ tablosu bulamadı."
        except ProcessStartError:
            air_error = "aircrack-ng başlatılamadı."
    else:
        air_error = "aircrack-ng bulunamadı."

    hc_networks: list[dict] = []
    hc_error: str | None = None
    if tools.hcxpcapngtool.available and tools.hcxpcapngtool.executable:
        try:
            parsed = convert_to_hc22000(
                tools,
                capture_path,
                base_hash_path,
                workdir,
                runner,
                timeout=timeout,
            )
            hc_networks = parsed["networks"]
        except JobCancelled:
            raise
        except AppError as exc:
            hc_error = exc.message
        except ProcessStartError:
            hc_error = "hcxpcapngtool başlatılamadı."
    else:
        hc_error = "hcxpcapngtool bulunamadı."

    merged = merge_network_sources(air_networks, hc_networks)
    usable_count = sum(1 for n in merged if n.get("usable"))
    if merged:
        ok = True
        message = f"{len(merged)} ağ bulundu; {usable_count} tanesi WPA/WPA2 el sıkışması veya PMKID içeriyor."
        if air_error and air_networks:
            message += f" Not: {air_error}"
        if hc_error and not hc_networks:
            message += " Not: Yakalama Hashcat formatına dönüştürülemedi."
    else:
        ok = False
        if not tools.aircrack.available and not tools.hcxpcapngtool.available:
            message = (
                "Analiz için aircrack-ng ya da hcxpcapngtool gerekli. "
                "Kurulum komutları Sistem sekmesinde."
            )
            tool_name = "yok"
        else:
            reasons = [r for r in (air_error, hc_error) if r]
            message = reasons[0] if reasons else "Yakalamada ağ bulunamadı."
            if len(reasons) > 1 and reasons[1] not in reasons[0]:
                message += f" Alternatif araç: {reasons[1]}"
            tool_name = "aircrack-ng + hcxpcapngtool" if tools.aircrack.available and tools.hcxpcapngtool.available else ("aircrack-ng" if tools.aircrack.available else "hcxpcapngtool")
    analysis = {
        "ok": ok,
        "message": message,
        "at": utc_now(),
        "tool": tool_name if not merged else (
            "aircrack-ng + hcxpcapngtool" if air_networks and hc_networks else ("hcxpcapngtool" if hc_networks else "aircrack-ng")
        ),
    }
    return store.set_capture_analysis(capture_id, merged, analysis)


def validate_job_request(
    store: DataStore,
    catalog: SystemCatalog,
    tools: Toolchain,
    payload: dict,
) -> dict:
    """API/CLI isteğini doğrular, motoru seçer ve iş için yapılandırma üretir."""
    if not isinstance(payload, dict):
        raise ValidationError("İş isteği bir JSON nesnesi olmalı.")
    capture_id = payload.get("capture_id")
    if not isinstance(capture_id, str) or not capture_id:
        raise ValidationError("Yakalama seçilmedi.")
    try:
        capture = store.get_capture(capture_id)
    except NotFoundError as exc:
        raise ValidationError(exc.message, code=exc.code) from exc
    network = find_network(capture, payload.get("bssid"), payload.get("essid"))
    if not network.get("usable"):
        raise ValidationError(
            "Bu ağ için kırılabilir WPA/WPA2 el sıkışması ya da PMKID bulunamadı. "
            "Yakalamayı yeniden analiz etmeyi ya da yeni bir yakalama kullanmayı dene.",
            code="no_usable_handshake",
        )
    method_requested = str(payload.get("method") or "auto").strip().lower()
    if method_requested not in ("auto", "aircrack", "hashcat"):
        raise ValidationError("Geçersiz yöntem seçimi.")
    mode = str(payload.get("mode") or "wordlist").strip().lower()
    if mode not in ("wordlist", "mask"):
        raise ValidationError("Geçersiz mod seçimi.")
    is_hc22000 = capture.get("format") == "hc22000"
    aircrack_ok = tools.aircrack.available
    hashcat_ok = tools.hashcat.available
    hcx_ok = tools.hcxpcapngtool.available

    if mode == "mask":
        if method_requested == "aircrack":
            raise ValidationError("Maske modu yalnızca Hashcat ile kullanılabilir.")
        method = "hashcat"
    elif is_hc22000:
        if method_requested == "aircrack":
            raise ValidationError("22000 formatındaki yakalamalar yalnızca Hashcat ile denenebilir.")
        method = "hashcat"
    elif method_requested == "auto":
        if aircrack_ok and network.get("aircrack_usable"):
            method = "aircrack"
        elif hashcat_ok and hcx_ok and network.get("usable"):
            method = "hashcat"
        elif not aircrack_ok and not hashcat_ok:
            raise DependencyError(
                "Kırma motoru bulunamadı. Kali'de aircrack-ng ya da hashcat + hcxtools kurulu olmalı."
            )
        elif not network.get("aircrack_usable") and not (hashcat_ok and hcx_ok):
            raise DependencyError(
                "Bu ağ için aircrack-ng tam el sıkışma görmüyor; Hashcat yöntemi için hashcat ve "
                "hcxpcapngtool kurulu olmalı (sudo apt install -y hashcat hcxtools)."
            )
        else:
            raise DependencyError(
                "Bu hedef için uygun motor hazır değil. Gerekli araçlar: aircrack-ng, hashcat, hcxpcapngtool."
            )
    else:
        method = method_requested

    if method == "aircrack":
        if not aircrack_ok:
            raise DependencyError("aircrack-ng bulunamadı. Kurulum için: sudo apt install -y aircrack-ng")
        if is_hc22000:
            raise ValidationError("22000 formatındaki yakalamalar yalnızca Hashcat ile denenebilir.")
        if mode != "wordlist":
            raise ValidationError("Maske modu yalnızca Hashcat ile kullanılabilir.")
        if not network.get("aircrack_usable"):
            raise ValidationError(
                "aircrack-ng bu ağ için tam el sıkışma ya da PMKID görmüyor. "
                "Hashcat yöntemini seçmeyi dene.",
                code="aircrack_not_usable",
            )
    else:
        if not hashcat_ok:
            raise DependencyError("hashcat bulunamadı. Kurulum için: sudo apt install -y hashcat")
        if not is_hc22000 and not hcx_ok:
            raise DependencyError(
                "CAP/PCAP dosyasını Hashcat için dönüştürmek üzere hcxpcapngtool gerekli. "
                "Kurulum için: sudo apt install -y hcxtools"
            )

    mask = ""
    wordlist_id: str | None = None
    wordlist_label: str | None = None
    rule_id: str | None = None
    rule_label: str | None = None
    keyspace: int | None = None
    if mode == "mask":
        mask = validate_mask(payload.get("mask"))
        if payload.get("rule_id"):
            raise ValidationError("Kural dosyaları yalnızca kelime listesi modunda kullanılabilir.")
        from .utils import estimate_mask_keyspace

        keyspace = estimate_mask_keyspace(mask)
    else:
        wid = payload.get("wordlist_id")
        if not isinstance(wid, str) or not wid:
            raise ValidationError("Bir kelime listesi seç.")
        try:
            _, label = resolve_wordlist_path(store, catalog, wid)
        except AppError:
            raise
        wordlist_id = wid
        wordlist_label = label
        rid = payload.get("rule_id") or None
        if rid:
            if not isinstance(rid, str):
                raise ValidationError("Geçersiz kural seçimi.")
            if method != "hashcat":
                raise ValidationError("Kural dosyaları yalnızca Hashcat ile kullanılabilir.")
            _, label = resolve_rule_path(store, catalog, rid)
            rule_id = rid
            rule_label = label
    essid = network.get("essid", "")
    essid_hex = network.get("essid_hex")
    if essid_hex is None:
        essid_hex = essid.encode("utf-8").hex()
    return {
        "capture_id": capture["id"],
        "capture_name": capture.get("name", "yakalama"),
        "capture_sha256": capture.get("sha256", ""),
        "bssid": network["bssid"],
        "essid": essid,
        "essid_hex": essid_hex,
        "method": method,
        "requested_method": method_requested,
        "mode": mode,
        "wordlist_id": wordlist_id,
        "wordlist_label": wordlist_label,
        "rule_id": rule_id,
        "rule_label": rule_label,
        "mask": mask,
        "keyspace": keyspace,
    }


def _hashcat_error_message(parser: HashcatOutputParser, returncode: int | None) -> str:
    blob = "\n".join(parser.error_lines).lower()
    if "no devices found" in blob or "no devices left" in blob or "cl_platform_not_found" in blob:
        return (
            "Hashcat uygun bir OpenCL/CUDA aygıtı bulamadı. Sürücüleri ve OpenCL kurulumunu kontrol et; "
            "alternatif olarak aircrack-ng yöntemini kullanabilirsin."
        )
    if (
        "token length exception" in blob
        or "separator unmatched" in blob
        or "no hashes loaded" in blob
        or "hashfile" in blob
    ):
        return (
            "Hash dosyası Hashcat tarafından okunamadı. Yakalamayı yeniden analiz etmeyi "
            "ya da dönüştürmeyi tekrar denemeyi öneririm."
        )
    if "not enough" in blob or "out of memory" in blob:
        return "Aygıt belleği yetersiz. Daha küçük bir kelime listesi dene ya da aircrack-ng kullan."
    if parser.error_lines:
        return f"Hashcat hata verdi: {parser.error_lines[-1][:320]}"
    return (
        f"Hashcat beklenmedik biçimde sonlandı (çıkış kodu {returncode}). "
        "Ayrıntılar için iş günlüğüne bak."
    )


def run_hashcat_show(
    tools: Toolchain,
    runner: ProcessRunner,
    work_dir: Path,
    hash_path: Path,
    potfile_path: Path,
    *,
    cancel_event: threading.Event | None = None,
    timeout: float = 30.0,
) -> tuple[str | None, int | None, list[str]]:
    """Hedef hash dosyası için Hashcat'in --show sonucunu alır.

    Pot dosyası 22000 modunda ``<PMK>*<ESSID_HEX>:<parola>`` biçiminde
    olduğundan ham dosya satırlarıyla eşleştirme yapılmaz; Hashcat'in kendi
    eşleştirmesi kullanılır. Dönen çıktı günlüğe yazılmamalıdır.
    """
    raw_lines: list[str] = []
    outcome = runner.run(
        hashcat_show_command(tools, hash_path, potfile_path),
        cwd=work_dir,
        on_line=raw_lines.append,
        cancel_event=cancel_event,
        timeout=timeout,
    )
    _check_cancel(cancel_event)
    if outcome.cancelled:
        raise JobCancelled()
    if outcome.timed_out:
        raise AppError("Hashcat pot dosyası sorgusu zaman aşımına uğradı.", code="show_timeout")
    return parse_hashcat_show_output(raw_lines), outcome.returncode, raw_lines


def execute_job(
    store: DataStore,
    catalog: SystemCatalog,
    tools: Toolchain,
    job_id: str,
    runner: ProcessRunner | None = None,
    cancel_event: threading.Event | None = None,
    log_cb: LogCallback | None = None,
    progress_cb: ProgressCallback | None = None,
) -> dict:
    """Bir işi çalıştırır ve sonucu veri deposuna yazar. Hataları iş durumuna çevirir."""
    runner = runner or ProcessRunner()
    job = store.get_job(job_id)
    if job.get("status") in ("found", "exhausted", "failed", "cancelled", "interrupted"):
        return job

    def say(message: str) -> None:
        if log_cb is None:
            return
        try:
            log_cb(truncate_text(str(message), 2000))
        except Exception:
            pass

    def is_cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    def finish(status: str, **fields) -> dict:
        fields.setdefault("finished_at", utc_now())
        result = store.update_job(job_id, status=status, **fields)
        if status == "found":
            say("Parola bulundu ve doğrulandı. Sonuç iş kartında gösteriliyor.")
        elif status == "exhausted":
            say("Aday alanı tükendi; parola bu kümede yok.")
        elif status == "cancelled":
            say("İş iptal edildi.")
        elif status == "failed":
            say(f"İş başarısız: {fields.get('error', 'bilinmeyen hata')}")
        return result

    last_update = {"at": 0.0, "progress": None, "tested": None, "total": None, "speed": ""}

    def push_progress(progress: float | None, tested: int | None, total: int | None, speed: str, *, force: bool = False) -> None:
        now = time.monotonic()
        if progress is not None:
            progress = round(max(0.0, min(100.0, progress)), 1)
        if not force and now - last_update["at"] < 0.35:
            return
        if (
            not force
            and progress == last_update["progress"]
            and tested == last_update["tested"]
            and total == last_update["total"]
            and speed == last_update["speed"]
        ):
            return
        last_update.update(at=now, progress=progress, tested=tested, total=total, speed=speed)
        updated = store.update_job(
            job_id,
            progress=progress,
            tested=tested,
            total=total,
            speed=speed,
        )
        if progress_cb is not None:
            try:
                progress_cb(updated)
            except Exception:
                pass

    temporary_paths: list[Path] = []
    try:
        _check_cancel(cancel_event)
        job = store.update_job(
            job_id,
            status="running",
            started_at=job.get("started_at") or utc_now(),
            finished_at=None,
            error=None,
            key=None,
            message="Hazırlanıyor…",
            progress=0,
            tested=0,
            total=job.get("keyspace"),
            speed="",
            exit_code=None,
        )
        capture = store.get_capture(job["capture_id"])
        capture_path = store.capture_path(job["capture_id"])
        work_dir = store.job_work_dir(job_id)
        method = job.get("method")
        target_hex = bssid_to_hex(job["bssid"])
        target_essid_hex = job.get("essid_hex")
        if target_essid_hex is None:
            target_essid_hex = str(job.get("essid", "")).encode("utf-8").hex()

        if method == "aircrack":
            _check_cancel(cancel_event)
            wordlist_path, _ = resolve_wordlist_path(
                store, catalog, job.get("wordlist_id"), cancel_event=cancel_event
            )
            _check_cancel(cancel_event)
            say(
                f"aircrack-ng başlatılıyor · hedef {job['bssid']} · "
                f"{job.get('wordlist_label') or 'kelime listesi'}"
            )
            parser = AircrackOutputParser()
            last_progress_fields = {"tested": 0, "total": 0, "speed": ""}

            def on_air_line(line: str) -> None:
                logline = parser.feed(line)
                if logline:
                    say(logline)
                if parser.total > 0:
                    last_progress_fields.update(
                        tested=parser.tested, total=parser.total, speed=parser.speed
                    )
                    progress = min(100.0, parser.tested / parser.total * 100.0)
                    push_progress(progress, parser.tested, parser.total, parser.speed)

            key_path = work_dir / "recovered.txt"
            safe_unlink(key_path)
            temporary_paths.append(key_path)
            command = aircrack_command(
                tools, capture_path, wordlist_path, job["bssid"], key_path=key_path
            )
            outcome = runner.run(
                command,
                cwd=work_dir,
                on_line=on_air_line,
                cancel_event=cancel_event,
            )
            store.update_job(job_id, exit_code=outcome.returncode)
            if outcome.cancelled or is_cancelled():
                raise JobCancelled()
            if outcome.timed_out:
                raise AppError("aircrack-ng işlemi zaman aşımına uğradı.", code="job_timeout")
            recovered_key: str | None = None
            if key_path.is_file():
                try:
                    recovered_key = key_path.read_text(encoding="utf-8", errors="replace").rstrip("\r\n")
                except OSError:
                    recovered_key = None
                if recovered_key == "":
                    recovered_key = None
            found_key = recovered_key if recovered_key is not None else parser.key
            if found_key is not None:
                return finish(
                    "found",
                    key=found_key,
                    progress=100,
                    tested=parser.tested or last_progress_fields["tested"] or None,
                    total=parser.total or last_progress_fields["total"] or None,
                    speed=parser.speed or last_progress_fields["speed"],
                    message="Parola bulundu ve doğrulandı.",
                    error=None,
                )
            if parser.error_code:
                raise AppError(air_error_message(parser.error_code, parser.error_line))
            if parser.exhausted:
                return finish(
                    "exhausted",
                    progress=100,
                    tested=parser.tested or last_progress_fields["tested"] or None,
                    total=parser.total or last_progress_fields["total"] or None,
                    speed=parser.speed or last_progress_fields["speed"],
                    message="Kelime listesi tükendi; parola bu listede yok.",
                    error=None,
                )
            if outcome.returncode not in (0, None):
                raise AppError(
                    f"aircrack-ng beklenmedik bir hatayla sonlandı (çıkış kodu {outcome.returncode}). "
                    "Ayrıntılar için günlüğe bak."
                )
            return finish(
                "exhausted",
                progress=100,
                tested=parser.tested or last_progress_fields["tested"] or None,
                total=parser.total or last_progress_fields["total"] or None,
                speed=parser.speed or last_progress_fields["speed"],
                message="Kelime listesi tükendi; parola bu listede yok.",
                error=None,
            )

        if method == "hashcat":
            _check_cancel(cancel_event)
            if capture.get("format") == "hc22000":
                all_hashes = parse_hc22000(
                    capture_path.read_text(encoding="utf-8", errors="replace")
                )["hashes"]
            else:
                base = store.capture_work_dir(capture["id"]) / "all.hc22000"
                if not base.is_file():
                    say("Yakalama Hashcat 22000 formatına dönüştürülüyor…")
                    convert_to_hc22000(
                        tools,
                        capture_path,
                        base,
                        store.capture_work_dir(capture["id"]),
                        runner,
                        log=say,
                        cancel_event=cancel_event,
                    )
                    say("Dönüştürme tamamlandı.")
                all_hashes = parse_hc22000(
                    base.read_text(encoding="utf-8", errors="replace")
                )["hashes"]
            selected = filter_hashes(all_hashes, bssid_hex=target_hex, essid_hex=target_essid_hex)
            if not selected:
                raise AppError(hc22000_error_for_missing_target(), code="no_hash_for_target")
            hash_lines = list(dict.fromkeys(item["line"] for item in selected))
            hash_path = work_dir / "target.hc22000"
            _write_text_atomic(hash_path, "\n".join(hash_lines) + "\n")
            existing_key: str | None = None
            try:
                potfile_present = store.potfile_path.is_file() and store.potfile_path.stat().st_size > 0
            except OSError:
                potfile_present = False
            if potfile_present:
                try:
                    existing_key, _, _ = run_hashcat_show(
                        tools,
                        runner,
                        work_dir,
                        hash_path,
                        store.potfile_path,
                        cancel_event=cancel_event,
                    )
                except AppError:
                    say("Mevcut Hashcat pot dosyası sorgulanamadı; normal deneme sürdürülüyor.")
                    existing_key = None
            if existing_key is not None:
                say("Parola bu makinedeki Hashcat pot dosyasında zaten kayıtlı.")
                return finish(
                    "found",
                    key=existing_key,
                    progress=100,
                    message="Parola bulundu (mevcut Hashcat pot kaydı).",
                    error=None,
                )

            wordlist_path: Path | None = None
            rule_path: Path | None = None
            if job.get("mode") == "wordlist":
                wordlist_path, _ = resolve_wordlist_path(
                    store, catalog, job.get("wordlist_id"), cancel_event=cancel_event
                )
                rule_path, _ = resolve_rule_path(store, catalog, job.get("rule_id"))
            _check_cancel(cancel_event)
            say(
                f"hashcat başlatılıyor · hedef {job['bssid']} · "
                + ("maske" if job.get("mode") == "mask" else (job.get("wordlist_label") or "kelime listesi"))
            )
            parser_hc = HashcatOutputParser()
            hash_mode = job.get("mode") or "wordlist"
            initial_total = job.get("keyspace") if hash_mode == "mask" else None
            store.update_job(job_id, tested=0, total=initial_total, speed="")

            def on_hc_line(line: str) -> None:
                logline = parser_hc.feed(line)
                if logline:
                    say(logline)
                if parser_hc.total > 0 or parser_hc.percent is not None:
                    if parser_hc.percent is not None:
                        progress = parser_hc.percent
                    elif parser_hc.total > 0:
                        progress = parser_hc.tested / parser_hc.total * 100.0
                    else:
                        progress = None
                    push_progress(
                        progress,
                        parser_hc.tested or None,
                        parser_hc.total or initial_total,
                        parser_hc.speed,
                    )

            outfile_path = work_dir / "hashcat.out"
            safe_unlink(outfile_path)
            temporary_paths.append(outfile_path)
            command = hashcat_command(
                tools,
                hash_path,
                store.potfile_path,
                job_id,
                mode=hash_mode,
                wordlist_path=wordlist_path,
                mask=job.get("mask"),
                rule_path=rule_path,
                outfile_path=outfile_path,
            )
            outcome = runner.run(
                command,
                cwd=work_dir,
                on_line=on_hc_line,
                cancel_event=cancel_event,
            )
            store.update_job(job_id, exit_code=outcome.returncode)
            if outcome.cancelled or is_cancelled():
                raise JobCancelled()
            if outcome.timed_out:
                raise AppError("Hashcat işlemi zaman aşımına uğradı.", code="job_timeout")
            found_key: str | None = None
            show_lines: list[str] = []
            show_code: int | None = None
            try:
                found_key, show_code, show_lines = run_hashcat_show(
                    tools,
                    runner,
                    work_dir,
                    hash_path,
                    store.potfile_path,
                    cancel_event=cancel_event,
                )
            except AppError as exc:
                if parser_hc.status == "cracked":
                    raise AppError(
                        f"Hashcat eşleşme bildirdi ancak sonuç okunamadı: {exc.message}",
                        code="show_failed",
                    ) from exc
                say("Hashcat pot dosyası sorgulanamadı; çıkış durumu değerlendiriliyor.")
            if found_key is not None:
                return finish(
                    "found",
                    key=found_key,
                    progress=100,
                    tested=parser_hc.tested or None,
                    total=parser_hc.total or initial_total,
                    speed=parser_hc.speed,
                    message="Parola bulundu ve doğrulandı.",
                    error=None,
                )
            if parser_hc.status == "exhausted" or outcome.returncode == 1:
                return finish(
                    "exhausted",
                    progress=100,
                    tested=parser_hc.tested or None,
                    total=parser_hc.total or initial_total,
                    speed=parser_hc.speed,
                    message=(
                        "Maske alanı tükendi; parola bu kümede yok."
                        if hash_mode == "mask"
                        else "Kelime listesi tükendi; parola bu listede yok."
                    ),
                    error=None,
                )
            if parser_hc.status == "cracked":
                show_hint = next(
                    (
                        line.strip()[:200]
                        for line in reversed(show_lines)
                        if line.strip() and not line.lstrip().startswith("WPA*")
                    ),
                    "",
                )
                detail = f" Ayrıntı: {show_hint}" if show_hint else ""
                raise AppError(
                    "Hashcat bir eşleşme bildirdi ancak --show sonucu okunamadı "
                    f"(çıkış kodu {show_code}).{detail}",
                    code="show_failed",
                )
            raise AppError(_hashcat_error_message(parser_hc, outcome.returncode))

        raise AppError("İş için geçersiz motor yapılandırması.", code="invalid_job")
    except JobCancelled:
        return finish("cancelled", message="İş iptal edildi.", error=None)
    except AppError as exc:
        return finish("failed", error=exc.message, message="İş başarısız oldu.")
    except ProcessStartError:
        return finish(
            "failed",
            error="Gerekli araç başlatılamadı. Kurulumları Sistem sekmesinden kontrol et.",
            message="İş başarısız oldu.",
        )
    except Exception as exc:  # son savunma hattı: işçi iş parçacığı ayakta kalmalı
        say(f"Beklenmeyen hata: {type(exc).__name__}: {exc}")
        return finish(
            "failed",
            error="Beklenmeyen bir hata oluştu. Ayrıntılar için iş günlüğüne bak.",
            message="İş başarısız oldu.",
        )
    finally:
        for temporary_path in temporary_paths:
            safe_unlink(temporary_path)
