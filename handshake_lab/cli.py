"""Komut satırı: serve, doctor, analyze ve crack."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
import webbrowser
from pathlib import Path

from . import __version__
from .catalog import SystemCatalog
from .engine import analyze_capture, execute_job, validate_job_request
from .errors import AppError
from .runner import ProcessRunner
from .server import create_application
from .storage import DataStore
from .tools import Toolchain
from .utils import default_data_dir, human_duration


def _safe_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass


def _common_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Veri klasörü (varsayılan: ~/.local/share/handshake-lab)",
    )
    return parser


def build_parser() -> argparse.ArgumentParser:
    common = _common_parser()
    parser = argparse.ArgumentParser(
        prog="handshake-lab",
        description="Handshake Lab — kendi WPA/WPA2 yakalamalarını çevrimdışı test et.",
    )
    parser.add_argument("--version", action="version", version=f"Handshake Lab {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", parents=[common], help="Yerel web arayüzünü başlat")
    p_serve.add_argument("--port", type=int, default=8765, help="Yerel port (varsayılan: 8765)")
    p_serve.add_argument("--no-browser", action="store_true", help="Tarayıcıyı otomatik açma")

    sub.add_parser("doctor", parents=[common], help="Araçları ve kelime listelerini kontrol et")

    p_analyze = sub.add_parser("analyze", parents=[common], help="Yakalamayı içe aktar ve ağları listele")
    p_analyze.add_argument("capture", help="CAP/PCAP/PCAPNG veya HC22000 dosyası")
    p_analyze.add_argument("--json", action="store_true", dest="as_json", help="JSON çıktısı ver")

    p_crack = sub.add_parser("crack", parents=[common], help="Yakalamayı kelime listesi veya maskeyle dene")
    p_crack.add_argument("capture", help="CAP/PCAP/PCAPNG veya HC22000 dosyası")
    p_crack.add_argument("--wordlist", "-w", default=None, help="Kelime listesi dosyası (varsa rockyou otomatik seçilir)")
    p_crack.add_argument("--bssid", "-b", default=None, help="Hedef BSSID (ör. AA:BB:CC:DD:EE:FF)")
    p_crack.add_argument("--essid", "-e", default=None, help="Hedef ESSID (aynı BSSID'de birden çok ağ varsa)")
    p_crack.add_argument(
        "--method",
        choices=("auto", "aircrack", "hashcat"),
        default="auto",
        help="Kırma motoru (varsayılan: auto)",
    )
    p_crack.add_argument("--mask", default=None, help="Hashcat maskesi (ör. '?d?d?d?d?d?d?d?d')")
    p_crack.add_argument("--rule", default=None, help="Hashcat kural dosyası (yalnızca kelime listesi modunda)")
    return parser


def _tool_line(tool: dict) -> str:
    if tool.get("available"):
        version = f" · v{tool['version']}" if tool.get("version") else ""
        return f"[hazır] {tool['name']}{version} · {tool.get('path') or tool.get('executable')}"
    return f"[eksik] {tool['name']} · Kurulum: {tool.get('install_hint', '')}"


def _print_tools(tools: Toolchain) -> None:
    for key in ("aircrack", "hashcat", "hcxpcapngtool"):
        print(_tool_line(tools.public()[key]))


def cmd_doctor(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser() if args.data_dir else default_data_dir()
    tools = Toolchain.detect()
    catalog = SystemCatalog()
    print(f"Handshake Lab {__version__}")
    print(f"Veri klasörü: {data_dir}")
    print()
    print("Araçlar:")
    _print_tools(tools)
    print("Not: Hashcat için çalışan bir OpenCL/CUDA aygıtı gerekir; 'hashcat -I' ile kontrol edebilirsin.")
    wordlists = catalog.public_wordlists()
    rules = catalog.public_rules()
    print()
    print(f"Sistem kelime listeleri: {len(wordlists)}")
    for item in wordlists[:8]:
        extra = " (kullanınca otomatik açılır)" if item.get("compressed") else ""
        print(f"  - {item['label']} · {item['size_label']}{extra}")
    if len(wordlists) > 8:
        print(f"  … ve {len(wordlists) - 8} liste daha")
    if not wordlists:
        print("  Sistem kelime listesi bulunamadı. Kali'de: sudo apt install -y wordlists")
    print(f"Sistem Hashcat kuralları: {len(rules)}")
    print()
    if tools.aircrack.available or (tools.hashcat.available and tools.hcxpcapngtool.available):
        print("Durum: Kırma için en az bir motor hazır.")
        return 0
    print("Durum: Henüz kırma motoru yok. Kurulum: sudo apt install -y aircrack-ng hashcat hcxtools")
    return 1


def _import_capture_from_path(store: DataStore, path: Path) -> dict:
    if not path.is_file():
        raise AppError(f"Yakalama dosyası bulunamadı: {path}")
    try:
        size = path.stat().st_size
        with open(path, "rb") as handle:
            record, _ = store.import_capture_stream(handle, size, path.name)
    except OSError as exc:
        raise AppError(f"Yakalama dosyası okunamadı: {exc}") from exc
    return record


def _print_network_table(networks: list[dict]) -> None:
    if not networks:
        print("  (Ağ bulunamadı)")
        return
    print(f"  {'#':<3} {'ESSID':<28} {'BSSID':<18} {'Durum':<30} {'Kullanılabilir'}")
    for index, net in enumerate(networks, 1):
        essid = str(net.get("essid", ""))[:27] or "(gizli)"
        detail = str(net.get("detail") or net.get("encryption") or "")
        usable = "evet" if net.get("usable") else "hayır"
        print(f"  {index:<3} {essid:<28} {net.get('bssid', ''):<18} {detail[:29]:<30} {usable}")


def cmd_analyze(args: argparse.Namespace) -> int:
    data_dir = args.data_dir or default_data_dir()
    store = DataStore(data_dir)
    catalog = SystemCatalog()
    tools = Toolchain.detect()
    try:
        capture = _import_capture_from_path(store, Path(args.capture).expanduser())
        capture = analyze_capture(store, catalog, tools, capture["id"])
    except AppError as exc:
        print(f"Hata: {exc.message}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(capture, ensure_ascii=False, indent=2))
        return 0 if (capture.get("analysis") or {}).get("ok") else 2
    print(f"Yakalama: {capture['name']} ({capture['id']})")
    print(f"Analiz: {(capture.get('analysis') or {}).get('message', '')}")
    _print_network_table(capture.get("networks") or [])
    return 0 if (capture.get("analysis") or {}).get("ok") else 2


def _find_wordlist_for_cli(store: DataStore, catalog: SystemCatalog, raw_path: str):
    path = Path(raw_path).expanduser().resolve()
    if not path.is_file():
        raise AppError(f"Kelime listesi bulunamadı: {raw_path}")
    for entry in catalog._wordlists.values():
        try:
            if Path(entry["path"]).resolve() == path:
                return entry["id"]
        except OSError:
            continue
    for entry in store.snapshot()["wordlists"]:
        try:
            if (store.wordlists_dir / entry["stored_name"]).resolve() == path:
                return entry["id"]
        except OSError:
            continue
    try:
        with open(path, "rb") as handle:
            record, _ = store.import_wordlist_stream(handle, path.stat().st_size, path.name)
        return record["id"]
    except OSError as exc:
        raise AppError(f"Kelime listesi okunamadı: {exc}") from exc


def _find_rule_for_cli(store: DataStore, catalog: SystemCatalog, raw_path: str):
    path = Path(raw_path).expanduser().resolve()
    if not path.is_file():
        raise AppError(f"Kural dosyası bulunamadı: {raw_path}")
    for entry in catalog._rules.values():
        try:
            if Path(entry["path"]).resolve() == path:
                return entry["id"]
        except OSError:
            continue
    for entry in store.snapshot()["rules"]:
        try:
            if (store.rules_dir / entry["stored_name"]).resolve() == path:
                return entry["id"]
        except OSError:
            continue
    try:
        with open(path, "rb") as handle:
            record, _ = store.import_rule_stream(handle, path.stat().st_size, path.name)
        return record["id"]
    except OSError as exc:
        raise AppError(f"Kural dosyası okunamadı: {exc}") from exc


def _choose_target(capture: dict, bssid: str | None, essid: str | None) -> tuple[str, str | None]:
    networks = capture.get("networks") or []
    if bssid:
        from .engine import find_network

        candidate = find_network(capture, bssid, essid)
        if not candidate.get("usable"):
            raise AppError("Seçilen ağ için kırılabilir WPA/WPA2 el sıkışması ya da PMKID yok.")
        return candidate["bssid"], candidate.get("essid", "")
    usable = [n for n in networks if n.get("usable")]
    if not usable:
        raise AppError("Bu yakalamada kullanılabilir WPA/WPA2 el sıkışması ya da PMKID bulunamadı.")
    if len(usable) == 1:
        return usable[0]["bssid"], usable[0].get("essid", "")
    lines = [f"  - {n.get('essid', '') or '(gizli)'} · {n['bssid']}" for n in usable]
    raise AppError(
        "Yakalamada birden çok kullanılabilir ağ var. --bssid (ve gerekirse --essid) ile hedefi seç:\n"
        + "\n".join(lines)
    )


def _default_wordlist_id(catalog: SystemCatalog) -> str | None:
    entries = catalog.public_wordlists()
    for entry in entries:
        if str(entry.get("label", "")).lower().endswith("rockyou.txt") or str(
            entry.get("label", "")
        ).lower().endswith("rockyou.txt.gz"):
            return entry["id"]
    return entries[0]["id"] if entries else None


def cmd_crack(args: argparse.Namespace) -> int:
    data_dir = args.data_dir or default_data_dir()
    store = DataStore(data_dir)
    catalog = SystemCatalog()
    tools = Toolchain.detect()
    try:
        capture = _import_capture_from_path(store, Path(args.capture).expanduser())
        capture = analyze_capture(store, catalog, tools, capture["id"])
        if not (capture.get("analysis") or {}).get("ok"):
            raise AppError((capture.get("analysis") or {}).get("message") or "Yakalama analiz edilemedi.")
        bssid, essid = _choose_target(capture, args.bssid, args.essid)
        if args.mask is not None and args.wordlist is not None:
            raise AppError("--wordlist ve --mask birlikte kullanılamaz.")
        payload = {
            "capture_id": capture["id"],
            "bssid": bssid,
            "essid": essid,
            "method": args.method,
            "mode": "mask" if args.mask is not None else "wordlist",
            "mask": args.mask,
        }
        if args.mask is None:
            wordlist_path = args.wordlist
            if wordlist_path:
                payload["wordlist_id"] = _find_wordlist_for_cli(store, catalog, wordlist_path)
            else:
                auto_id = _default_wordlist_id(catalog)
                if auto_id is None:
                    raise AppError(
                        "Kelime listesi bulunamadı. --wordlist ile bir liste belirt ya da Kali'de "
                        "'sudo apt install -y wordlists' kur."
                    )
                payload["wordlist_id"] = auto_id
            if args.rule:
                payload["rule_id"] = _find_rule_for_cli(store, catalog, args.rule)
        elif args.rule:
            raise AppError("--rule yalnızca kelime listesi modunda kullanılabilir.")
        config = validate_job_request(store, catalog, tools, payload)
    except AppError as exc:
        print(f"Hata: {exc.message}", file=sys.stderr)
        return 1
    job = store.add_job(config)
    runner = ProcessRunner()
    cancel_event = threading.Event()
    old_handler = None
    interactive = sys.stderr.isatty()
    cancel_count = {"n": 0}

    def on_signal(signum, frame) -> None:  # noqa: ANN001
        cancel_count["n"] += 1
        cancel_event.set()
        if cancel_count["n"] == 1:
            print("\nİptal isteniyor… (süreç sonlanana kadar bekle)", file=sys.stderr)

    try:
        old_handler = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, on_signal)
    except (ValueError, OSError):
        old_handler = None

    def log_cb(line: str) -> None:
        print(f"[lab] {line}", flush=True)

    last_progress = {"at": 0.0}

    def progress_cb(current: dict) -> None:
        if not interactive:
            return
        now = time.monotonic()
        if now - last_progress["at"] < 0.5:
            return
        last_progress["at"] = now
        percent = current.get("progress")
        tested = current.get("tested")
        total = current.get("total")
        speed = current.get("speed") or ""
        text = "İlerleme: "
        if percent is not None:
            text += f"%{percent:.1f}"
        elif tested:
            text += f"{tested} aday"
        if total and tested is not None:
            text += f" · {tested:,}/{total:,}".replace(",", ".")
        if speed:
            text += f" · {speed}"
        print("\r" + text[:140].ljust(100), end="", file=sys.stderr, flush=True)

    print(
        f"Hedef: {config['essid'] or '(gizli)'} · {config['bssid']} · motor: {config['method']} · "
        + ("maske" if config["mode"] == "mask" else (config.get("wordlist_label") or "kelime listesi"))
    )
    print(f"İş: {job['id']} · Veri: {store.root}")
    try:
        result = execute_job(
            store,
            catalog,
            tools,
            job["id"],
            runner=runner,
            cancel_event=cancel_event,
            log_cb=log_cb,
            progress_cb=progress_cb,
        )
    except KeyboardInterrupt:
        cancel_event.set()
        result = store.get_job(job["id"])
    finally:
        if interactive:
            print("\r" + " " * 100 + "\r", end="", file=sys.stderr, flush=True)
        if old_handler is not None:
            try:
                signal.signal(signal.SIGINT, old_handler)
            except (ValueError, OSError):
                pass
    status = result.get("status")
    if status == "found":
        print()
        print("=" * 56)
        print(f"PAROLA BULUNDU: {result.get('key')}")
        print("=" * 56)
        print(f"İş: {job['id']} · süre: {_elapsed(result)}")
        return 0
    if status == "exhausted":
        print(f"Sonuç: {result.get('message')} (iş: {job['id']}, süre: {_elapsed(result)})")
        return 2
    if status == "cancelled":
        print(f"Sonuç: İş iptal edildi (iş: {job['id']}).")
        return 3
    print(f"Sonuç: İş başarısız · {result.get('error') or result.get('message') or 'bilinmeyen hata'}", file=sys.stderr)
    return 1


def _elapsed(job: dict) -> str:
    try:
        from datetime import datetime

        started = job.get("started_at")
        finished = job.get("finished_at")
        if not started or not finished:
            return "—"
        a = datetime.fromisoformat(started.replace("Z", "+00:00"))
        b = datetime.fromisoformat(finished.replace("Z", "+00:00"))
        return human_duration((b - a).total_seconds())
    except Exception:
        return "—"


def cmd_serve(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser() if args.data_dir else default_data_dir()
    if not (0 <= args.port <= 65535):
        print("Hata: Port 0–65535 aralığında olmalı.", file=sys.stderr)
        return 2
    web_dir = Path(__file__).resolve().parent / "web"
    if not (web_dir / "index.html").is_file():
        print("Hata: Arayüz dosyaları eksik (web/index.html bulunamadı).", file=sys.stderr)
        return 1
    try:
        app = create_application(data_dir, host="127.0.0.1", port=args.port)
    except OSError as exc:
        print(
            f"Hata: Yerel sunucu {args.port} portunda başlatılamadı ({exc}). "
            "--port ile başka bir port dene.",
            file=sys.stderr,
        )
        return 1
    except Exception as exc:
        print(f"Hata: Uygulama başlatılamadı: {exc}", file=sys.stderr)
        return 1

    stop_event = threading.Event()
    previous_handlers: dict[int, object] = {}

    def stop_handler(signum, frame) -> None:  # noqa: ANN001
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            previous_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, stop_handler)
        except (ValueError, OSError):
            pass

    print(f"Handshake Lab {__version__}", flush=True)
    print(f"Arayüz : {app.base_url}", flush=True)
    print(f"Veri    : {app.store.root}", flush=True)
    tools = app.tools
    print(
        "Araçlar : "
        f"aircrack-ng={'hazır' if tools.aircrack.available else 'eksik'} · "
        f"hashcat={'hazır' if tools.hashcat.available else 'eksik'} · "
        f"hcxpcapngtool={'hazır' if tools.hcxpcapngtool.available else 'eksik'}",
        flush=True,
    )
    if app.store.load_warning:
        print(f"Not     : {app.store.load_warning}", flush=True)
    print("Kapatmak için Ctrl+C. Yalnızca bu bilgisayardan erişilebilir.", flush=True)

    app.start_background()
    if not args.no_browser:
        can_open = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) or os.name == "nt" or sys.platform == "darwin"
        if can_open:
            def opener() -> None:
                time.sleep(0.45)
                if not stop_event.is_set():
                    try:
                        webbrowser.open(app.base_url)
                    except Exception:
                        pass

            threading.Thread(target=opener, name="handshake-lab-browser", daemon=True).start()
    try:
        while not stop_event.wait(0.5):
            if app._background_thread is not None and not app._background_thread.is_alive():
                break
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        print("\nKapatılıyor…", flush=True)
        app.shutdown()
        for sig, handler in previous_handlers.items():
            try:
                signal.signal(sig, handler)  # type: ignore[arg-type]
            except (ValueError, OSError):
                pass
    return 0


def main(argv: list[str] | None = None) -> int:
    _safe_console()
    if os.name == "posix":
        # Dış araçların (özellikle Hashcat pot/restore dosyalarının) izinlerini sıkılaştır.
        os.umask(0o077)
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        arguments = ["serve"]
    parser = build_parser()
    args = parser.parse_args(arguments)
    handlers = {
        "serve": cmd_serve,
        "doctor": cmd_doctor,
        "analyze": cmd_analyze,
        "crack": cmd_crack,
    }
    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return int(handler(args))
    except AppError as exc:
        print(f"Hata: {exc.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
