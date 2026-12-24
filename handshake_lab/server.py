"""Yerel HTTP API ve statik arayüz sunucusu (yalnızca loopback)."""

from __future__ import annotations

import json
import mimetypes
import re
import sys
import threading
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .catalog import SystemCatalog
from .engine import analyze_capture, validate_job_request
from .errors import AppError, NotFoundError, ValidationError
from .manager import JobManager
from .runner import ProcessRunner
from .storage import (
    MAX_CAPTURE_BYTES,
    MAX_RULE_BYTES,
    MAX_WORDLIST_BYTES,
    DataStore,
)
from .tools import Toolchain
from .utils import default_data_dir, human_size, safe_join

MAX_JSON_BODY = 256 * 1024
_ID_RE = r"[A-Za-z0-9_-]{3,80}"
_JOB_RE = re.compile(rf"^/api/jobs/({_ID_RE})/(cancel|retry|log)$")
_CAPTURE_ACTION_RE = re.compile(rf"^/api/captures/({_ID_RE})/(analyze)$")
_CAPTURE_ITEM_RE = re.compile(rf"^/api/captures/({_ID_RE})$")
_WORDLIST_ITEM_RE = re.compile(rf"^/api/wordlists/({_ID_RE})$")
_RULE_ITEM_RE = re.compile(rf"^/api/rules/({_ID_RE})$")
_JOB_ITEM_RE = re.compile(rf"^/api/jobs/({_ID_RE})$")

_MIME_OVERRIDES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
    ".woff2": "font/woff2",
    ".json": "application/json; charset=utf-8",
}


def _wordlist_public(record: dict) -> dict:
    return {
        "id": record["id"],
        "name": record.get("name", "kelime listesi"),
        "label": record.get("label") or record.get("name", "kelime listesi"),
        "size": record.get("size"),
        "size_label": record.get("size_label") or human_size(record.get("size")),
        "source": record.get("source", "uploaded"),
        "compressed": bool(record.get("compressed", False)),
        "added_at": record.get("added_at"),
    }


def _rule_public(record: dict) -> dict:
    return {
        "id": record["id"],
        "name": record.get("name", "kural"),
        "label": record.get("label") or record.get("name", "kural"),
        "size": record.get("size"),
        "size_label": record.get("size_label") or human_size(record.get("size")),
        "source": record.get("source", "uploaded"),
        "added_at": record.get("added_at"),
    }


class LabHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], app: "LabApplication") -> None:
        self.app = app
        super().__init__(address, RequestHandler)


class LabApplication:
    def __init__(
        self,
        data_dir: str | Path | None = None,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        tools: Toolchain | None = None,
        runner: ProcessRunner | None = None,
        catalog: SystemCatalog | None = None,
        executor: Callable | None = None,
        web_dir: str | Path | None = None,
        start_manager: bool = True,
    ) -> None:
        self.store = DataStore(data_dir or default_data_dir())
        self.catalog = catalog or SystemCatalog()
        self._tools_injected = tools is not None
        self.tools = tools or Toolchain.detect()
        self.runner = runner or ProcessRunner()
        self.web_dir = Path(web_dir) if web_dir is not None else Path(__file__).resolve().parent / "web"
        self.manager = JobManager(
            self.store,
            self.catalog,
            self.tools,
            runner=self.runner,
            executor=executor,
        )
        self.host = host
        self.httpd = LabHTTPServer((host, port), self)
        self.port = int(self.httpd.server_address[1])
        self.base_url = f"http://{host}:{self.port}"
        self._background_thread: threading.Thread | None = None
        self._http_started = False
        if start_manager:
            self.manager.start()

    def refresh_catalog(self, *, redetect_tools: bool | None = None) -> None:
        self.catalog.refresh()
        if redetect_tools is None:
            redetect_tools = not self._tools_injected
        if redetect_tools:
            new_tools = Toolchain.detect()
            self.tools = new_tools
            self.manager.tools = new_tools

    def state_payload(self) -> dict:
        snapshot = self.store.snapshot()
        uploaded_wordlists = [_wordlist_public(item) for item in snapshot["wordlists"]]
        uploaded_rules = [_rule_public(item) for item in snapshot["rules"]]
        system_wordlists = [item for item in self.catalog.public_wordlists()]
        system_rules = [item for item in self.catalog.public_rules()]
        return {
            "version": __version__,
            "host": self.host,
            "port": self.port,
            "data_dir": str(self.store.root),
            "load_warning": self.store.load_warning,
            "tools": self.tools.public(),
            "captures": snapshot["captures"],
            "wordlists": uploaded_wordlists + system_wordlists,
            "rules": uploaded_rules + system_rules,
            "jobs": snapshot["jobs"],
            "active_job_id": self.manager.active_job_id,
            "limits": {
                "capture_bytes": MAX_CAPTURE_BYTES,
                "wordlist_bytes": MAX_WORDLIST_BYTES,
                "rule_bytes": MAX_RULE_BYTES,
            },
        }

    def start_background(self) -> None:
        if self._background_thread is not None and self._background_thread.is_alive():
            return
        self._http_started = True
        self._background_thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.15},
            name="handshake-lab-http",
            daemon=True,
        )
        self._background_thread.start()

    def serve_forever(self) -> None:
        self._http_started = True
        self.httpd.serve_forever(poll_interval=0.2)

    def shutdown(self) -> None:
        if self._http_started:
            try:
                self.httpd.shutdown()
            except Exception:
                pass
        try:
            self.httpd.server_close()
        except Exception:
            pass
        self.manager.shutdown()
        self.store.close()


class RequestHandler(BaseHTTPRequestHandler):
    server_version = "HandshakeLab/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # --------------------------------------------------------------- altyapı
    @property
    def app(self) -> LabApplication:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _send_bytes(self, status: int, body: bytes, content_type: str, *, cache: str = "no-store") -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            if content_type.startswith("text/html"):
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                    "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
                    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
                )
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
            self.close_connection = True
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_app_error(self, error: AppError) -> None:
        self._send_json(error.status, {"error": error.message, "code": error.code})

    def _check_host(self) -> None:
        host = (self.headers.get("Host") or "").strip().lower()
        allowed = {f"127.0.0.1:{self.app.port}", f"localhost:{self.app.port}"}
        if host not in allowed:
            raise AppError(
                "Bu sunucuya yalnızca yerel adres üzerinden erişilebilir.",
                status=403,
                code="forbidden_host",
            )

    def _check_csrf(self) -> None:
        if self.headers.get("X-Handshake-Lab") != "1":
            raise AppError(
                "İstek uygulama tarafından doğrulanamadı (eksik başlık).",
                status=403,
                code="csrf_header_missing",
            )
        origin = self.headers.get("Origin")
        if origin:
            allowed = {f"http://127.0.0.1:{self.app.port}", f"http://localhost:{self.app.port}"}
            if origin.rstrip("/").lower() not in allowed:
                raise AppError("İstek kaynağına izin verilmiyor.", status=403, code="forbidden_origin")

    def _content_length(self, *, required: bool = True) -> int:
        raw = self.headers.get("Content-Length")
        if raw is None:
            if required:
                raise AppError("Content-Length başlığı gerekli.", status=411, code="length_required")
            return 0
        try:
            length = int(raw, 10)
        except (TypeError, ValueError):
            raise ValidationError("Geçersiz Content-Length başlığı.")
        if length < 0:
            raise ValidationError("Geçersiz Content-Length başlığı.")
        return length

    def _read_json(self) -> dict:
        length = self._content_length()
        if length > MAX_JSON_BODY:
            raise AppError("İstek gövdesi çok büyük.", status=413, code="too_large")
        data = self.rfile.read(length) if length else b""
        if len(data) != length:
            raise ValidationError("İstek gövdesi eksik.")
        if not data:
            return {}
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
            raise ValidationError("Geçersiz JSON gövdesi.")
        if not isinstance(parsed, dict):
            raise ValidationError("İstek gövdesi bir JSON nesnesi olmalı.")
        return parsed

    # ------------------------------------------------------------- GET istekleri
    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def _dispatch(self, method: str) -> None:
        try:
            self._check_host()
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            if method == "OPTIONS":
                raise AppError("Bu API CORS desteklemiyor.", status=405, code="method_not_allowed")
            if method == "GET":
                self._handle_get(path, query)
                return
            self._check_csrf()
            if method == "POST":
                self._handle_post(path, query)
            elif method == "DELETE":
                self._handle_delete(path)
            else:
                raise AppError("Desteklenmeyen HTTP yöntemi.", status=405, code="method_not_allowed")
        except AppError as exc:
            self._send_app_error(exc)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            traceback.print_exc(file=sys.stderr)
            try:
                self._send_json(
                    500,
                    {"error": "Sunucuda beklenmeyen bir hata oluştu.", "code": "internal_error"},
                )
            except Exception:
                pass

    def _handle_get(self, path: str, query: dict) -> None:
        if path in ("/", "/index.html"):
            self._serve_static_file(self.app.web_dir / "index.html", cache="no-store")
            return
        if path.startswith("/static/"):
            relative = urllib.parse.unquote(path[len("/static/") :])
            if not relative or "\x00" in relative:
                raise NotFoundError("Dosya bulunamadı.")
            try:
                target = safe_join(self.app.web_dir, *relative.split("/"))
            except AppError:
                raise NotFoundError("Dosya bulunamadı.")
            if not target.is_file():
                raise NotFoundError("Dosya bulunamadı.")
            self._serve_static_file(target)
            return
        if path == "/favicon.ico":
            target = self.app.web_dir / "favicon.svg"
            if target.is_file():
                self._serve_static_file(target)
            else:
                raise NotFoundError("Dosya bulunamadı.")
            return
        if path == "/api/state":
            self._send_json(200, self.app.state_payload())
            return
        if path == "/api/jobs":
            self._send_json(200, {"jobs": self.app.store.snapshot()["jobs"]})
            return
        job_match = _JOB_RE.match(path)
        if job_match and job_match.group(2) == "log":
            job_id = job_match.group(1)
            job = self.app.store.get_job(job_id)
            lines = self.app.store.read_job_log(job_id)
            self._send_json(
                200,
                {"job_id": job_id, "status": job.get("status"), "lines": lines, "count": len(lines)},
            )
            return
        raise NotFoundError("İstenen kaynak bulunamadı.")

    def _serve_static_file(self, target: Path, *, cache: str = "no-cache") -> None:
        if not target.is_file():
            raise NotFoundError("Dosya bulunamadı.")
        try:
            body = target.read_bytes()
        except OSError:
            raise NotFoundError("Dosya okunamadı.")
        content_type = _MIME_OVERRIDES.get(target.suffix.lower())
        if content_type is None:
            content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self._send_bytes(200, body, content_type, cache=cache)

    # ------------------------------------------------------------ POST istekleri
    def _handle_post(self, path: str, query: dict) -> None:
        if path == "/api/captures/upload":
            filename = (query.get("filename") or [""])[0]
            length = self._content_length()
            capture, duplicate = self.app.store.import_capture_stream(self.rfile, length, filename)
            self._send_json(200 if duplicate else 201, {"capture": capture, "duplicate": duplicate})
            return
        capture_action = _CAPTURE_ACTION_RE.match(path)
        if capture_action and capture_action.group(2) == "analyze":
            self._content_length(required=False)
            capture = analyze_capture(
                self.app.store,
                self.app.catalog,
                self.app.tools,
                capture_action.group(1),
                runner=self.app.runner,
            )
            self._send_json(200, {"capture": capture})
            return
        if path == "/api/catalog/refresh":
            self._content_length(required=False)
            self.app.refresh_catalog()
            self._send_json(200, self.app.state_payload())
            return
        if path == "/api/wordlists/upload":
            filename = (query.get("filename") or [""])[0]
            length = self._content_length()
            record, duplicate = self.app.store.import_wordlist_stream(self.rfile, length, filename)
            self._send_json(200 if duplicate else 201, {"wordlist": _wordlist_public(record), "duplicate": duplicate})
            return
        if path == "/api/rules/upload":
            filename = (query.get("filename") or [""])[0]
            length = self._content_length()
            record, duplicate = self.app.store.import_rule_stream(self.rfile, length, filename)
            self._send_json(200 if duplicate else 201, {"rule": _rule_public(record), "duplicate": duplicate})
            return
        if path == "/api/jobs":
            payload = self._read_json()
            config = validate_job_request(self.app.store, self.app.catalog, self.app.tools, payload)
            job = self.app.store.add_job(config)
            self.app.manager.enqueue(job["id"])
            self._send_json(201, {"job": job})
            return
        job_action = _JOB_RE.match(path)
        if job_action and job_action.group(2) == "cancel":
            self._content_length(required=False)
            job = self.app.manager.cancel(job_action.group(1))
            self._send_json(200, {"job": job})
            return
        if job_action and job_action.group(2) == "retry":
            self._content_length(required=False)
            old = self.app.store.get_job(job_action.group(1))
            if old.get("status") in ("queued", "running"):
                raise AppError(
                    "Bu iş hâlâ etkin. Tekrar başlatmak yerine önce iptal et ya da tamamlanmasını bekle.",
                    status=409,
                    code="job_active",
                )
            payload = {
                "capture_id": old.get("capture_id"),
                "bssid": old.get("bssid"),
                "essid": old.get("essid"),
                "method": old.get("method") or "auto",
                "mode": old.get("mode") or "wordlist",
                "wordlist_id": old.get("wordlist_id"),
                "rule_id": old.get("rule_id"),
                "mask": old.get("mask"),
            }
            config = validate_job_request(self.app.store, self.app.catalog, self.app.tools, payload)
            job = self.app.store.add_job(config)
            self.app.manager.enqueue(job["id"])
            self._send_json(201, {"job": job})
            return
        raise NotFoundError("İstenen kaynak bulunamadı.")

    # ---------------------------------------------------------- DELETE istekleri
    def _handle_delete(self, path: str) -> None:
        self._content_length(required=False)
        match = _CAPTURE_ITEM_RE.match(path)
        if match:
            record = self.app.store.delete_capture(match.group(1))
            self._send_json(200, {"deleted": record["id"]})
            return
        match = _WORDLIST_ITEM_RE.match(path)
        if match:
            record = self.app.store.delete_wordlist(match.group(1))
            self._send_json(200, {"deleted": record["id"]})
            return
        match = _RULE_ITEM_RE.match(path)
        if match:
            record = self.app.store.delete_rule(match.group(1))
            self._send_json(200, {"deleted": record["id"]})
            return
        match = _JOB_ITEM_RE.match(path)
        if match:
            if self.app.manager.active_job_id == match.group(1):
                raise AppError(
                    "Bu iş hâlâ tamamlanıyor; bir saniye sonra tekrar dene.",
                    status=409,
                    code="job_active",
                )
            record = self.app.store.delete_job(match.group(1))
            self._send_json(200, {"deleted": record["id"]})
            return
        raise NotFoundError("İstenen kaynak bulunamadı.")


def create_application(
    data_dir: str | Path | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    tools: Toolchain | None = None,
    runner: ProcessRunner | None = None,
    catalog: SystemCatalog | None = None,
    executor: Callable | None = None,
    web_dir: str | Path | None = None,
) -> LabApplication:
    return LabApplication(
        data_dir,
        host=host,
        port=port,
        tools=tools,
        runner=runner,
        catalog=catalog,
        executor=executor,
        web_dir=web_dir,
    )
