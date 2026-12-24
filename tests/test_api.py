from __future__ import annotations

import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path

from handshake_lab.runner import ProcessOutcome
from handshake_lab.server import LabApplication

from tests.helpers import (
    FakeHashcatHandler,
    FakeRunner,
    empty_catalog,
    hc_capture_bytes,
    make_toolchain,
    pcap_bytes,
)


class ApiClient:
    def __init__(self, port: int) -> None:
        self.port = port

    def request(
        self,
        method: str,
        path: str,
        *,
        body=None,
        headers=None,
        csrf: bool = True,
        timeout: float = 8.0,
    ):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        h = dict(headers or {})
        if method in ("POST", "DELETE") and csrf:
            h.setdefault("X-Handshake-Lab", "1")
        data = None
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            h.setdefault("Content-Type", "application/json")
        elif isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        if data is not None:
            h.setdefault("Content-Length", str(len(data)))
        try:
            conn.request(method, path, body=data, headers=h)
            response = conn.getresponse()
            raw = response.read()
            status = response.status
            response_headers = {key.lower(): value for key, value in response.getheaders()}
        finally:
            conn.close()
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            parsed = None
        return status, response_headers, parsed, raw

    def raw_head(self, request_bytes: bytes, timeout: float = 6.0) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as sock:
            sock.sendall(request_bytes)
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)


def wait_for(predicate, *, timeout: float = 5.0, interval: float = 0.025):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


class ApiTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name) / "data"
        self.tools = make_toolchain()
        self.catalog = empty_catalog()
        self.hashcat = FakeHashcatHandler("api-parolasi")
        self.runner = FakeRunner(self.hashcat)
        self.app = LabApplication(
            self.data_dir,
            port=0,
            tools=self.tools,
            runner=self.runner,
            catalog=self.catalog,
            web_dir=Path(__file__).resolve().parent.parent / "handshake_lab" / "web",
        )
        self.app.start_background()
        self.addCleanup(self._cleanup)
        self.client = ApiClient(self.app.port)

    def _cleanup(self):
        self.app.shutdown()
        self.tmp.cleanup()

    def assert_json(self, result, expected_status):
        status, _, parsed, raw = result
        self.assertEqual(status, expected_status, raw[:500])
        return parsed

    def upload(self, path: str, filename: str, content: bytes, *, client=None):
        client = client or self.client
        url = f"{path}?filename={urllib.parse.quote(filename)}"
        return client.request("POST", url, body=content)

    def prepare_hc_target(self, client=None):
        client = client or self.client
        uploaded = self.assert_json(self.upload("/api/captures/upload", "Ev Ağı.hc22000", hc_capture_bytes(), client=client), 201)
        capture_id = uploaded["capture"]["id"]
        analyzed = self.assert_json(
            client.request("POST", f"/api/captures/{capture_id}/analyze"), 200
        )
        word = self.assert_json(
            self.upload("/api/wordlists/upload", "kendi.txt", b"wrongpass\n12345678\n", client=client), 201
        )
        return analyzed["capture"], word["wordlist"]


class StaticAndSecurityTests(ApiTestBase):
    def test_static_files_security_headers_and_host_check(self):
        status, headers, parsed, raw = self.client.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Handshake Lab", raw.decode("utf-8"))
        self.assertIn("default-src 'self'", headers.get("content-security-policy", ""))
        self.assertIn("frame-ancestors 'none'", headers.get("content-security-policy", ""))
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("x-frame-options"), "DENY")

        status, headers, _, raw = self.client.request("GET", "/static/app.js")
        self.assertEqual(status, 200)
        self.assertTrue(headers.get("content-type", "").startswith("text/javascript"))
        self.assertIn("apiRequest", raw.decode("utf-8"))
        status, headers, _, _ = self.client.request("GET", "/static/style.css")
        self.assertEqual(status, 200)
        self.assertTrue(headers.get("content-type", "").startswith("text/css"))
        status, headers, _, _ = self.client.request("GET", "/static/fonts/manrope-latin.woff2")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "font/woff2")

        # Yol geçişi denemeleri statik kök dışına çıkamaz.
        status, _, parsed, _ = self.client.request("GET", "/static/..%2f..%2fapp.py")
        self.assertEqual(status, 404)
        self.assertEqual(parsed["code"], "not_found")
        for bad in ("/static/%2e%2e/%2e%2e/app.py", "/static/..%5c..%5capp.py", "/api/yok"):
            status, _, parsed, _ = self.client.request("GET", bad)
            self.assertEqual(status, 404, bad)
            self.assertEqual(parsed["code"], "not_found")

        status, _, parsed, _ = self.client.request("GET", "/api/state", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)
        self.assertEqual(parsed["code"], "forbidden_host")
        status, _, parsed, _ = self.client.request("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertIn("tools", parsed)
        self.assertIn("captures", parsed)
        self.assertEqual(parsed["port"], self.app.port)

    def test_csrf_and_origin_enforcement(self):
        status, _, parsed, _ = self.client.request("POST", "/api/jobs", body={}, csrf=False)
        self.assertEqual(status, 403)
        self.assertEqual(parsed["code"], "csrf_header_missing")
        status, _, parsed, _ = self.client.request(
            "POST", "/api/jobs", body={}, headers={"Origin": "http://evil.example"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(parsed["code"], "forbidden_origin")
        status, _, parsed, _ = self.client.request(
            "POST", "/api/jobs", body={}, headers={"Origin": f"http://127.0.0.1:{self.app.port}"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(parsed["code"], "validation_error")
        status, _, _, _ = self.client.request("POST", "/api/jobs", body={}, csrf=False)
        self.assertEqual(status, 403)
        # DELETE de aynı başlığı ister.
        status, _, parsed, _ = self.client.request("DELETE", "/api/jobs/j_yok", csrf=False)
        self.assertEqual(status, 403)
        self.assertEqual(parsed["code"], "csrf_header_missing")

    def test_oversized_upload_is_rejected_before_body_is_read(self):
        request = (
            f"POST /api/captures/upload?filename=dev.cap HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.app.port}\r\n"
            "X-Handshake-Lab: 1\r\n"
            f"Content-Length: {600 * 1024 * 1024}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        response = self.client.raw_head(request, timeout=5)
        self.assertIn(b" 413 ", response.split(b"\r\n", 1)[0])
        self.assertIn(b"too_large", response)
        self.assertEqual(self.app.store.snapshot()["captures"], [])


class UploadAndJobFlowTests(ApiTestBase):
    def test_upload_sanitization_and_validation(self):
        content = pcap_bytes()
        uploaded = self.assert_json(
            self.upload("/api/captures/upload", "../../Ev.cap", content), 201
        )
        capture = uploaded["capture"]
        self.assertEqual(capture["name"], "Ev.cap")
        self.assertFalse(capture["name"].startswith(".."))
        self.assertEqual(capture["format"], "pcap")
        self.assertNotIn("/", capture["stored_name"])
        self.assertNotIn("\\", capture["stored_name"])
        self.assertTrue((self.data_dir / "captures" / capture["stored_name"]).is_file())
        self.assertFalse((Path(self.tmp.name) / "Ev.cap").exists())

        # Aynı içerik tekrar eklenirse mevcut kayıt döndürülür.
        duplicate = self.assert_json(self.upload("/api/captures/upload", "kopya.cap", content), 200)
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["capture"]["id"], capture["id"])

        bad = self.assert_json(self.upload("/api/captures/upload", "script.exe", content), 400)
        self.assertEqual(bad["code"], "validation_error")
        empty = self.assert_json(self.upload("/api/captures/upload", "bos.cap", b""), 400)
        self.assertIn("boş", empty["error"].lower())
        broken = self.assert_json(self.upload("/api/captures/upload", "bozuk.cap", b"not pcap"), 400)
        self.assertIn("Desteklenmeyen", broken["error"])

        bad_word = self.assert_json(self.upload("/api/wordlists/upload", "script.sh", b"abc"), 400)
        self.assertEqual(bad_word["code"], "validation_error")
        binary_word = self.assert_json(self.upload("/api/wordlists/upload", "ikili.txt", b"abc\x00def"), 400)
        self.assertIn("NUL", binary_word["error"])
        bad_rule = self.assert_json(self.upload("/api/rules/upload", "x.exe", b"c\n"), 400)
        self.assertEqual(bad_rule["code"], "validation_error")
        self.assertEqual(self.app.store.snapshot()["wordlists"], [])
        self.assertEqual(self.app.store.snapshot()["rules"], [])

    def test_main_flow_upload_analyze_job_log_retry_delete(self):
        state = self.assert_json(self.client.request("GET", "/api/state"), 200)
        self.assertEqual(state["captures"], [])
        self.assertEqual(state["wordlists"], [])
        self.assertTrue(state["tools"]["ready_aircrack"])
        self.assertTrue(state["tools"]["ready_hashcat"])
        self.assertTrue(state["tools"]["ready_hc22000"])

        upload = self.upload("/api/wordlists/upload", "kendi.txt", b"yanlis\n12345678\n")
        data = self.assert_json(upload, 201)
        word = data["wordlist"]
        self.assertTrue(word["id"].startswith("w_"))
        self.assertEqual(word["source"], "uploaded")
        self.assertEqual(word["name"], "kendi.txt")
        self.assertNotIn("stored_name", word)
        duplicate = self.assert_json(self.upload("/api/wordlists/upload", "kopya.txt", b"yanlis\n12345678\n"), 200)
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["wordlist"]["id"], word["id"])

        upload = self.upload("/api/captures/upload", "Ev Ağı.hc22000", hc_capture_bytes())
        capture = self.assert_json(upload, 201)["capture"]
        self.assertEqual(capture["format"], "hc22000")
        self.assertEqual(capture["networks"], [])
        self.assertFalse(capture["analysis"]["ok"])
        duplicate = self.assert_json(self.upload("/api/captures/upload", "kopya.hc22000", hc_capture_bytes()), 200)
        self.assertTrue(duplicate["duplicate"])
        capture_id = capture["id"]

        analyzed = self.assert_json(
            self.client.request("POST", f"/api/captures/{capture_id}/analyze"), 200
        )["capture"]
        self.assertTrue(analyzed["analysis"]["ok"])
        self.assertEqual(len(analyzed["networks"]), 1)
        target = analyzed["networks"][0]
        self.assertEqual(target["essid"], "Ev Ağı")
        self.assertEqual(target["bssid"], "A1:B2:C3:D4:E5:F6")
        self.assertTrue(target["usable"])
        self.assertEqual(target["hashes"], 2)

        payload = {
            "capture_id": capture_id,
            "bssid": target["bssid"],
            "essid": target["essid"],
            "method": "auto",
            "mode": "wordlist",
            "wordlist_id": word["id"],
        }
        created = self.assert_json(self.client.request("POST", "/api/jobs", body=payload), 201)["job"]
        self.assertEqual(created["method"], "hashcat")
        job_id = created["id"]

        def terminal_job():
            state_ = self.assert_json(self.client.request("GET", "/api/state"), 200)
            return next((j for j in state_["jobs"] if j["id"] == job_id and j["status"] not in ("queued", "running")), None)

        finished = wait_for(terminal_job, timeout=5)
        self.assertIsNotNone(finished)
        self.assertEqual(finished["status"], "found")
        self.assertEqual(finished["key"], "api-parolasi")
        self.assertEqual(finished["progress"], 100)
        self.assertIsNone(finished["error"])
        self.assertEqual(finished["exit_code"], 0)

        log = self.assert_json(self.client.request("GET", f"/api/jobs/{job_id}/log"), 200)
        log_text = "\n".join(log["lines"])
        self.assertIn("Fake GPU", log_text)
        self.assertNotIn("api-parolasi", log_text)
        self.assertEqual(log["job_id"], job_id)
        missing_log = self.assert_json(self.client.request("GET", "/api/jobs/j_yok/log"), 404)
        self.assertEqual(missing_log["code"], "not_found")

        # Tekrar dene yeni iş oluşturur.
        retry = self.assert_json(self.client.request("POST", f"/api/jobs/{job_id}/retry"), 201)["job"]
        self.assertNotEqual(retry["id"], job_id)
        second = wait_for(
            lambda: next(
                (
                    j
                    for j in self.assert_json(self.client.request("GET", "/api/state"), 200)["jobs"]
                    if j["id"] == retry["id"] and j["status"] == "found"
                ),
                None,
            ),
            timeout=5,
        )
        self.assertIsNotNone(second)
        self.assertEqual(second["key"], "api-parolasi")
        self.assertTrue(
            wait_for(
                lambda: self.assert_json(self.client.request("GET", "/api/state"), 200)["active_job_id"]
                is None,
                timeout=4,
            )
        )

        # Terminal iş silinebilir.
        deleted_job = self.assert_json(self.client.request("DELETE", f"/api/jobs/{retry['id']}"), 200)
        self.assertEqual(deleted_job["deleted"], retry["id"])
        self.assertFalse((self.data_dir / "logs" / f"{retry['id']}.log").exists())

        # Yakalama ve kelime listesi artık etkin iş tarafından kullanılmıyor.
        self.assert_json(self.client.request("DELETE", f"/api/captures/{capture_id}"), 200)
        self.assertFalse((self.data_dir / "captures" / capture["stored_name"]).exists())
        self.assert_json(self.client.request("DELETE", f"/api/wordlists/{word['id']}"), 200)
        state = self.assert_json(self.client.request("GET", "/api/state"), 200)
        self.assertEqual(state["captures"], [])
        self.assertEqual(state["wordlists"], [])
        self.assertEqual(len(state["jobs"]), 1)

        # Silinen hedefe tekrar deneme anlamlı bir hata döndürür.
        gone = self.assert_json(self.client.request("POST", f"/api/jobs/{job_id}/retry"), 400)
        self.assertEqual(gone["code"], "not_found")
        # Olmayan kaynaklar 404.
        self.assertEqual(self.client.request("DELETE", f"/api/captures/{capture_id}")[0], 404)
        self.assertEqual(self.client.request("DELETE", "/api/wordlists/w_yok")[0], 404)

    def test_invalid_job_requests_return_clear_errors(self):
        capture, word = self.prepare_hc_target()
        payload = {
            "capture_id": capture["id"],
            "bssid": "A1:B2:C3:D4:E5:F6",
            "essid": "Ev Ağı",
            "method": "aircrack",
            "mode": "wordlist",
            "wordlist_id": word["id"],
        }
        result = self.assert_json(self.client.request("POST", "/api/jobs", body=payload), 400)
        self.assertEqual(result["code"], "validation_error")
        self.assertIn("22000", result["error"])

        payload.update({"method": "hashcat", "mode": "mask", "mask": "?x"})
        result = self.assert_json(self.client.request("POST", "/api/jobs", body=payload), 400)
        self.assertIn("placeholder", result["error"])
        payload.update({"mask": "?d?d?d?d"})
        result = self.assert_json(self.client.request("POST", "/api/jobs", body=payload), 201)
        self.assertEqual(result["job"]["keyspace"], 10000)
        # Hızlı fake runner bu maskeyi de anında çözecek; terminal olana kadar bekle.
        job_id = result["job"]["id"]
        wait_for(
            lambda: next(
                (j for j in self.assert_json(self.client.request("GET", "/api/state"), 200)["jobs"] if j["id"] == job_id and j["status"] not in ("queued", "running")),
                None,
            )
        )

        result = self.assert_json(self.client.request("POST", "/api/jobs", body="{bozuk"), 400)
        self.assertEqual(result["code"], "validation_error")
        # Bozuk gövde JSON değilse:
        raw_broken = self.client.request(
            "POST",
            "/api/jobs",
            body=b"{bozuk",
            headers={"Content-Type": "application/json", "Content-Length": "6"},
        )
        self.assertEqual(raw_broken[0], 400)
        self.assertEqual(raw_broken[2]["code"], "validation_error")

    def test_catalog_refresh_keeps_injected_tools_and_rescans(self):
        result = self.assert_json(self.client.request("POST", "/api/catalog/refresh"), 200)
        self.assertTrue(result["tools"]["aircrack"]["available"])
        self.assertEqual(result["tools"]["aircrack"]["path"], "/usr/bin/aircrack-ng")


class CancelApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.started = threading.Event()
        self.release = threading.Event()

        def slow_handler(command, cwd, on_line, cancel_event, call):
            if not command[0].endswith("hashcat"):
                raise AssertionError(command)
            on_line("* Device #1: Fake GPU")
            on_line("Status...........: Running")
            self.started.set()
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline and not self.release.is_set():
                if cancel_event.is_set():
                    return ProcessOutcome(None, cancelled=True)
                time.sleep(0.02)
            return ProcessOutcome(1)

        self.app = LabApplication(
            Path(self.tmp.name) / "data",
            port=0,
            tools=make_toolchain(),
            runner=FakeRunner(slow_handler),
            catalog=empty_catalog(),
            web_dir=Path(__file__).resolve().parent.parent / "handshake_lab" / "web",
        )
        self.app.start_background()
        self.addCleanup(self.cleanup)
        self.client = ApiClient(self.app.port)

    def cleanup(self):
        self.release.set()
        self.app.shutdown()

    def test_cancel_running_job_and_queued_job(self):
        upload = self.client.request(
            "POST", "/api/captures/upload?filename=ev.hc22000", body=hc_capture_bytes()
        )
        self.assertEqual(upload[0], 201)
        capture_id = upload[2]["capture"]["id"]
        analyzed = self.client.request("POST", f"/api/captures/{capture_id}/analyze")
        self.assertEqual(analyzed[0], 200)
        word = self.client.request(
            "POST", "/api/wordlists/upload?filename=list.txt", body=b"yanlis\n12345678\n"
        )
        self.assertEqual(word[0], 201)
        payload = {
            "capture_id": capture_id,
            "bssid": "A1:B2:C3:D4:E5:F6",
            "essid": "Ev Ağı",
            "method": "hashcat",
            "mode": "wordlist",
            "wordlist_id": word[2]["wordlist"]["id"],
        }
        first = self.client.request("POST", "/api/jobs", body=payload)
        self.assertEqual(first[0], 201)
        first_id = first[2]["job"]["id"]
        second = self.client.request("POST", "/api/jobs", body=payload)
        self.assertEqual(second[0], 201)
        second_id = second[2]["job"]["id"]
        self.assertTrue(self.started.wait(3))

        # Etkin iş varken yakalama silinemez.
        blocked = self.client.request("DELETE", f"/api/captures/{capture_id}")
        self.assertEqual(blocked[0], 409)
        self.assertEqual(blocked[2]["code"], "conflict")
        # Etkin iş tekrar başlatılamaz veya silinemez.
        retry_active = self.client.request("POST", f"/api/jobs/{first_id}/retry")
        self.assertEqual(retry_active[0], 409)
        self.assertEqual(retry_active[2]["code"], "job_active")
        delete_active = self.client.request("DELETE", f"/api/jobs/{first_id}")
        self.assertEqual(delete_active[0], 409)
        self.assertEqual(delete_active[2]["code"], "job_active")

        # Çalışan işi iptal et.
        cancelled = self.client.request("POST", f"/api/jobs/{first_id}/cancel")
        self.assertEqual(cancelled[0], 200)
        first_done = wait_for(
            lambda: next(
                (j for j in self.client.request("GET", "/api/state")[2]["jobs"] if j["id"] == first_id and j["status"] == "cancelled"),
                None,
            ),
            timeout=4,
        )
        self.assertIsNotNone(first_done)
        self.assertIsNone(first_done["error"])
        self.assertEqual(first_done["key"], None)

        # İkinci iş otomatik başlamış olabilir; sıradaysa veya çalışıyorsa iptal et.
        self.release.set()
        before_second = self.client.request("POST", f"/api/jobs/{second_id}/cancel")
        self.assertEqual(before_second[0], 200)
        second_done = wait_for(
            lambda: next(
                (j for j in self.client.request("GET", "/api/state")[2]["jobs"] if j["id"] == second_id and j["status"] in ("cancelled", "exhausted", "failed")),
                None,
            ),
            timeout=4,
        )
        self.assertIsNotNone(second_done)
        self.assertIn(second_done["status"], ("cancelled", "exhausted"))
        log = self.client.request("GET", f"/api/jobs/{first_id}/log")
        self.assertEqual(log[0], 200)

        # Artık yakalama silinebilir.
        deleted = self.client.request("DELETE", f"/api/captures/{capture_id}")
        self.assertEqual(deleted[0], 200)


if __name__ == "__main__":
    unittest.main()
