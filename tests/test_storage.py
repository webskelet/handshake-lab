from __future__ import annotations

import gzip
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from handshake_lab.errors import AppError, ConflictError, ValidationError
from handshake_lab.storage import DataStore

from tests.helpers import hc_capture_bytes, pcap_bytes


class CaptureStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = DataStore(Path(self.tmp.name) / "data")

    def test_pcap_upload_dedupe_and_paths(self):
        content = pcap_bytes()
        record, duplicate = self.store.import_capture_stream(io.BytesIO(content), len(content), "Ev Wifi.cap")
        self.assertFalse(duplicate)
        self.assertEqual(record["format"], "pcap")
        self.assertEqual(record["name"], "Ev Wifi.cap")
        self.assertTrue(record["id"].startswith("c_"))
        self.assertIn("stored_name", record)
        self.assertTrue(self.store.capture_path(record["id"]).is_file())
        self.assertEqual(self.store.capture_path(record["id"]).read_bytes(), content)

        same, duplicate = self.store.import_capture_stream(io.BytesIO(content), len(content), "kopya.pcap")
        self.assertTrue(duplicate)
        self.assertEqual(same["id"], record["id"])
        self.assertEqual(len(self.store.snapshot()["captures"]), 1)

        # Diskteki ad kullanıcı girdisinden türetilmez; yol geçişi bir kayıt adına dönüşmez.
        outside = Path(self.tmp.name) / "evil.cap"
        other_content = pcap_bytes() + b"extra"
        other, _ = self.store.import_capture_stream(io.BytesIO(other_content), len(other_content), "..\\..\\evil.cap")
        self.assertEqual(other["name"], "evil.cap")
        self.assertFalse(outside.exists())
        stored = self.store.capture_path(other["id"])
        self.assertEqual(stored.parent, self.store.captures_dir.resolve())

    def test_content_detection_ignores_wrong_capture_extension(self):
        content = hc_capture_bytes()
        record, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "aslinda-22000.cap")
        self.assertEqual(record["format"], "hc22000")
        self.assertTrue(self.store.capture_path(record["id"]).name.endswith(".hc22000"))

    def test_invalid_capture_uploads(self):
        with self.assertRaises(ValidationError):
            self.store.import_capture_stream(io.BytesIO(b"not a capture"), 13, "bozuk.cap")
        with self.assertRaises(ValidationError):
            self.store.import_capture_stream(io.BytesIO(hc_capture_bytes()), 20, "x.hc22000")
        with self.assertRaises(ValidationError):
            self.store.import_capture_stream(io.BytesIO(b"hello"), 5, "x.exe")
        with self.assertRaises(ValidationError):
            self.store.import_capture_stream(io.BytesIO(b""), 0, "bos.cap")
        with self.assertRaises(ValidationError):
            self.store.import_capture_stream(io.BytesIO(hc_capture_bytes()), 999, "eksik.hc22000")
        self.assertEqual(self.store.snapshot()["captures"], [])
        self.assertEqual(list(self.store.tmp_dir.iterdir()), [])

    def test_oversized_length_rejected_before_reading(self):
        stream = io.BytesIO(b"")
        with self.assertRaises(AppError) as ctx:
            self.store.import_capture_stream(stream, 999 * 1024 * 1024, "dev.cap")
        self.assertEqual(ctx.exception.status, 413)

    def test_analysis_update_and_delete_protection(self):
        content = pcap_bytes()
        record, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ev.cap")
        networks = [{"bssid": "AA:BB:CC:DD:EE:FF", "essid": "Ev", "usable": True}]
        updated = self.store.set_capture_analysis(record["id"], networks, {"ok": True, "message": "1 ağ"})
        self.assertEqual(updated["networks"], networks)
        self.assertEqual(self.store.get_capture(record["id"])["analysis"]["message"], "1 ağ")
        (self.store.capture_work_dir(record["id"]) / "all.hc22000").write_text("x", encoding="utf-8")
        capture_file = self.store.capture_path(record["id"])
        capture_workdir = self.store.capture_work_dir(record["id"])
        job = self.store.add_job({"capture_id": record["id"], "method": "aircrack", "mode": "wordlist"})
        with self.assertRaises(ConflictError):
            self.store.delete_capture(record["id"])
        self.store.update_job(job["id"], status="cancelled")
        self.store.delete_capture(record["id"])
        self.assertFalse(capture_file.exists())
        self.assertFalse(capture_workdir.exists())
        self.assertEqual(len(self.store.snapshot()["captures"]), 0)

    def test_persistence_and_interrupted_recovery(self):
        content = pcap_bytes()
        record, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ev.cap")
        queued = self.store.add_job({"capture_id": record["id"], "method": "aircrack", "mode": "wordlist"})
        done = self.store.add_job({"capture_id": record["id"], "method": "hashcat", "mode": "mask"})
        self.store.update_job(done["id"], status="found", key="gizli parola", progress=100)

        self.store.close()
        reopened = DataStore(Path(self.tmp.name) / "data")
        recovered = reopened.get_job(queued["id"])
        self.assertEqual(recovered["status"], "interrupted")
        self.assertIsNotNone(recovered["finished_at"])
        self.assertIn("yeniden", recovered["error"].lower())
        self.assertEqual(reopened.get_job(done["id"])["key"], "gizli parola")
        self.assertEqual(len(reopened.snapshot()["captures"]), 1)

    def test_corrupt_state_backed_up(self):
        self.store.state_path.write_text("{bozuk json", encoding="utf-8")
        self.store.close()
        reopened = DataStore(Path(self.tmp.name) / "data")
        self.assertIn("okunamadı", reopened.load_warning)
        self.assertEqual(reopened.snapshot()["captures"], [])
        backups = list(reopened.root.glob("state.corrupt-*.json"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), "{bozuk json")


class LibraryStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = DataStore(Path(self.tmp.name) / "data")

    def test_wordlist_upload_dedupe_and_delete(self):
        data = b"password\n12345678\nqwertyui\n"
        record, duplicate = self.store.import_wordlist_stream(io.BytesIO(data), len(data), "kendi.txt")
        self.assertFalse(duplicate)
        self.assertEqual(record["name"], "kendi.txt")
        self.assertEqual(record["size"], len(data))
        self.assertEqual(record["source"], "uploaded")
        path = self.store.wordlist_path(record["id"])
        self.assertEqual(path.read_bytes(), data)

        same, duplicate = self.store.import_wordlist_stream(io.BytesIO(data), len(data), "kopya.txt")
        self.assertTrue(duplicate)
        self.assertEqual(same["id"], record["id"])

        job = self.store.add_job(
            {"capture_id": "c_x", "method": "aircrack", "mode": "wordlist", "wordlist_id": record["id"]}
        )
        with self.assertRaises(ConflictError):
            self.store.delete_wordlist(record["id"])
        self.store.update_job(job["id"], status="cancelled")
        self.store.delete_wordlist(record["id"])
        with self.assertRaises(Exception):
            self.store.wordlist_path(record["id"])
        self.assertFalse(path.exists())

    def test_gzip_wordlist_is_extracted_on_upload(self):
        plain = ("elma\narmut\n" * 1000).encode("utf-8")
        compressed = gzip.compress(plain)
        record, _ = self.store.import_wordlist_stream(io.BytesIO(compressed), len(compressed), "liste.txt.gz")
        self.assertEqual(record["name"], "liste.txt")
        self.assertEqual(record["size"], len(plain))
        self.assertEqual(self.store.wordlist_path(record["id"]).read_bytes(), plain)

    def test_invalid_wordlist_and_gzip(self):
        for data, name in (
            (b"", "bos.txt"),
            (b"abc\x00def", "ikili.txt"),
            (b"not gzip", "bozuk.gz"),
            (b"abc", "script.sh"),
        ):
            with self.assertRaises(ValidationError, msg=name):
                self.store.import_wordlist_stream(io.BytesIO(data), len(data), name)
        self.assertEqual(self.store.snapshot()["wordlists"], [])

    def test_corrupted_gzip_body_returns_validation_error(self):
        good = gzip.compress(b"parola\n12345678\n" * 10)
        corrupted = good[:12] + b"\xff\x00" * 10 + good[-8:]
        with self.assertRaises(ValidationError):
            self.store.import_wordlist_stream(io.BytesIO(corrupted), len(corrupted), "bozuk.txt.gz")
        self.assertEqual(self.store.snapshot()["wordlists"], [])
        self.assertEqual(list(self.store.tmp_dir.iterdir()), [])

    def test_rule_upload_delete_and_protection(self):
        data = b"c\n$\n"
        record, duplicate = self.store.import_rule_stream(io.BytesIO(data), len(data), "basit.rule")
        self.assertFalse(duplicate)
        self.assertEqual(record["name"], "basit.rule")
        self.assertEqual(self.store.rule_path(record["id"]).read_bytes(), data)
        same, duplicate = self.store.import_rule_stream(io.BytesIO(data), len(data), "kopya.rule")
        self.assertTrue(duplicate)
        self.assertEqual(same["id"], record["id"])
        with self.assertRaises(ValidationError):
            self.store.import_rule_stream(io.BytesIO(b"x"), 1, "x.exe")
        self.store.delete_rule(record["id"])
        self.assertEqual(self.store.snapshot()["rules"], [])
        with self.assertRaises(ValidationError):
            self.store.delete_rule("sys-r-123")

    def test_job_delete_removes_log_and_workdir(self):
        job = self.store.add_job({"capture_id": "c_x", "method": "aircrack", "mode": "wordlist"})
        with self.assertRaises(ConflictError):
            self.store.delete_job(job["id"])
        self.store.update_job(job["id"], status="failed", error="test")
        self.store.job_log_path(job["id"]).write_text("log satırı\n", encoding="utf-8")
        workdir = self.store.job_work_dir(job["id"])
        (workdir / "x").write_text("x", encoding="utf-8")
        self.store.delete_job(job["id"])
        self.assertFalse(self.store.job_log_path(job["id"]).exists())
        self.assertFalse(workdir.exists())
        with self.assertRaises(Exception):
            self.store.get_job(job["id"])

    def test_state_json_is_valid_and_has_permissions(self):
        state = json.loads(self.store.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["schema"], 1)
        for key in ("captures", "wordlists", "rules", "jobs"):
            self.assertIn(key, state)
        if __import__("os").name == "posix":
            self.assertEqual(self.store.state_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.store.root.stat().st_mode & 0o777, 0o700)

    @unittest.skipUnless(os.name == "posix", "POSIX flock testi")
    def test_second_datastore_on_same_directory_is_rejected(self):
        with self.assertRaises(AppError) as ctx:
            DataStore(self.store.root)
        self.assertEqual(ctx.exception.code, "data_dir_locked")
        self.store.close()
        reopened = DataStore(self.store.root)
        reopened.close()


if __name__ == "__main__":
    unittest.main()
