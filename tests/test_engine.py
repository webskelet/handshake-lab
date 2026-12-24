from __future__ import annotations

import gzip
import io
import tempfile
import threading
import unittest
from pathlib import Path

from handshake_lab.catalog import SystemCatalog
from handshake_lab.engine import (
    aircrack_command,
    analyze_capture,
    execute_job,
    hashcat_command,
    hashcat_show_command,
    merge_network_sources,
    validate_job_request,
)
from handshake_lab.errors import DependencyError, ValidationError
from handshake_lab.runner import ProcessOutcome
from handshake_lab.storage import DataStore

from tests.helpers import (
    FakeHashcatHandler,
    FakeRunner,
    empty_catalog,
    find_arg,
    hc_capture_bytes,
    hc_line,
    make_toolchain,
    pcap_bytes,
    sample_network,
)


class EngineTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = DataStore(Path(self.tmp.name) / "data")
        self.catalog = empty_catalog()
        self.tools = make_toolchain()
        self.logs: list[str] = []
        self._pcap_counter = 0

    def add_pcap(self, network: dict | None = None) -> dict:
        self._pcap_counter += 1
        content = pcap_bytes() + bytes([self._pcap_counter % 250 + 1])
        capture, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ev.cap")
        network = network or sample_network()
        return self.store.set_capture_analysis(
            capture["id"],
            [network],
            {"ok": True, "message": "1 ağ bulundu.", "at": "2026-12-24T20:00:00Z", "tool": "test"},
        )

    def add_hc22000(self) -> dict:
        content = hc_capture_bytes()
        capture, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ev.hc22000")
        return analyze_capture(self.store, self.catalog, self.tools, capture["id"])

    def add_wordlist(self, name: str = "kendi.txt", data: bytes = b"wrongpass\n12345678\n") -> str:
        record, _ = self.store.import_wordlist_stream(io.BytesIO(data), len(data), name)
        return record["id"]

    def add_rule(self, name: str = "kural.rule", data: bytes = b"c\n$\n") -> str:
        record, _ = self.store.import_rule_stream(io.BytesIO(data), len(data), name)
        return record["id"]

    def create_job(self, payload: dict, tools=None):
        config = validate_job_request(self.store, self.catalog, tools or self.tools, payload)
        return self.store.add_job(config), config

    def base_payload(self, capture: dict, **overrides) -> dict:
        network = capture["networks"][0]
        payload = {
            "capture_id": capture["id"],
            "bssid": network["bssid"],
            "essid": network["essid"],
            "method": "auto",
            "mode": "wordlist",
            "wordlist_id": self.add_wordlist(),
        }
        payload.update(overrides)
        return payload


class AnalysisTests(EngineTestBase):
    def test_hc22000_analysis_local(self):
        capture = self.add_hc22000()
        self.assertEqual(capture["format"], "hc22000")
        self.assertTrue(capture["analysis"]["ok"])
        self.assertEqual(len(capture["networks"]), 1)
        network = capture["networks"][0]
        self.assertEqual(network["essid"], "Ev Ağı")
        self.assertEqual(network["bssid"], "A1:B2:C3:D4:E5:F6")
        self.assertEqual(network["hashes"], 2)
        self.assertTrue(network["usable"])
        self.assertFalse(network["aircrack_usable"])
        self.assertIn("2 kullanılabilir hash", capture["analysis"]["message"])

    def test_pcap_analysis_merges_aircrack_and_converter(self):
        content = pcap_bytes()
        capture, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ev.cap")
        essid = "Ev Wifi"
        row = f"{1:4d}  A1:B2:C3:D4:E5:F6  {essid:<24}  WPA (1 handshake)"

        def handler(command, cwd, on_line, cancel_event, call):
            if command[0].endswith("aircrack-ng"):
                self.assertEqual(call["stdin_text"], "1\n")
                self.assertEqual(command[1:3], ["-w", str(self.store.work_dir / "_analysis_candidate.txt")])
                on_line(row)
                return ProcessOutcome(0)
            if command[0].endswith("hcxpcapngtool"):
                out = Path(find_arg(command, "-o"))
                out.write_text(
                    hc_line(essid=essid, key="a") + "\n" + hc_line(bssid_hex="001122334455", essid="Ikinci", key="d") + "\n",
                    encoding="utf-8",
                )
                return ProcessOutcome(0)
            raise AssertionError(command)

        runner = FakeRunner(handler)
        result = analyze_capture(self.store, self.catalog, self.tools, capture["id"], runner=runner)
        self.assertTrue(result["analysis"]["ok"])
        self.assertEqual(len(result["networks"]), 2)
        merged = next(item for item in result["networks"] if item["bssid"] == "A1:B2:C3:D4:E5:F6")
        self.assertEqual(merged["essid"], essid)
        self.assertEqual(merged["hashes"], 1)
        self.assertEqual(merged["source"], "aircrack-ng+hc22000")
        self.assertTrue(merged["usable"])
        self.assertTrue(merged["aircrack_usable"])
        other = next(item for item in result["networks"] if item["bssid"] == "00:11:22:33:44:55")
        self.assertEqual(other["source"], "hc22000")
        self.assertFalse(other["aircrack_usable"])
        self.assertTrue(other["usable"])
        self.assertTrue((self.store.capture_work_dir(capture["id"]) / "all.hc22000").is_file())
        self.assertEqual(len(runner.calls), 2)

    def test_pcap_analysis_without_aircrack_uses_converter(self):
        content = pcap_bytes()
        capture, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ev.cap")
        tools = make_toolchain(aircrack=False)

        def handler(command, cwd, on_line, cancel_event, call):
            out = Path(find_arg(command, "-o"))
            out.write_text(hc_line(essid="Sadece Hcx"), encoding="utf-8")
            return ProcessOutcome(0)

        result = analyze_capture(self.store, self.catalog, tools, capture["id"], runner=FakeRunner(handler))
        self.assertTrue(result["analysis"]["ok"])
        self.assertEqual(len(result["networks"]), 1)
        self.assertEqual(result["networks"][0]["essid"], "Sadece Hcx")
        self.assertFalse(result["networks"][0]["aircrack_usable"])
        config = validate_job_request(
            self.store,
            self.catalog,
            tools,
            {
                "capture_id": capture["id"],
                "bssid": "A1:B2:C3:D4:E5:F6",
                "essid": "Sadece Hcx",
                "method": "auto",
                "mode": "wordlist",
                "wordlist_id": self.add_wordlist(),
            },
        )
        self.assertEqual(config["method"], "hashcat")

    def test_converter_failure_keeps_aircrack_result(self):
        content = pcap_bytes()
        capture, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ev.cap")
        row = f"{1:4d}  A1:B2:C3:D4:E5:F6  {'Ev':<24}  WPA (1 handshake)"

        def handler(command, cwd, on_line, cancel_event, call):
            if command[0].endswith("aircrack-ng"):
                on_line(row)
                return ProcessOutcome(0)
            return ProcessOutcome(0)  # hcxpcapngtool çıktı dosyası üretmez

        result = analyze_capture(self.store, self.catalog, self.tools, capture["id"], runner=FakeRunner(handler))
        self.assertTrue(result["analysis"]["ok"])
        self.assertEqual(len(result["networks"]), 1)
        self.assertEqual(result["networks"][0]["source"], "aircrack-ng")
        self.assertTrue(result["networks"][0]["usable"])
        self.assertFalse((self.store.capture_work_dir(capture["id"]) / "all.hc22000").exists())
        self.assertIn("dönüştürülemedi", result["analysis"]["message"])

    def test_analysis_without_any_tool_reports_dependency(self):
        content = pcap_bytes()
        capture, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ev.cap")
        tools = make_toolchain(aircrack=False, hashcat=False, hcx=False)
        result = analyze_capture(self.store, self.catalog, tools, capture["id"], runner=FakeRunner())
        self.assertFalse(result["analysis"]["ok"])
        self.assertEqual(result["networks"], [])
        self.assertIn("aircrack-ng ya da hcxpcapngtool", result["analysis"]["message"])

    def test_merge_multiple_essids_on_same_bssid_prefers_converter_groups(self):
        air = [
            {"bssid": "AA:BB:CC:DD:EE:FF", "essid": "Bir", "usable": True, "aircrack_usable": True, "handshake": 1, "pmkid": False},
        ]
        hc = [
            {"bssid": "AA:BB:CC:DD:EE:FF", "essid": "Bir", "pmkid": False, "handshake": 1, "hashes": 2, "usable": True, "aircrack_usable": False, "detail": "x"},
            {"bssid": "AA:BB:CC:DD:EE:FF", "essid": "Iki", "pmkid": True, "handshake": 0, "hashes": 1, "usable": True, "aircrack_usable": False, "detail": "y"},
        ]
        merged = merge_network_sources(air, hc)
        self.assertEqual({item["essid"] for item in merged}, {"Bir", "Iki"})
        self.assertTrue(all(item["aircrack_usable"] is False for item in merged))


class ValidationAndCommandTests(EngineTestBase):
    def test_commands_are_argument_arrays(self):
        tools = make_toolchain()
        cap_path = Path("/tmp/ev.cap")
        list_path = Path("/tmp/list.txt")
        command = aircrack_command(tools, cap_path, list_path, "a1:b2:c3:d4:e5:f6")
        self.assertEqual(
            command,
            ["/usr/bin/aircrack-ng", "-a", "2", "-b", "A1:B2:C3:D4:E5:F6", "-w", str(list_path), str(cap_path)],
        )
        hp = Path("/tmp/t.hc22000")
        pot = Path("/tmp/pot")
        wp = Path("/tmp/w.txt")
        rp = Path("/tmp/r.rule")
        word_cmd = hashcat_command(
            tools, hp, pot, "j_1", mode="wordlist", wordlist_path=wp, rule_path=rp
        )
        self.assertIn("22000", word_cmd)
        self.assertEqual(word_cmd[word_cmd.index("-a") + 1], "0")
        self.assertEqual(word_cmd[word_cmd.index("-r") + 1], str(rp))
        self.assertEqual(word_cmd[-2:], [str(hp), str(wp)])
        mask_cmd = hashcat_command(tools, hp, pot, "j_2", mode="mask", mask="?d?d?d?d")
        self.assertEqual(mask_cmd[mask_cmd.index("-a") + 1], "3")
        self.assertEqual(mask_cmd[-2:], [str(hp), "?d?d?d?d"])
        self.assertNotIn("-r", mask_cmd)
        out_path = Path("/tmp/hashcat.out")
        leaked = hashcat_command(tools, hp, pot, "j_3", mode="wordlist", wordlist_path=wp, outfile_path=out_path)
        self.assertEqual(leaked[leaked.index("--outfile") + 1], str(out_path))
        show = hashcat_show_command(tools, hp, pot)
        self.assertEqual(show[show.index("-m") + 1], "22000")
        self.assertIn("--show", show)
        self.assertEqual(show[show.index("--outfile-format") + 1], "1,2")
        self.assertEqual(show[-1], str(hp))

    def test_validation_errors(self):
        # Analiz edilmemiş yakalama
        content = pcap_bytes()
        raw, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "ham.cap")
        with self.assertRaises(ValidationError) as ctx:
            validate_job_request(self.store, self.catalog, self.tools, {"capture_id": raw["id"], "bssid": "AA:BB:CC:DD:EE:FF"})
        self.assertEqual(ctx.exception.code, "analysis_required")

        pcap = self.add_pcap()
        # Kullanılamayan ağ
        bad_cap = self.add_pcap(sample_network(usable=False, aircrack_usable=False, handshake=0, pmkid=False, hashes=0, essid="Bos"))
        with self.assertRaises(ValidationError) as ctx:
            self.create_job(self.base_payload(bad_cap))
        self.assertEqual(ctx.exception.code, "no_usable_handshake")

        # Geçersiz BSSID ve ESSID
        with self.assertRaises(ValidationError):
            self.create_job(self.base_payload(pcap, bssid="AA:BB"))
        with self.assertRaises(ValidationError):
            self.create_job(self.base_payload(pcap, essid="Baska Ag"))

        # Maske yalnızca Hashcat
        with self.assertRaises(ValidationError):
            self.create_job(self.base_payload(pcap, method="aircrack", mode="mask", mask="?d?d?d?d"))
        with self.assertRaises(ValidationError):
            self.create_job(self.base_payload(pcap, method="hashcat", mode="mask", mask="?x"))

        # Kural yalnızca Hashcat kelime listesi
        rule_id = self.add_rule()
        with self.assertRaises(ValidationError):
            self.create_job(self.base_payload(pcap, rule_id=rule_id))
        with self.assertRaises(ValidationError):
            self.create_job(self.base_payload(pcap, method="hashcat", mode="mask", mask="?d?d?d?d", rule_id=rule_id))

        # 22000 yalnızca Hashcat
        hc = self.add_hc22000()
        with self.assertRaises(ValidationError):
            self.create_job(self.base_payload(hc, method="aircrack"))
        # 22000 + hashcat, hcxpcapngtool olmadan çalışır
        tools_no_hcx = make_toolchain(hcx=False)
        config = validate_job_request(
            self.store, self.catalog, tools_no_hcx, self.base_payload(hc, method="hashcat")
        )
        self.assertEqual(config["method"], "hashcat")
        # CAP + hashcat, hcxpcapngtool olmadan çalışmaz
        with self.assertRaises(DependencyError):
            self.create_job(self.base_payload(pcap, method="hashcat"), tools=tools_no_hcx)

    def test_missing_tools_for_auto(self):
        pcap = self.add_pcap()
        payload = self.base_payload(pcap)
        with self.assertRaises(DependencyError):
            self.create_job(payload, tools=make_toolchain(aircrack=False, hashcat=False, hcx=False))
        # Aircrack yok ama hashcat + hcx varsa otomatik Hashcat'e düşer.
        config = validate_job_request(
            self.store, self.catalog, make_toolchain(aircrack=False), payload
        )
        self.assertEqual(config["method"], "hashcat")

    def test_auto_selects_hashcat_when_aircrack_cannot_use_target(self):
        pcap = self.add_pcap(sample_network(aircrack_usable=False, usable=True, hashes=1, handshake=0, pmkid=False))
        config = validate_job_request(self.store, self.catalog, self.tools, self.base_payload(pcap))
        self.assertEqual(config["method"], "hashcat")
        with self.assertRaises(ValidationError):
            validate_job_request(
                self.store, self.catalog, self.tools, self.base_payload(pcap, method="aircrack")
            )

    def test_mask_config_records_keyspace_and_auto_hc22000(self):
        hc = self.add_hc22000()
        config = validate_job_request(
            self.store,
            self.catalog,
            self.tools,
            {"capture_id": hc["id"], "bssid": "A1:B2:C3:D4:E5:F6", "essid": "Ev Ağı", "method": "auto", "mode": "mask", "mask": "?d?d?d?d"},
        )
        self.assertEqual(config["method"], "hashcat")
        self.assertEqual(config["keyspace"], 10000)
        self.assertIsNone(config["wordlist_id"])
        self.assertEqual(config["essid_hex"], "Ev Ağı".encode("utf-8").hex())

    def test_empty_essid_hex_is_not_replaced_with_placeholder(self):
        content = hc_capture_bytes(essid="")
        capture, _ = self.store.import_capture_stream(io.BytesIO(content), len(content), "gizli.hc22000")
        capture = analyze_capture(self.store, self.catalog, self.tools, capture["id"])
        network = capture["networks"][0]
        self.assertEqual(network["essid"], "(gizli ağ)")
        self.assertEqual(network["essid_hex"], "")
        payload = self.base_payload(
            capture,
            method="hashcat",
            essid=network["essid"],
            wordlist_id=self.add_wordlist(),
        )
        config = validate_job_request(self.store, self.catalog, self.tools, payload)
        self.assertEqual(config["essid_hex"], "")
        job = self.store.add_job(config)
        hashcat = FakeHashcatHandler("bosessid")
        result = execute_job(self.store, self.catalog, self.tools, job["id"], FakeRunner(hashcat))
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["key"], "bosessid")
        self.assertEqual(hashcat.cracking_calls, 1)
        self.assertEqual(hashcat.show_calls, 1)


class ExecuteJobTests(EngineTestBase):
    def test_aircrack_found_exhausted_and_error(self):
        pcap = self.add_pcap()
        wid = self.add_wordlist()
        payload = self.base_payload(pcap, wordlist_id=wid, method="auto")

        def found_handler(command, cwd, on_line, cancel_event, call):
            self.assertEqual(command[0], "/usr/bin/aircrack-ng")
            self.assertEqual(command[command.index("-a") + 1], "2")
            self.assertEqual(command[command.index("-b") + 1], "A1:B2:C3:D4:E5:F6")
            self.assertEqual(command[command.index("-w") + 1], str(self.store.wordlist_path(wid)))
            self.assertIn("-l", command)
            self.assertNotIn("--shell", command)
            on_line("[00:00:00] 0/3 keys tested (0.00 k/s)")
            on_line("[00:00:01] 2/3 keys tested (1.00 k/s)")
            on_line("Current passphrase: evimin sifresi ] 1")
            on_line("Master Key     : AA BB CC DD EE FF 00 11 22 33 44 55 66 77 88 99")
            on_line("\x1b[2K  KEY FOUND! [ evimin sifresi ] 1 ]")
            return ProcessOutcome(0)

        job, config = self.create_job(payload)
        logs: list[str] = []
        result = execute_job(self.store, self.catalog, self.tools, job["id"], FakeRunner(found_handler), log_cb=logs.append)
        self.assertEqual(config["method"], "aircrack")
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["key"], "evimin sifresi ] 1")
        self.assertEqual(result["progress"], 100)
        self.assertEqual((result["tested"], result["total"]), (2, 3))
        self.assertEqual(result["speed"], "1.00 k/s")
        self.assertEqual(result["exit_code"], 0)
        self.assertNotIn("evimin sifresi", "\n".join(logs))
        self.assertTrue(any("Parola bulundu" in line for line in logs))

        def exhausted_handler(command, cwd, on_line, cancel_event, call):
            on_line("[00:00:00] 1/3 keys tested (1.00 k/s)")
            on_line("[00:00:02] 3/3 keys tested (1.00 k/s)")
            on_line("KEY NOT FOUND")
            return ProcessOutcome(1)

        job2, _ = self.create_job(payload)
        result2 = execute_job(self.store, self.catalog, self.tools, job2["id"], FakeRunner(exhausted_handler))
        self.assertEqual(result2["status"], "exhausted")
        self.assertIsNone(result2["error"])
        self.assertEqual(result2["progress"], 100)

        def error_handler(command, cwd, on_line, cancel_event, call):
            on_line("No valid WPA handshakes found.")
            return ProcessOutcome(0)

        job3, _ = self.create_job(payload)
        result3 = execute_job(self.store, self.catalog, self.tools, job3["id"], FakeRunner(error_handler))
        self.assertEqual(result3["status"], "failed")
        self.assertIn("tam WPA/WPA2 el sıkışması", result3["error"])

    def test_aircrack_uses_private_key_file_when_present(self):
        pcap = self.add_pcap()
        payload = self.base_payload(pcap)
        job, _ = self.create_job(payload)
        logs: list[str] = []
        expected_key = "dosyadan gelen ] parola "

        def handler(command, cwd, on_line, cancel_event, call):
            key_path = Path(find_arg(command, "-l"))
            key_path.write_text(expected_key, encoding="utf-8")
            on_line("Current passphrase: dosyadan gelen ] parola")
            on_line("KEY FOUND! [ dosyadan gelen ] parola ]")
            return ProcessOutcome(0)

        result = execute_job(
            self.store, self.catalog, self.tools, job["id"], FakeRunner(handler), log_cb=logs.append
        )
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["key"], expected_key)
        self.assertNotIn("dosyadan gelen", "\n".join(logs))
        self.assertFalse((self.store.job_work_dir(job["id"]) / "recovered.txt").exists())

    def test_aircrack_missing_target_error(self):
        pcap = self.add_pcap()
        payload = self.base_payload(pcap)
        job, _ = self.create_job(payload)

        def handler(command, cwd, on_line, cancel_event, call):
            on_line("No matching network found - check your -b flag.")
            return ProcessOutcome(0)

        result = execute_job(self.store, self.catalog, self.tools, job["id"], FakeRunner(handler))
        self.assertEqual(result["status"], "failed")
        self.assertIn("BSSID", result["error"])

    def test_hashcat_found_via_show_and_stdout_suppressed(self):
        capture = self.add_hc22000()
        wid = self.add_wordlist()
        payload = self.base_payload(capture, method="auto", wordlist_id=wid)
        logs: list[str] = []
        seen: dict = {"show": []}
        expected_key = "gizli:parola"
        state = {"cracked": False}

        def handler(command, cwd, on_line, cancel_event, call):
            if "--show" in command:
                seen["show"].append(command)
                self.assertEqual(command[command.index("--outfile-format") + 1], "1,2")
                if state["cracked"]:
                    for line in Path(command[-1]).read_text(encoding="utf-8").strip().splitlines():
                        on_line(f"{line}:{expected_key}")
                return ProcessOutcome(0)
            seen["command"] = command
            self.assertEqual(command[0], "/usr/bin/hashcat")
            self.assertEqual(command[command.index("-m") + 1], "22000")
            self.assertEqual(command[command.index("-a") + 1], "0")
            hash_file = Path(command[-2])
            self.assertEqual(Path(command[-1]), self.store.wordlist_path(wid))
            outfile = Path(find_arg(command, "--outfile"))
            self.assertEqual(outfile.parent, cwd)
            lines = hash_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 2)
            on_line("* Device #1: Fake GPU")
            on_line("Status...........: Running")
            on_line("Progress.........: 1/3 (33.33%)")
            on_line("Speed.#1.........: 123 H/s")
            # Gerçek Hashcat stdout'a cracked satırı yazabilir; uygulama bunu günlüğe almamalı.
            on_line(lines[0] + ":" + expected_key)
            on_line(("ab" * 32) + "*" + capture["networks"][0]["essid_hex"] + ":" + expected_key)
            state["cracked"] = True
            on_line("Status...........: Cracked")
            return ProcessOutcome(0)

        job, config = self.create_job(payload)
        self.assertEqual(config["method"], "hashcat")
        result = execute_job(
            self.store, self.catalog, self.tools, job["id"], FakeRunner(handler), log_cb=logs.append
        )
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["key"], expected_key)
        self.assertEqual(result["progress"], 100)
        self.assertEqual(result["speed"], "123 H/s")
        self.assertEqual(result["exit_code"], 0)
        self.assertIn("Fake GPU", "\n".join(logs))
        self.assertNotIn("gizli:parola", "\n".join(logs))
        self.assertNotIn("WPA*", "\n".join(logs))
        self.assertEqual(len(seen["show"]), 1)
        self.assertIn("--session", seen["command"])
        self.assertIn("--status-timer=2", seen["command"])
        self.assertFalse((self.store.job_work_dir(job["id"]) / "hashcat.out").exists())

    def test_hashcat_mask_exhausted(self):
        capture = self.add_hc22000()
        payload = {
            "capture_id": capture["id"],
            "bssid": "A1:B2:C3:D4:E5:F6",
            "essid": "Ev Ağı",
            "method": "hashcat",
            "mode": "mask",
            "mask": "?d?d?d?d",
        }
        command_seen: dict = {}

        def handler(command, cwd, on_line, cancel_event, call):
            if "--show" in command:
                return ProcessOutcome(0)
            command_seen["command"] = command
            on_line("Status...........: Running")
            on_line("Progress.........: 50/100 (50.00%)")
            on_line("Speed.#1.........: 500 H/s")
            on_line("Status...........: Exhausted")
            return ProcessOutcome(1)

        job, config = self.create_job(payload)
        self.assertEqual(config["keyspace"], 10000)
        logs: list[str] = []
        result = execute_job(self.store, self.catalog, self.tools, job["id"], FakeRunner(handler), log_cb=logs.append)
        self.assertEqual(command_seen["command"][-1], "?d?d?d?d")
        self.assertEqual(command_seen["command"][command_seen["command"].index("-a") + 1], "3")
        self.assertEqual(result["status"], "exhausted")
        self.assertEqual(result["progress"], 100)
        self.assertIsNone(result["error"])
        self.assertIn("Maske alanı tükendi", result["message"])
        self.assertEqual(result["exit_code"], 1)

    def test_hashcat_precached_potfile_skips_runner(self):
        capture = self.add_hc22000()
        payload = self.base_payload(capture)
        config = validate_job_request(self.store, self.catalog, self.tools, payload)
        job = self.store.add_job(config)
        # Hashcat 22000 potfile satırı ham WPA satırı değil <PMK>*<ESSID_HEX>:<parola> biçimindedir.
        essid_hex = capture["networks"][0]["essid_hex"]
        self.store.potfile_path.write_text(
            ("ab" * 32) + "*" + essid_hex + ":potbuldu\n", encoding="utf-8"
        )
        hashcat = FakeHashcatHandler(key="potbuldu")
        hashcat.keys[str(self.store.potfile_path)] = "potbuldu"
        result = execute_job(self.store, self.catalog, self.tools, job["id"], FakeRunner(hashcat))
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["key"], "potbuldu")
        self.assertIsNone(result["exit_code"])
        self.assertEqual(hashcat.cracking_calls, 0)
        self.assertEqual(hashcat.show_calls, 1)

    def test_hashcat_pcap_conversion_then_found(self):
        capture = self.add_pcap()
        wid = self.add_wordlist()
        payload = self.base_payload(capture, method="hashcat", wordlist_id=wid)
        calls: list[str] = []
        state = {"cracked": False}

        def handler(command, cwd, on_line, cancel_event, call):
            if command[0].endswith("hcxpcapngtool"):
                calls.append("hcx")
                out = Path(find_arg(command, "-o"))
                out.write_text(
                    hc_line(kind="01", essid="Ev Ağı", key="c") + "\n" + hc_line(kind="02", essid="Ev Ağı", key="a") + "\n",
                    encoding="utf-8",
                )
                on_line("summary capture file")
                return ProcessOutcome(0)
            if "--show" in command:
                calls.append("hashcat-show")
                if state["cracked"]:
                    for line in Path(command[-1]).read_text(encoding="utf-8").strip().splitlines():
                        on_line(line + ":dönüşümden")
                return ProcessOutcome(0)
            calls.append("hashcat-crack")
            self.assertEqual(calls, ["hcx", "hashcat-crack"])
            hash_file = Path(command[-2])
            lines = hash_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 2)
            state["cracked"] = True
            on_line("Status...........: Cracked")
            return ProcessOutcome(0)

        job, config = self.create_job(payload)
        self.assertEqual(config["method"], "hashcat")
        result = execute_job(self.store, self.catalog, self.tools, job["id"], FakeRunner(handler))
        self.assertEqual(calls, ["hcx", "hashcat-crack", "hashcat-show"])
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["key"], "dönüşümden")

    def test_hashcat_device_error_message_has_actionable_hint(self):
        capture = self.add_hc22000()
        payload = self.base_payload(capture)
        job, _ = self.create_job(payload)

        def handler(command, cwd, on_line, cancel_event, call):
            if "--show" in command:
                return ProcessOutcome(0)
            on_line("No devices found/left")
            return ProcessOutcome(255)

        result = execute_job(self.store, self.catalog, self.tools, job["id"], FakeRunner(handler))
        self.assertEqual(result["status"], "failed")
        self.assertIn("OpenCL/CUDA", result["error"])
        self.assertIn("aircrack-ng", result["error"])

    def test_cancel_before_start(self):
        capture = self.add_hc22000()
        job, _ = self.create_job(self.base_payload(capture))
        event = threading.Event()
        event.set()
        runner = FakeRunner(lambda *args: (_ for _ in ()).throw(AssertionError("çalıştırılmamalı")))
        result = execute_job(self.store, self.catalog, self.tools, job["id"], runner, cancel_event=event)
        self.assertEqual(result["status"], "cancelled")
        self.assertEqual(len(runner.calls), 0)

    def test_cancel_during_run(self):
        capture = self.add_hc22000()
        job, _ = self.create_job(self.base_payload(capture))
        event = threading.Event()

        def handler(command, cwd, on_line, cancel_event, call):
            on_line("Status...........: Running")
            cancel_event.set()
            return ProcessOutcome(None, cancelled=True)

        result = execute_job(
            self.store, self.catalog, self.tools, job["id"], FakeRunner(handler), cancel_event=event
        )
        self.assertEqual(result["status"], "cancelled")
        self.assertIsNone(result["error"])

    def test_unexpected_runner_exception_becomes_failed_job(self):
        capture = self.add_hc22000()
        job, _ = self.create_job(self.base_payload(capture))

        def handler(*args, **kwargs):
            raise RuntimeError("boom")

        result = execute_job(self.store, self.catalog, self.tools, job["id"], FakeRunner(handler))
        self.assertEqual(result["status"], "failed")
        self.assertIn("Beklenmeyen", result["error"])

    def test_system_gzip_wordlist_is_unpacked_for_job(self):
        sysdir = Path(self.tmp.name) / "syswordlists"
        sysdir.mkdir()
        plain = b"yanlis\nsinavparolasi\n"
        (sysdir / "rockyou.txt.gz").write_bytes(gzip.compress(plain))
        catalog = SystemCatalog(wordlist_dirs=[sysdir], rule_dirs=[])
        entry = catalog.public_wordlists()[0]
        self.assertTrue(entry["compressed"])
        pcap = self.add_pcap()
        payload = {
            "capture_id": pcap["id"],
            "bssid": "A1:B2:C3:D4:E5:F6",
            "essid": "Ev Ağı",
            "method": "auto",
            "mode": "wordlist",
            "wordlist_id": entry["id"],
        }
        config = validate_job_request(self.store, catalog, self.tools, payload)
        self.assertEqual(config["wordlist_label"], "rockyou.txt.gz")
        job = self.store.add_job(config)

        def handler(command, cwd, on_line, cancel_event, call):
            wordlist_path = Path(command[command.index("-w") + 1])
            self.assertNotEqual(wordlist_path.suffix, ".gz")
            self.assertEqual(wordlist_path.read_bytes(), plain)
            self.assertEqual(wordlist_path.parent, self.store.system_wordlists_dir.resolve())
            on_line("[00:00:00] 1/2 keys tested (1.00 k/s)")
            on_line("KEY FOUND! [ sinavparolasi ]")
            return ProcessOutcome(0)

        result = execute_job(self.store, catalog, self.tools, job["id"], FakeRunner(handler))
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["key"], "sinavparolasi")


if __name__ == "__main__":
    unittest.main()
