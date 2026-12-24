from __future__ import annotations

import unittest

from handshake_lab.parsers import (
    AircrackOutputParser,
    HashcatOutputParser,
    TerminalLineBuffer,
    filter_hashes,
    parse_aircrack_networks,
    parse_hc22000,
    parse_hashcat_show_output,
)
from handshake_lab.utils import estimate_mask_keyspace, normalize_bssid, validate_mask
from handshake_lab.errors import ValidationError

from tests.helpers import hc_capture_bytes, hc_line


class AircrackListingParserTests(unittest.TestCase):
    def test_parses_mixed_network_table(self):
        lines = [
            "Opening ev.cap",
            "Read 12 packets.",
            "",
            "   #  BSSID              ESSID                     Encryption",
            "",
            f"{1:4d}  AA:BB:CC:DD:EE:FF  {'Ev Wifi':<24}  WPA (1 handshake)",
            f"{2:4d}  00:11:22:33:44:55  {'Cok  Bosluklu Ag':<24}  EAPOL+WPA (1 handshake, with PMKID)",
            f"{3:4d}  10:20:30:40:50:60  {'????':<24}  WPA (0 handshake)",
            f"{4:4d}  66:77:88:99:AA:BB  {'Acik':<24}  None (0.0.0.0)",
            f"{5:4d}  12:34:56:78:9A:BC  {'Eski':<24}  WEP (12 IVs)",
            f"{6:4d}  DE:AD:BE:EF:00:01  {'PMKID-only':<24}  WPA (0 handshake, with PMKID)",
            f"{7:4d}  DE:AD:BE:EF:00:02  {'Verisiz':<24}  No data - WEP or WPA",
        ]
        networks = parse_aircrack_networks(lines)
        self.assertEqual(len(networks), 7)
        first = networks[0]
        self.assertEqual(first["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(first["essid"], "Ev Wifi")
        self.assertEqual(first["handshake"], 1)
        self.assertTrue(first["usable"])
        self.assertTrue(first["aircrack_usable"])
        second = networks[1]
        self.assertEqual(second["essid"], "Cok  Bosluklu Ag")
        self.assertTrue(second["pmkid"])
        self.assertEqual(second["handshake"], 1)
        self.assertEqual(second["source"], "aircrack-ng")
        self.assertFalse(networks[2]["usable"])
        self.assertEqual(networks[3]["encryption"], "None")
        self.assertFalse(networks[3]["usable"])
        self.assertEqual(networks[4]["encryption"], "WEP")
        self.assertEqual(networks[4]["detail"], "12 IVs")
        self.assertFalse(networks[4]["usable"])
        self.assertTrue(networks[5]["usable"])
        self.assertTrue(networks[5]["pmkid"])
        self.assertEqual(networks[6]["encryption"], "No data - WEP or WPA")
        self.assertFalse(networks[6]["usable"])

    def test_handles_ansi_and_deduplicates(self):
        row = f"{1:4d}  AA:BB:CC:DD:EE:FF  {'Ev':<24}  WPA (1 handshake)"
        networks = parse_aircrack_networks("\x1b[32m" + row + "\x1b[0m\r\n" + row)
        self.assertEqual(len(networks), 1)

    def test_long_essid(self):
        essid = "Bu cok uzun bir ag adi ve bosluklar iceriyor"
        row = f"{1:4d}  AA:BB:CC:DD:EE:FF  {essid}  WPA (1 handshake)"
        networks = parse_aircrack_networks(row)
        self.assertEqual(networks[0]["essid"], essid)


class Hc22000ParserTests(unittest.TestCase):
    def test_groups_and_decodes_utf8_essid(self):
        content = hc_capture_bytes().decode("utf-8")
        extra = hc_line(kind="02", bssid_hex="001122334455", essid="Ikinci", key="e")
        parsed = parse_hc22000(content + "\nbozuk satir\n" + extra + "\n")
        self.assertEqual(len(parsed["hashes"]), 3)
        self.assertEqual(parsed["invalid"], 0)  # WPA* ile başlamayan satırlar yorum/boş sayılır
        self.assertEqual(len(parsed["networks"]), 2)
        first = next(n for n in parsed["networks"] if n["bssid"] == "A1:B2:C3:D4:E5:F6")
        self.assertEqual(first["essid"], "Ev Ağı")
        self.assertEqual(first["hashes"], 2)
        self.assertTrue(first["pmkid"])
        self.assertTrue(first["usable"])
        self.assertFalse(first["aircrack_usable"])
        self.assertEqual(first["source"], "hc22000")

    def test_invalid_wpa_lines_counted(self):
        bad = "WPA*02*short*a1b2c3d4e5f6*001122334455*4576*00*00*0"
        parsed = parse_hc22000(hc_line() + "\n" + bad)
        self.assertEqual(len(parsed["hashes"]), 1)
        self.assertEqual(parsed["invalid"], 1)

    def test_malformed_nonce_eapol_and_message_pair_rejected(self):
        good = hc_line()
        parts = good.split("*")
        bad_nonce = "*".join(parts[:6] + ["junk"] + parts[7:])
        bad_eapol = "*".join(parts[:7] + ["zz", parts[8]])
        bad_mp = "*".join(parts[:8] + ["0"])
        bad_pmkid = good.replace("WPA*02*", "WPA*01*", 1)
        for bad in (bad_nonce, bad_eapol, bad_mp, bad_pmkid):
            parsed = parse_hc22000(bad)
            self.assertEqual(parsed["hashes"], [], bad)
            self.assertEqual(parsed["invalid"], 1, bad)

    def test_empty_essid_hex_is_preserved(self):
        line = hc_line(essid="")
        parsed = parse_hc22000(line)
        self.assertEqual(len(parsed["hashes"]), 1)
        self.assertEqual(parsed["hashes"][0]["essid_hex"], "")
        self.assertEqual(parsed["networks"][0]["essid_hex"], "")
        self.assertTrue(parsed["networks"][0]["usable"])

    def test_filter_hashes_by_bssid_and_essid(self):
        parsed = parse_hc22000(hc_capture_bytes().decode() + "\n" + hc_line(essid="Baska", bssid_hex="a1b2c3d4e5f6"))
        matches = filter_hashes(parsed["hashes"], bssid_hex="a1b2c3d4e5f6", essid_hex="Ev Ağı".encode().hex())
        self.assertEqual(len(matches), 2)
        matches2 = filter_hashes(parsed["hashes"], bssid_hex="00:11:22:33:44:55")
        self.assertEqual(len(matches2), 0)


class TerminalLineBufferTests(unittest.TestCase):
    def test_splits_cr_lf_and_handles_split_ansi_and_utf8(self):
        buffer = TerminalLineBuffer()
        self.assertEqual(buffer.feed(b"abc\x1b[3"), [])
        self.assertEqual(buffer.feed(b"1mdef\r\nA\xc4"), ["abcdef"])
        self.assertEqual(buffer.feed(b"\x9f\n"), ["Ağ"])

    def test_backspace_and_osc(self):
        buffer = TerminalLineBuffer()
        lines = buffer.feed(b"paro\x08ola\x1b]0;baslik\x07\x1b[2K\n")
        self.assertEqual(lines, ["parola"])
        self.assertEqual(buffer.feed(b"kalan"), [])
        self.assertEqual(buffer.flush(), ["kalan"])


class AircrackOutputParserTests(unittest.TestCase):
    def test_progress_key_and_spaces(self):
        parser = AircrackOutputParser()
        self.assertIsNone(parser.feed("  [00:00:01] 12/100 keys tested (1.25 k/s)"))
        self.assertEqual(parser.tested, 12)
        self.assertEqual(parser.total, 100)
        self.assertEqual(parser.speed, "1.25 k/s")
        self.assertIsNone(parser.feed("\x1b[2K  KEY FOUND! [ evimin sifresi ]"))
        self.assertEqual(parser.key, "evimin sifresi")

    def test_key_with_brackets_and_trailing_space(self):
        parser = AircrackOutputParser()
        parser.feed("KEY FOUND! [ abc ]  ]")
        self.assertEqual(parser.key, "abc ] ")

    def test_empty_passphrase_is_preserved(self):
        parser = AircrackOutputParser()
        parser.feed("KEY FOUND! [  ]")
        self.assertEqual(parser.key, "")

    def test_issue_detection_and_exhaustion(self):
        parser = AircrackOutputParser()
        msg = parser.feed("No valid WPA handshakes found.")
        self.assertEqual(msg, "No valid WPA handshakes found.")
        self.assertEqual(parser.error_code, "no_handshake")
        other = AircrackOutputParser()
        other.feed("Failed. Passphrase not in dictionary")
        self.assertTrue(other.exhausted)
        self.assertIsNone(other.error_code)
        modern = AircrackOutputParser()
        self.assertEqual(modern.feed("KEY NOT FOUND"), "KEY NOT FOUND")
        self.assertTrue(modern.exhausted)

    def test_state_screen_never_leaks_key_material(self):
        parser = AircrackOutputParser()
        for line in (
            "Current passphrase: gizliParola",
            "Current passphrase: sahte KEY FOUND! [ yanlis ]",
            "Master Key     : AA BB CC DD EE FF 00 11 22 33 44 55 66 77 88 99",
            "Transient Key  : AA BB CC DD EE FF 00 11 22 33 44 55 66 77 88 99",
            "EAPOL HMAC     : 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF",
            "AA BB CC DD EE FF 00 11 22 33 44 55 66 77 88 99",
        ):
            self.assertIsNone(parser.feed(line), line)
        self.assertIsNone(parser.key)
        self.assertIsNone(parser.feed("KEY FOUND! [ dogruParola ]"))
        self.assertEqual(parser.key, "dogruParola")

    def test_composite_progress_line(self):
        parser = AircrackOutputParser()
        parser.feed("Aircrack-ng 1.7 [00:00:03] 20/50 keys tested (12.00 k/s) Time left: 2 seconds")
        self.assertEqual((parser.tested, parser.total), (20, 50))

    def test_issue_detection_for_no_network(self):
        parser = AircrackOutputParser()
        parser.feed("No matching network found - check your -b flag.")
        self.assertEqual(parser.error_code, "no_matching")


class HashcatOutputParserTests(unittest.TestCase):
    def test_status_progress_speed_and_error(self):
        parser = HashcatOutputParser()
        self.assertIsNone(parser.feed("Status...........: Running"))
        self.assertEqual(parser.status, "running")
        self.assertIsNone(parser.feed("Progress.........: 30/100 (30.00%)"))
        self.assertEqual((parser.tested, parser.total, parser.percent), (30, 100, 30.0))
        self.assertIsNone(parser.feed("Speed.#1.........:   123.4 kH/s (1.00ms)"))
        self.assertEqual(parser.speed, "123.4 kH/s (1.00ms)")
        self.assertIsNone(parser.feed("Status...........: Exhausted"))
        self.assertEqual(parser.status, "exhausted")
        log_line = parser.feed("No devices found/left")
        self.assertEqual(log_line, "No devices found/left")
        self.assertIn("No devices found/left", parser.error_lines)
        parser.feed("Status...........: Cracked")
        self.assertEqual(parser.status, "cracked")

    def test_cracked_lines_and_candidate_stats_are_not_logged(self):
        parser = HashcatOutputParser()
        good = hc_line()
        for line in (
            good + ":gizliParola",
            ("ab" * 32) + "*45762041c49fc4b1:gizliParola",
            "Candidates.#1....: 1234/5678",
            "Bitmaps: 16 bits, 65536 entries, 0x0000ffff",
        ):
            self.assertIsNone(parser.feed(line), line)
        self.assertEqual(parser.error_lines, [])

    def test_status_fields_are_hidden_from_log(self):
        parser = HashcatOutputParser()
        for line in (
            "Recovered........: 0/1 (0.00%) Digests",
            "Restore.Point....: 0/1000 (0.00%)",
            "Guess.Mask.......: ?d?d?d?d [4]",
            "Time.Estimated...: Thu Dec 24 23:59:59 2026 (1 hour)",
            "Hardware.Mon.#1..: Temp: 52c Fan: 30% Util: 80%",
        ):
            self.assertIsNone(parser.feed(line))
        self.assertNotIn("Fake GPU", parser.error_lines)
        self.assertEqual(parser.feed("* Device #1: Fake GPU"), "* Device #1: Fake GPU")

    def test_no_hashes_loaded_is_remembered(self):
        parser = HashcatOutputParser()
        parser.feed("No hashes loaded.")
        self.assertTrue(any("No hashes loaded" in line for line in parser.error_lines))


class PotfileAndMaskTests(unittest.TestCase):
    def test_hashcat_show_output_parsing_preserves_password_exactly(self):
        good = hc_line()
        output = [
            "hashcat (v6.2.6) starting",
            good + ":gizli:parola ",
            ("ab" * 32) + "*45762041c49fc4b1:pot-format-only",
            "some warning",
        ]
        self.assertEqual(parse_hashcat_show_output(output), "gizli:parola ")
        self.assertIsNone(parse_hashcat_show_output(["uyarı", "WPA*bozuk:parola"]))
        self.assertIsNone(parse_hashcat_show_output([]))

    def test_mask_validation_and_keyspace(self):
        self.assertEqual(validate_mask(" ?d?d?d?d?d?d?d?d "), "?d?d?d?d?d?d?d?d")
        self.assertEqual(estimate_mask_keyspace("?d?d?d?d?d?d?d?d"), 100_000_000)
        self.assertEqual(estimate_mask_keyspace("Ev-?d?d"), 100)
        self.assertEqual(estimate_mask_keyspace("???d"), 10)
        for bad in ("", "?x", "?1?d", "-?d?d", "?d?d\n", "a" * 65, "?d?d?x", "?d?d?"):
            with self.assertRaises(ValidationError, msg=bad):
                validate_mask(bad)

    def test_bssid_normalization(self):
        self.assertEqual(normalize_bssid("a1-b2-c3-d4-e5-f6"), "A1:B2:C3:D4:E5:F6")
        with self.assertRaises(ValidationError):
            normalize_bssid("AA:BB:CC")


if __name__ == "__main__":
    unittest.main()
