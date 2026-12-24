from __future__ import annotations

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from handshake_lab.runner import ProcessRunner, ProcessStartError


class ProcessRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.runner = ProcessRunner(poll_interval=0.03, kill_grace=0.35)

    def test_reads_lines_and_returncode(self):
        lines: list[str] = []
        outcome = self.runner.run(
            [sys.executable, "-c", "import sys; print('alpha'); print('beta'); sys.exit(3)"],
            cwd=Path(self.tmp.name),
            on_line=lines.append,
            timeout=10,
        )
        self.assertEqual(outcome.returncode, 3)
        self.assertFalse(outcome.cancelled)
        self.assertFalse(outcome.timed_out)
        self.assertIn("alpha", lines)
        self.assertIn("beta", lines)

    def test_stdin_text_delivery(self):
        lines: list[str] = []
        outcome = self.runner.run(
            [sys.executable, "-c", "import sys; print('girdi:' + sys.stdin.readline().strip())"],
            cwd=Path(self.tmp.name),
            on_line=lines.append,
            stdin_text="merhaba\n",
            timeout=10,
        )
        self.assertEqual(outcome.returncode, 0)
        self.assertTrue(any("girdi:merhaba" in line for line in lines), lines)

    def test_timeout_kills_process(self):
        start = time.monotonic()
        outcome = self.runner.run(
            [sys.executable, "-c", "import time; print('basladi', flush=True); time.sleep(15)"],
            cwd=Path(self.tmp.name),
            on_line=lambda line: None,
            timeout=0.35,
        )
        elapsed = time.monotonic() - start
        self.assertTrue(outcome.timed_out)
        self.assertFalse(outcome.cancelled)
        self.assertLess(elapsed, 5)

    def test_cancel_event_kills_process(self):
        event = threading.Event()

        def cancel_later():
            time.sleep(0.35)
            event.set()

        threading.Thread(target=cancel_later, daemon=True).start()
        start = time.monotonic()
        lines: list[str] = []
        outcome = self.runner.run(
            [sys.executable, "-c", "import time; print('hazir', flush=True); time.sleep(15)"],
            cwd=Path(self.tmp.name),
            on_line=lines.append,
            cancel_event=event,
            timeout=15,
        )
        elapsed = time.monotonic() - start
        self.assertTrue(outcome.cancelled)
        self.assertFalse(outcome.timed_out)
        self.assertLess(elapsed, 5)
        self.assertTrue(any("hazir" in line for line in lines))

    def test_preset_cancel_does_not_spawn(self):
        event = threading.Event()
        event.set()
        outcome = self.runner.run(
            [sys.executable, "-c", "print('asla')"],
            cwd=Path(self.tmp.name),
            on_line=lambda line: None,
            cancel_event=event,
        )
        self.assertTrue(outcome.cancelled)
        self.assertIsNone(outcome.returncode)

    def test_missing_executable_raises(self):
        with self.assertRaises(ProcessStartError):
            self.runner.run(
                ["/nonexistent/handshake-lab-no-such-binary"],
                cwd=Path(self.tmp.name),
                on_line=lambda line: None,
            )

    def test_callback_error_terminates_child(self):
        with self.assertRaises(RuntimeError):
            self.runner.run(
                [sys.executable, "-c", "import time; print('ilk', flush=True); time.sleep(15)"],
                cwd=Path(self.tmp.name),
                on_line=lambda line: (_ for _ in ()).throw(RuntimeError("callback patladı")),
            )


if __name__ == "__main__":
    unittest.main()
