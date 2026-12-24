"""Alt süreçleri satır satır, iptal edilebilir biçimde çalıştırır."""

from __future__ import annotations

import os
import queue
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from .parsers import TerminalLineBuffer


class ProcessStartError(RuntimeError):
    """Alt süreç başlatılamadı (ör. araç kurulu değil)."""


@dataclass
class ProcessOutcome:
    returncode: int | None
    cancelled: bool = False
    timed_out: bool = False


LineCallback = Callable[[str], None]


class ProcessRunner:
    """POSIX'te PTY (ilerleme ekranı için), diğer sistemlerde boru kullanır.

    İlerleme satırlarını tamponlamadan ana iş parçacığına teslim eder; iptal
    isteği geldiğinde süreç grubunu önce nazikçe (SIGTERM), sonra zorla
    sonlandırır.
    """

    def __init__(self, *, poll_interval: float = 0.08, kill_grace: float = 2.0) -> None:
        self.poll_interval = poll_interval
        self.kill_grace = kill_grace

    def _spawn(self, command: Sequence[str], cwd: Path, stdin_text: str | None, env: dict | None):
        run_env = os.environ.copy()
        if env:
            run_env.update(env)
        run_env.setdefault("TERM", "xterm-256color")
        if os.name == "posix":
            import pty
            import fcntl
            import struct
            import termios

            master_fd, slave_fd = pty.openpty()
            try:
                # Geniş bir sanal terminal, araçların faydalı çıktıyı sarmalamasını önler.
                fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 48, 180, 0, 0))
            except OSError:
                pass
            stdin_arg = slave_fd if stdin_text is not None else subprocess.DEVNULL
            try:
                proc = subprocess.Popen(
                    list(command),
                    cwd=str(cwd),
                    stdin=stdin_arg,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    start_new_session=True,
                    close_fds=True,
                    env=run_env,
                )
            except BaseException:
                os.close(master_fd)
                os.close(slave_fd)
                raise
            os.close(slave_fd)
            if stdin_text is not None:
                try:
                    os.write(master_fd, stdin_text.encode("utf-8"))
                except OSError:
                    pass
            return proc, master_fd, master_fd

        stdin_arg = subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL
        proc = subprocess.Popen(
            list(command),
            cwd=str(cwd),
            stdin=stdin_arg,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            env=run_env,
        )
        if stdin_text is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_text.encode("utf-8"))
                proc.stdin.close()
            except OSError:
                pass
        assert proc.stdout is not None
        return proc, proc.stdout.fileno(), None

    def _signal(self, proc: subprocess.Popen, sig: str) -> None:
        if proc.poll() is not None:
            return
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGTERM if sig == "term" else signal.SIGKILL)
            else:
                proc.terminate() if sig == "term" else proc.kill()
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.terminate() if sig == "term" else proc.kill()
            except OSError:
                pass

    def run(
        self,
        command: Sequence[str],
        *,
        cwd: Path,
        on_line: LineCallback,
        cancel_event: threading.Event | None = None,
        stdin_text: str | None = None,
        env: dict | None = None,
        timeout: float | None = None,
    ) -> ProcessOutcome:
        if cancel_event is not None and cancel_event.is_set():
            return ProcessOutcome(returncode=None, cancelled=True)
        try:
            proc, read_fd, master_fd = self._spawn(command, Path(cwd), stdin_text, env)
        except OSError as exc:
            raise ProcessStartError(f"Alt süreç başlatılamadı: {exc}") from exc

        lines: "queue.Queue[str | None]" = queue.Queue()

        def reader() -> None:
            buffer = TerminalLineBuffer()
            try:
                while True:
                    try:
                        chunk = os.read(read_fd, 8192)
                    except OSError:
                        break
                    if not chunk:
                        break
                    for item in buffer.feed(chunk):
                        lines.put(item)
                for item in buffer.flush():
                    lines.put(item)
            finally:
                lines.put(None)

        read_thread = threading.Thread(target=reader, name="handshake-lab-reader", daemon=True)
        read_thread.start()

        cancelled = False
        timed_out = False
        eof = False
        eof_since: float | None = None
        term_sent = False
        kill_sent = False
        kill_deadline: float | None = None
        deadline = time.monotonic() + timeout if timeout is not None else None

        def stop(sig: str) -> None:
            nonlocal term_sent, kill_sent, kill_deadline
            if proc.poll() is not None:
                return
            if sig == "term":
                if not term_sent:
                    self._signal(proc, "term")
                    term_sent = True
                    kill_deadline = time.monotonic() + self.kill_grace
            elif not kill_sent:
                self._signal(proc, "kill")
                kill_sent = True

        callback_error: BaseException | None = None
        try:
            while True:
                if cancel_event is not None and cancel_event.is_set() and not cancelled:
                    cancelled = True
                    stop("term")
                if deadline is not None and not timed_out and time.monotonic() >= deadline:
                    timed_out = True
                    stop("term")
                if term_sent and not kill_sent and kill_deadline is not None and time.monotonic() >= kill_deadline:
                    stop("kill")
                if eof and eof_since is None:
                    eof_since = time.monotonic()
                if eof and proc.poll() is None:
                    if eof_since is not None and time.monotonic() - eof_since > self.kill_grace:
                        stop("term")
                    if kill_deadline is not None and time.monotonic() >= kill_deadline:
                        stop("kill")
                try:
                    item = lines.get(timeout=self.poll_interval)
                except queue.Empty:
                    if eof and proc.poll() is not None:
                        break
                    continue
                if item is None:
                    eof = True
                    if proc.poll() is not None:
                        break
                    continue
                try:
                    on_line(item)
                except BaseException as exc:  # geri çağrı hatasında süreci açık bırakma
                    callback_error = exc
                    stop("kill")
                    break
        finally:
            if callback_error is not None:
                self._signal(proc, "kill")
            try:
                proc.wait(timeout=self.kill_grace + 1.0)
            except subprocess.TimeoutExpired:
                self._signal(proc, "kill")
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
            read_thread.join(timeout=1.0)
            try:
                os.close(master_fd if master_fd is not None else read_fd)
            except OSError:
                pass
            if os.name != "posix" and proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
        if callback_error is not None:
            raise callback_error
        return ProcessOutcome(
            returncode=proc.returncode,
            cancelled=cancelled or (cancel_event is not None and cancel_event.is_set()),
            timed_out=timed_out,
        )


def platform_supports_pty() -> bool:
    return sys.platform.startswith("linux") or os.name == "posix"
