"""Kalıcı veri deposu: yakalamalar, kelime listeleri, işler ve durum dosyası."""

from __future__ import annotations

import copy
import gzip
import hashlib
import json
import os
import secrets
import shutil
import threading
import time
import zlib
from pathlib import Path
from typing import Any, BinaryIO

from .errors import AppError, ConflictError, NotFoundError, ValidationError
from .parsers import parse_hc22000
from .utils import (
    chmod_best_effort,
    new_id,
    safe_join,
    safe_unlink,
    sanitize_display_filename,
    utc_now,
)

MAX_CAPTURE_BYTES = 500 * 1024 * 1024
MAX_WORDLIST_BYTES = 2 * 1024 * 1024 * 1024
MAX_WORDLIST_UNPACKED_BYTES = 3 * 1024 * 1024 * 1024
MAX_RULE_BYTES = 5 * 1024 * 1024

CAPTURE_EXTS = {".cap", ".pcap", ".pcapng", ".hc22000", ".22000"}
WORDLIST_EXTS = {".txt", ".lst", ".dict", ".gz"}
RULE_EXTS = {".rule", ".txt"}

_PCAP_MAGICS = {
    bytes.fromhex("d4c3b2a1"),
    bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("4d3cb2a1"),
    bytes.fromhex("a1b23c4d"),
}
_PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")
_FORMAT_EXT = {"pcap": ".cap", "pcapng": ".pcapng", "hc22000": ".hc22000"}


def _empty_state() -> dict:
    return {"schema": 1, "captures": [], "wordlists": [], "rules": [], "jobs": []}


class DataStore:
    def __init__(self, data_dir: str | Path) -> None:
        self.root = Path(data_dir).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        chmod_best_effort(self.root, 0o700)
        self.lock_path = self.root / ".lock"
        self._lock_handle: Any = None
        self._acquire_process_lock()
        self.captures_dir = self.root / "captures"
        self.wordlists_dir = self.root / "wordlists"
        self.system_wordlists_dir = self.wordlists_dir / "system"
        self.rules_dir = self.root / "rules"
        self.logs_dir = self.root / "logs"
        self.tmp_dir = self.root / "tmp"
        self.work_dir = self.root / "work"
        self.jobs_work_dir = self.work_dir / "jobs"
        self.capture_work_root = self.work_dir / "captures"
        for directory in (
            self.root,
            self.captures_dir,
            self.wordlists_dir,
            self.system_wordlists_dir,
            self.rules_dir,
            self.logs_dir,
            self.tmp_dir,
            self.work_dir,
            self.jobs_work_dir,
            self.capture_work_root,
        ):
            directory.mkdir(parents=True, exist_ok=True)
            chmod_best_effort(directory, 0o700)
        self.state_path = self.root / "state.json"
        self.potfile_path = self.root / "hashcat.potfile"
        self.load_warning = ""
        self._lock = threading.RLock()
        self._clean_tmp()
        self._state = self._load()
        self._recover_interrupted_jobs_locked()
        self._save_locked()

    # ------------------------------------------------------------------ genel
    def _acquire_process_lock(self) -> None:
        """Aynı veri klasöründe ikinci bir sürecin durumu ezmesini engeller."""
        if os.name != "posix":
            return
        import fcntl

        handle = open(self.lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise AppError(
                "Bu veri klasörü başka bir Handshake Lab süreci tarafından kullanılıyor. "
                "Açık diğer uygulamayı ya da komutu kapatıp tekrar dene.",
                status=409,
                code="data_dir_locked",
            ) from exc
        try:
            handle.seek(0)
            handle.truncate()
            handle.write(f"{os.getpid()}\n")
            handle.flush()
        except OSError:
            pass
        chmod_best_effort(self.lock_path, 0o600)
        self._lock_handle = handle

    def close(self) -> None:
        """Süreçler arası veri klasörü kilidini bırakır (idempotent)."""
        with self._lock:
            handle = self._lock_handle
            self._lock_handle = None
        if handle is None:
            return
        try:
            if os.name == "posix":
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            handle.close()
        except OSError:
            pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _clean_tmp(self) -> None:
        try:
            for item in self.tmp_dir.iterdir():
                if item.is_file():
                    safe_unlink(item)
        except OSError:
            pass

    def _load(self) -> dict:
        if not self.state_path.exists():
            return _empty_state()
        try:
            with open(self.state_path, "r", encoding="utf-8") as handle:
                state = json.load(handle)
            if not isinstance(state, dict):
                raise ValueError("durum kökü nesne değil")
        except (OSError, ValueError, json.JSONDecodeError):
            backup = self.root / f"state.corrupt-{int(time.time())}.json"
            try:
                os.replace(self.state_path, backup)
                self.load_warning = (
                    f"Durum dosyası okunamadı; bozuk kopya {backup.name} olarak saklandı."
                )
            except OSError:
                self.load_warning = "Durum dosyası okunamadı; yeni bir durum dosyası oluşturuldu."
            state = _empty_state()
        base = _empty_state()
        for key, default in base.items():
            if key not in state or not isinstance(state[key], type(default)):
                state[key] = default
        state["schema"] = 1
        return state

    def _recover_interrupted_jobs_locked(self) -> None:
        for job in self._state["jobs"]:
            if job.get("status") in ("queued", "running"):
                job["status"] = "interrupted"
                job["finished_at"] = utc_now()
                job["message"] = "Uygulama kapandığı için iş tamamlanamadı."
                job["error"] = "İş tamamlanmadan uygulama kapandı; yeniden deneyebilirsin."
                job.pop("cancel_requested", None)

    def _save_locked(self) -> None:
        tmp = self.root / f".state-{os.getpid()}-{secrets.token_hex(4)}.tmp"
        payload = json.dumps(self._state, ensure_ascii=False, indent=2)
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                try:
                    os.fsync(handle.fileno())
                except OSError:
                    pass
            os.replace(tmp, self.state_path)
            chmod_best_effort(self.state_path, 0o600)
        finally:
            safe_unlink(tmp)

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._state)

    def _find_locked(self, collection: str, item_id: str, label: str) -> dict:
        for item in self._state[collection]:
            if item.get("id") == item_id:
                return item
        raise NotFoundError(f"{label} bulunamadı.")

    def _remove_locked(self, collection: str, item_id: str, label: str) -> dict:
        for index, item in enumerate(self._state[collection]):
            if item.get("id") == item_id:
                removed = self._state[collection].pop(index)
                return removed
        raise NotFoundError(f"{label} bulunamadı.")

    # ------------------------------------------------------------- yüklemeler
    def _stream_to_temp(
        self,
        stream: BinaryIO,
        length: int,
        *,
        prefix: str,
        max_bytes: int,
        too_large_message: str,
    ) -> tuple[Path, int, str, bytes]:
        try:
            length = int(length)
        except (TypeError, ValueError):
            raise ValidationError("Geçersiz içerik uzunluğu.")
        if length <= 0:
            raise ValidationError("Dosya boş olamaz.")
        if length > max_bytes:
            raise AppError(too_large_message, status=413, code="too_large")
        tmp = self.tmp_dir / f"{prefix}{secrets.token_hex(8)}.part"
        digest = hashlib.sha256()
        head = bytearray()
        total = 0
        try:
            with open(tmp, "wb") as out:
                remaining = length
                while remaining > 0:
                    try:
                        chunk = stream.read(min(1024 * 1024, remaining))
                    except OSError as exc:
                        raise ValidationError("Yükleme sırasında bağlantı kesildi.") from exc
                    if not chunk:
                        raise ValidationError("Yükleme yarıda kesildi; dosya eksik.")
                    remaining -= len(chunk)
                    total += len(chunk)
                    digest.update(chunk)
                    if len(head) < 64:
                        head.extend(chunk[: 64 - len(head)])
                    out.write(chunk)
            if total != length:
                raise ValidationError("Yükleme boyutu beklenenle uyuşmuyor.")
        except BaseException:
            safe_unlink(tmp)
            raise
        chmod_best_effort(tmp, 0o600)
        return tmp, total, digest.hexdigest(), bytes(head)

    # ------------------------------------------------------------- yakalamalar
    def get_capture(self, capture_id: str) -> dict:
        with self._lock:
            return copy.deepcopy(self._find_locked("captures", capture_id, "Yakalama"))

    def capture_path(self, capture_id: str) -> Path:
        with self._lock:
            record = self._find_locked("captures", capture_id, "Yakalama")
            return safe_join(self.captures_dir, record["stored_name"])

    def _detect_capture_format(self, tmp: Path, head: bytes, extension: str) -> str:
        if head[:4] in _PCAP_MAGICS:
            return "pcap"
        if head[:4] == _PCAPNG_MAGIC:
            return "pcapng"
        # İçerik 22000 metni olabilir; uzantı yanlışsa içeriğe güven.
        try:
            with open(tmp, "rb") as handle:
                sample = handle.read(8 * 1024 * 1024)
            text = sample.decode("utf-8", errors="replace")
        except OSError:
            text = ""
        parsed = parse_hc22000(text)
        if parsed["hashes"]:
            return "hc22000"
        if extension in (".hc22000", ".22000"):
            raise ValidationError(
                "22000 dosyasında geçerli WPA*01 (PMKID) veya WPA*02 (EAPOL) satırı bulunamadı."
            )
        if parsed["invalid"]:
            raise ValidationError(
                "22000 satırları geçersiz görünüyor; WPA*01/WPA*02 alanlarını kontrol et."
            )
        raise ValidationError(
            "Desteklenmeyen ya da bozuk yakalama dosyası. Geçerli bir CAP/PCAP/PCAPNG veya .hc22000 dosyası yükle."
        )

    def import_capture_stream(self, stream: BinaryIO, length: int, filename: str) -> tuple[dict, bool]:
        display_name = sanitize_display_filename(filename, fallback="yakalama.cap")
        extension = Path(display_name).suffix.lower()
        if extension not in CAPTURE_EXTS:
            raise ValidationError(
                "Yakalama dosyası .cap, .pcap, .pcapng, .hc22000 veya .22000 uzantılı olmalı."
            )
        tmp, total, sha, head = self._stream_to_temp(
            stream,
            length,
            prefix="cap-",
            max_bytes=MAX_CAPTURE_BYTES,
            too_large_message="Yakalama dosyası en fazla 500 MB olabilir.",
        )
        try:
            fmt = self._detect_capture_format(tmp, head, extension)
            with self._lock:
                for existing in self._state["captures"]:
                    if existing.get("sha256") == sha:
                        return copy.deepcopy(existing), True
                capture_id = new_id("c")
                stored_name = capture_id + _FORMAT_EXT[fmt]
                destination = safe_join(self.captures_dir, stored_name)
                os.replace(tmp, destination)
                chmod_best_effort(destination, 0o600)
                record = {
                    "id": capture_id,
                    "name": display_name,
                    "format": fmt,
                    "stored_name": stored_name,
                    "size": total,
                    "sha256": sha,
                    "added_at": utc_now(),
                    "networks": [],
                    "analysis": {"ok": False, "message": "Henüz analiz edilmedi.", "at": None},
                }
                self._state["captures"].append(record)
                self._save_locked()
                return copy.deepcopy(record), False
        finally:
            if tmp.exists():
                safe_unlink(tmp)

    def set_capture_analysis(self, capture_id: str, networks: list[dict], analysis: dict) -> dict:
        with self._lock:
            record = self._find_locked("captures", capture_id, "Yakalama")
            record["networks"] = copy.deepcopy(networks)
            record["analysis"] = copy.deepcopy(analysis)
            self._save_locked()
            return copy.deepcopy(record)

    def active_references(self) -> dict[str, set[str]]:
        with self._lock:
            capture_ids: set[str] = set()
            wordlist_ids: set[str] = set()
            rule_ids: set[str] = set()
            for job in self._state["jobs"]:
                if job.get("status") in ("queued", "running"):
                    capture_ids.add(job.get("capture_id", ""))
                    if job.get("wordlist_id"):
                        wordlist_ids.add(job["wordlist_id"])
                    if job.get("rule_id"):
                        rule_ids.add(job["rule_id"])
            return {"captures": capture_ids, "wordlists": wordlist_ids, "rules": rule_ids}

    def delete_capture(self, capture_id: str) -> dict:
        with self._lock:
            if capture_id in self.active_references()["captures"]:
                raise ConflictError("Bu yakalamayı kullanan etkin bir iş var. Önce işi iptal et.")
            record = self._find_locked("captures", capture_id, "Yakalama")
            stored_name = record["stored_name"]
            self._state["captures"].remove(record)
            self._save_locked()
        safe_unlink(safe_join(self.captures_dir, stored_name))
        shutil.rmtree(self.capture_work_root / capture_id, ignore_errors=True)
        return copy.deepcopy(record)

    # ---------------------------------------------------------- kelime listeleri
    def get_wordlist(self, wordlist_id: str) -> dict:
        with self._lock:
            return copy.deepcopy(self._find_locked("wordlists", wordlist_id, "Kelime listesi"))

    def wordlist_path(self, wordlist_id: str) -> Path:
        with self._lock:
            record = self._find_locked("wordlists", wordlist_id, "Kelime listesi")
            return safe_join(self.wordlists_dir, record["stored_name"])

    def import_wordlist_stream(
        self, stream: BinaryIO, length: int, filename: str
    ) -> tuple[dict, bool]:
        display_name = sanitize_display_filename(filename, fallback="kelimelistesi.txt")
        extension = Path(display_name).suffix.lower()
        if extension not in WORDLIST_EXTS:
            raise ValidationError("Kelime listesi .txt, .lst, .dict veya .gz uzantılı olmalı.")
        raw_tmp, raw_total, raw_sha, head = self._stream_to_temp(
            stream,
            length,
            prefix="wl-",
            max_bytes=MAX_WORDLIST_BYTES,
            too_large_message="Kelime listesi yüklemesi en fazla 2 GB olabilir.",
        )
        final_tmp: Path | None = None
        try:
            if extension == ".gz":
                if head[:2] != b"\x1f\x8b":
                    raise ValidationError("Bu dosya geçerli bir gzip (.gz) arşivi değil.")
                final_tmp = self.tmp_dir / f"wl-{secrets.token_hex(8)}.txt"
                digest = hashlib.sha256()
                total = 0
                has_nul = False
                try:
                    with gzip.open(raw_tmp, "rb") as gz, open(final_tmp, "wb") as out:
                        while True:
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
                            if not has_nul and b"\x00" in chunk:
                                has_nul = True
                            digest.update(chunk)
                            out.write(chunk)
                except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
                    raise ValidationError("Sıkıştırılmış kelime listesi açılamadı; arşiv bozuk olabilir.") from exc
                if total <= 0:
                    raise ValidationError("Sıkıştırılmış kelime listesi boş.")
                if has_nul:
                    raise ValidationError("Kelime listesi metin dosyası gibi görünmüyor (NUL baytı içeriyor).")
                name = display_name[:-3] if display_name.lower().endswith(".gz") else display_name
                if Path(name).suffix.lower() not in (".txt", ".lst", ".dict"):
                    name += ".txt"
                stored_ext = ".txt"
                sha = digest.hexdigest()
                size = total
                safe_unlink(raw_tmp)
                raw_tmp = None
            else:
                with open(raw_tmp, "rb") as handle:
                    sample = handle.read(1024 * 1024)
                if b"\x00" in sample:
                    raise ValidationError("Kelime listesi metin dosyası gibi görünmüyor (NUL baytı içeriyor).")
                name = display_name
                stored_ext = extension
                sha = raw_sha
                size = raw_total
                final_tmp = raw_tmp
                raw_tmp = None

            with self._lock:
                for existing in self._state["wordlists"]:
                    if existing.get("sha256") == sha:
                        safe_unlink(final_tmp)
                        final_tmp = None
                        return copy.deepcopy(existing), True
                wordlist_id = new_id("w")
                stored_name = wordlist_id + stored_ext
                assert final_tmp is not None
                destination = safe_join(self.wordlists_dir, stored_name)
                os.replace(final_tmp, destination)
                final_tmp = None
                chmod_best_effort(destination, 0o600)
                record = {
                    "id": wordlist_id,
                    "name": name,
                    "stored_name": stored_name,
                    "size": size,
                    "sha256": sha,
                    "added_at": utc_now(),
                    "source": "uploaded",
                }
                self._state["wordlists"].append(record)
                self._save_locked()
                return copy.deepcopy(record), False
        finally:
            safe_unlink(raw_tmp)
            if final_tmp is not None:
                safe_unlink(final_tmp)

    def delete_wordlist(self, wordlist_id: str) -> dict:
        if wordlist_id.startswith("sys-"):
            raise ValidationError("Sistem kelime listeleri uygulamadan silinemez.")
        with self._lock:
            if wordlist_id in self.active_references()["wordlists"]:
                raise ConflictError("Bu kelime listesini kullanan etkin bir iş var. Önce işi iptal et.")
            record = self._find_locked("wordlists", wordlist_id, "Kelime listesi")
            stored_name = record["stored_name"]
            self._state["wordlists"].remove(record)
            self._save_locked()
        safe_unlink(safe_join(self.wordlists_dir, stored_name))
        return copy.deepcopy(record)

    # --------------------------------------------------------------- kurallar
    def get_rule(self, rule_id: str) -> dict:
        with self._lock:
            return copy.deepcopy(self._find_locked("rules", rule_id, "Kural dosyası"))

    def rule_path(self, rule_id: str) -> Path:
        with self._lock:
            record = self._find_locked("rules", rule_id, "Kural dosyası")
            return safe_join(self.rules_dir, record["stored_name"])

    def import_rule_stream(self, stream: BinaryIO, length: int, filename: str) -> tuple[dict, bool]:
        display_name = sanitize_display_filename(filename, fallback="kural.rule")
        extension = Path(display_name).suffix.lower()
        if extension not in RULE_EXTS:
            raise ValidationError("Kural dosyası .rule (veya .txt) uzantılı olmalı.")
        tmp, total, sha, head = self._stream_to_temp(
            stream,
            length,
            prefix="rule-",
            max_bytes=MAX_RULE_BYTES,
            too_large_message="Kural dosyası en fazla 5 MB olabilir.",
        )
        try:
            with open(tmp, "rb") as handle:
                sample = handle.read(1024 * 1024)
            if b"\x00" in sample:
                raise ValidationError("Kural dosyası metin gibi görünmüyor (NUL baytı içeriyor).")
            with self._lock:
                for existing in self._state["rules"]:
                    if existing.get("sha256") == sha:
                        return copy.deepcopy(existing), True
                rule_id = new_id("r")
                stored_name = rule_id + ".rule"
                destination = safe_join(self.rules_dir, stored_name)
                os.replace(tmp, destination)
                chmod_best_effort(destination, 0o600)
                record = {
                    "id": rule_id,
                    "name": display_name,
                    "stored_name": stored_name,
                    "size": total,
                    "sha256": sha,
                    "added_at": utc_now(),
                    "source": "uploaded",
                }
                self._state["rules"].append(record)
                self._save_locked()
                return copy.deepcopy(record), False
        finally:
            if tmp.exists():
                safe_unlink(tmp)

    def delete_rule(self, rule_id: str) -> dict:
        if rule_id.startswith("sys-"):
            raise ValidationError("Sistem kural dosyaları uygulamadan silinemez.")
        with self._lock:
            if rule_id in self.active_references()["rules"]:
                raise ConflictError("Bu kuralı kullanan etkin bir iş var. Önce işi iptal et.")
            record = self._find_locked("rules", rule_id, "Kural dosyası")
            stored_name = record["stored_name"]
            self._state["rules"].remove(record)
            self._save_locked()
        safe_unlink(safe_join(self.rules_dir, stored_name))
        return copy.deepcopy(record)

    # ------------------------------------------------------------------- işler
    def add_job(self, config: dict) -> dict:
        job_id = new_id("j")
        job = {
            "id": job_id,
            "status": "queued",
            "progress": None,
            "tested": None,
            "total": config.get("keyspace"),
            "speed": "",
            "key": None,
            "error": None,
            "message": "Sırada bekliyor.",
            "created_at": utc_now(),
            "started_at": None,
            "finished_at": None,
            "exit_code": None,
        }
        job.update(copy.deepcopy(config))
        job["id"] = job_id
        with self._lock:
            self._state["jobs"].append(job)
            self._save_locked()
            return copy.deepcopy(job)

    def get_job(self, job_id: str) -> dict:
        with self._lock:
            return copy.deepcopy(self._find_locked("jobs", job_id, "İş"))

    def update_job(self, job_id: str, **fields: Any) -> dict:
        fields.pop("id", None)
        with self._lock:
            job = self._find_locked("jobs", job_id, "İş")
            job.update(copy.deepcopy(fields))
            self._save_locked()
            return copy.deepcopy(job)

    def update_job_if_status(self, job_id: str, statuses: tuple[str, ...], **fields: Any) -> dict:
        """Yalnızca iş hâlâ verilen durumlardan birindeyse günceller."""
        fields.pop("id", None)
        with self._lock:
            job = self._find_locked("jobs", job_id, "İş")
            if job.get("status") in statuses:
                job.update(copy.deepcopy(fields))
                self._save_locked()
            return copy.deepcopy(job)

    def delete_job(self, job_id: str) -> dict:
        with self._lock:
            job = self._find_locked("jobs", job_id, "İş")
            if job.get("status") in ("queued", "running"):
                raise ConflictError("Çalışan veya sıradaki bir iş silinemez; önce iptal et.")
            self._state["jobs"].remove(job)
            self._save_locked()
        safe_unlink(self.logs_dir / f"{job_id}.log")
        shutil.rmtree(self.jobs_work_dir / job_id, ignore_errors=True)
        return copy.deepcopy(job)

    def job_work_dir(self, job_id: str) -> Path:
        path = safe_join(self.jobs_work_dir, job_id)
        path.mkdir(parents=True, exist_ok=True)
        chmod_best_effort(path, 0o700)
        return path

    def capture_work_dir(self, capture_id: str) -> Path:
        path = safe_join(self.capture_work_root, capture_id)
        path.mkdir(parents=True, exist_ok=True)
        chmod_best_effort(path, 0o700)
        return path

    def job_log_path(self, job_id: str) -> Path:
        return safe_join(self.logs_dir, f"{job_id}.log")

    def read_job_log(self, job_id: str, *, max_bytes: int = 1024 * 1024) -> list[str]:
        with self._lock:
            self._find_locked("jobs", job_id, "İş")
        path = self.job_log_path(job_id)
        try:
            with open(path, "rb") as handle:
                data = handle.read(max_bytes + 1)
        except FileNotFoundError:
            return []
        if len(data) > max_bytes:
            data = data[-max_bytes:]
            data = data.split(b"\n", 1)[-1]
        return data.decode("utf-8", errors="replace").splitlines()
