"""Switchyard Android Companion Node store: telemetry heartbeats, APK deploy inbox, and remote file jobs.

Backs the opt-in "Manage this device" mode inside the unified Switchyard Android app
so Android handhelds and phones stay visible and manageable even when unplugged or
away over Tailscale — strictly outbound-only over Switchyard's pinned HTTPS.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import time
from typing import Any

DEVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
JOB_ID_RE = re.compile(r"^[0-9a-f]{16}$")
APK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
CAPABILITIES = frozenset({"telemetry", "apk_inbox", "config_files"})
ACK_STATUSES = frozenset({"installed", "dismissed", "failed"})
JOB_RESULT_STATUSES = frozenset({"completed", "failed"})

MAX_APK_BYTES = 256 * 1024 * 1024
MAX_TOTAL_APK_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILE_JOB_BYTES = 16 * 1024 * 1024
DEFAULT_FILE_JOB_TTL = 24 * 3600
ONLINE_SECONDS = 300.0
AGING_SECONDS = 1800.0


def _iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _clean_text(val: Any, name: str, max_len: int = 256, *, required: bool = False) -> str | None:
    if val is None:
        if required:
            raise ValueError(f"{name} is required")
        return None
    if not isinstance(val, str):
        raise ValueError(f"{name} must be a string")
    cleaned = val.strip()
    if not cleaned:
        if required:
            raise ValueError(f"{name} must not be empty")
        return None
    if len(cleaned) > max_len or "\x00" in cleaned:
        raise ValueError(f"{name} exceeds limit or contains invalid characters")
    return cleaned


def _clean_device_id(device_id: Any, *, allow_wildcard: bool = False) -> str:
    if allow_wildcard and device_id == "*":
        return "*"
    if not isinstance(device_id, str) or not DEVICE_ID_RE.fullmatch(device_id):
        raise ValueError(f"Invalid Android device_id: {device_id!r}")
    return device_id


def _clean_remote_path(path: Any) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or "\n" in path or "\r" in path:
        raise ValueError("remote_path must be a clean absolute path")
    if len(path) > 1024 or "/../" in path or path.endswith("/.."):
        raise ValueError("Invalid remote_path")
    return path


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return (base or "app")[:48]


def _write_blob_atomic(directory: Path, filename: str, data: bytes) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    target = directory / filename
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(directory))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        return target
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class AndroidNodeStore:
    """SQLite WAL store for Android companion node telemetry, APK inbox, and config file jobs."""

    def __init__(self, state_dir: str | Path, *, clock=time.time):
        self._root = Path(state_dir) / "android_nodes"
        self._db_path = self._root / "nodes.sqlite3"
        self._apk_dir = self._root / "apks"
        self._file_dir = self._root / "file_jobs"
        self._clock = clock

    def _connect(self, *, create: bool = True) -> sqlite3.Connection | None:
        if not create and not self._db_path.is_file():
            return None
        self._root.mkdir(parents=True, exist_ok=True)
        os.chmod(self._root, 0o700)
        conn = sqlite3.connect(str(self._db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=15000")
        if create:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS nodes (
                    device_id TEXT PRIMARY KEY,
                    model TEXT,
                    manufacturer TEXT,
                    android_release TEXT,
                    sdk_int INTEGER,
                    abi TEXT,
                    app_version TEXT,
                    battery_level INTEGER,
                    battery_status TEXT,
                    battery_temp_c REAL,
                    storage_total_bytes INTEGER,
                    storage_free_bytes INTEGER,
                    network_route TEXT,
                    capabilities_json TEXT NOT NULL DEFAULT '[]',
                    sync_roots_json TEXT NOT NULL DEFAULT '[]',
                    packages_json TEXT NOT NULL DEFAULT '{}',
                    source_ip TEXT,
                    key_id TEXT,
                    first_seen_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS apks (
                    id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    package_name TEXT,
                    version_name TEXT,
                    version_code INTEGER,
                    filename TEXT NOT NULL,
                    notes TEXT,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    blob_name TEXT NOT NULL,
                    origin_host TEXT,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS apk_assignments (
                    id TEXT PRIMARY KEY,
                    apk_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    message TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_apk_assign_dev ON apk_assignments(device_id, status);
                CREATE TABLE IF NOT EXISTS file_jobs (
                    id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    remote_path TEXT NOT NULL,
                    backup INTEGER NOT NULL DEFAULT 1,
                    sha256 TEXT,
                    size_bytes INTEGER,
                    blob_name TEXT,
                    status TEXT NOT NULL,
                    backup_path TEXT,
                    error TEXT,
                    origin_host TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_file_jobs_dev ON file_jobs(device_id, status);
                """
            )
        return conn

    # ---- Node heartbeats & listing ------------------------------------------------------------

    def _node_view(self, row: sqlite3.Row, now: float) -> dict[str, Any]:
        last_seen = float(row["last_seen_at"])
        age = max(0.0, now - last_seen)
        status = "online" if age < ONLINE_SECONDS else "aging" if age < AGING_SECONDS else "offline"
        return {
            "device_id": row["device_id"],
            "status": status,
            "age_seconds": round(age, 1),
            "first_seen_at": _iso(float(row["first_seen_at"])),
            "last_seen_at": _iso(last_seen),
            "model": row["model"],
            "manufacturer": row["manufacturer"],
            "android_release": row["android_release"],
            "sdk_int": row["sdk_int"],
            "abi": row["abi"],
            "app_version": row["app_version"],
            "battery": (
                {
                    "level": row["battery_level"],
                    "status": row["battery_status"],
                    "temp_c": row["battery_temp_c"],
                }
                if row["battery_level"] is not None
                else None
            ),
            "storage": (
                {
                    "total_bytes": row["storage_total_bytes"],
                    "free_bytes": row["storage_free_bytes"],
                }
                if row["storage_total_bytes"] is not None
                else None
            ),
            "network_route": row["network_route"],
            "capabilities": json.loads(row["capabilities_json"] or "[]"),
            "sync_roots": json.loads(row["sync_roots_json"] or "[]"),
            "packages": json.loads(row["packages_json"] or "{}"),
            "source_ip": row["source_ip"],
        }

    def heartbeat(
        self,
        device_id: str,
        data: dict[str, Any],
        *,
        source_ip: str | None = None,
        key_id: str | None = None,
    ) -> dict[str, Any]:
        did = _clean_device_id(device_id)
        if not isinstance(data, dict):
            raise ValueError("heartbeat payload must be an object")
        allowed = {
            "model", "manufacturer", "android_release", "sdk_int", "abi", "app_version",
            "battery_level", "battery_status", "battery_temp_c",
            "storage_total_bytes", "storage_free_bytes", "network_route",
            "capabilities", "sync_roots", "packages",
        }
        if set(data) - allowed:
            raise ValueError("Unsupported heartbeat fields")

        caps_raw = data.get("capabilities") or ["telemetry"]
        if not isinstance(caps_raw, list) or any(not isinstance(c, str) or c not in CAPABILITIES for c in caps_raw):
            raise ValueError(f"capabilities must be a subset of {sorted(CAPABILITIES)}")
        caps = sorted(set(caps_raw))

        roots_raw = data.get("sync_roots") or []
        if not isinstance(roots_raw, list) or len(roots_raw) > 32:
            raise ValueError("sync_roots must be a list of up to 32 paths")
        roots = sorted({_clean_remote_path(r).rstrip("/") or "/" for r in roots_raw})

        pkgs_raw = data.get("packages") or {}
        if not isinstance(pkgs_raw, dict) or len(pkgs_raw) > 64 or any(
            not isinstance(k, str) or not isinstance(v, str) or len(k) > 128 or len(v) > 64
            for k, v in pkgs_raw.items()
        ):
            raise ValueError("packages must be a small mapping of package -> version strings")

        batt_level = data.get("battery_level")
        if batt_level is not None and (type(batt_level) is not int or not 0 <= batt_level <= 100):
            raise ValueError("battery_level must be 0-100")
        sdk_int = data.get("sdk_int")
        if sdk_int is not None and (type(sdk_int) is not int or not 1 <= sdk_int <= 100):
            raise ValueError("sdk_int must be 1-100")
        batt_temp = data.get("battery_temp_c")
        if batt_temp is not None and not isinstance(batt_temp, (int, float)):
            raise ValueError("battery_temp_c must be numeric")
        st_total = data.get("storage_total_bytes")
        st_free = data.get("storage_free_bytes")
        for label, val in (("storage_total_bytes", st_total), ("storage_free_bytes", st_free)):
            if val is not None and (type(val) is not int or val < 0):
                raise ValueError(f"{label} must be a non-negative integer")
        route = _clean_text(data.get("network_route"), "network_route", 32)
        if route is not None and route not in {"lan", "tailscale", "unknown"}:
            raise ValueError("network_route must be lan, tailscale, or unknown")
        if (route is None or route == "unknown") and source_ip:
            try:
                addr = ipaddress.ip_address(source_ip)
                if addr in ipaddress.ip_network("100.64.0.0/10"):
                    route = "tailscale"
                elif addr.is_private:
                    route = "lan"
            except ValueError:
                pass

        now = float(self._clock())
        conn = self._connect(create=True)
        assert conn is not None
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT first_seen_at FROM nodes WHERE device_id = ?", (did,)).fetchone()
            first_seen = float(existing["first_seen_at"]) if existing else now
            conn.execute(
                """
                INSERT OR REPLACE INTO nodes (
                    device_id, model, manufacturer, android_release, sdk_int, abi, app_version,
                    battery_level, battery_status, battery_temp_c,
                    storage_total_bytes, storage_free_bytes, network_route,
                    capabilities_json, sync_roots_json, packages_json,
                    source_ip, key_id, first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    did,
                    _clean_text(data.get("model"), "model", 128),
                    _clean_text(data.get("manufacturer"), "manufacturer", 128),
                    _clean_text(data.get("android_release"), "android_release", 32),
                    sdk_int,
                    _clean_text(data.get("abi"), "abi", 32),
                    _clean_text(data.get("app_version"), "app_version", 64),
                    batt_level,
                    _clean_text(data.get("battery_status"), "battery_status", 32),
                    round(float(batt_temp), 1) if batt_temp is not None else None,
                    st_total,
                    st_free,
                    route,
                    json.dumps(caps),
                    json.dumps(roots),
                    json.dumps(pkgs_raw),
                    source_ip,
                    key_id,
                    first_seen,
                    now,
                ),
            )
            conn.execute("COMMIT")
            row = conn.execute("SELECT * FROM nodes WHERE device_id = ?", (did,)).fetchone()
            node = self._node_view(row, now)
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

        box = self.inbox(did)
        return {
            "ok": True,
            "node": node,
            "pending_apks": box["apks"],
            "pending_file_jobs": box["file_jobs"],
        }

    def list_nodes(self) -> dict[str, Any]:
        now = float(self._clock())
        conn = self._connect(create=False)
        if conn is None:
            return {"nodes": [], "apks": [], "pending_file_jobs": 0}
        try:
            self._expire_file_jobs(conn, now)
            rows = conn.execute("SELECT * FROM nodes ORDER BY device_id").fetchall()
            nodes = [self._node_view(r, now) for r in rows]
            apks = self._list_apks_conn(conn)
            pending_jobs = conn.execute("SELECT COUNT(*) FROM file_jobs WHERE status = 'pending'").fetchone()[0]
            return {"nodes": nodes, "apks": apks, "pending_file_jobs": pending_jobs}
        finally:
            conn.close()

    # ---- APK Deploy Inbox ---------------------------------------------------------------------

    def _apk_view(self, row: sqlite3.Row, assignments: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "label": row["label"],
            "package_name": row["package_name"],
            "version_name": row["version_name"],
            "version_code": row["version_code"],
            "filename": row["filename"],
            "notes": row["notes"],
            "sha256": row["sha256"],
            "size_bytes": row["size_bytes"],
            "origin_host": row["origin_host"],
            "created_at": _iso(float(row["created_at"])),
            "download_path": f"/api/android/apks/{row['id']}/download",
            "assignments": assignments,
        }

    def _list_apks_conn(self, conn: sqlite3.Connection, device_id: str | None = None) -> list[dict[str, Any]]:
        apk_rows = conn.execute("SELECT * FROM apks ORDER BY created_at DESC").fetchall()
        assign_rows = conn.execute("SELECT * FROM apk_assignments ORDER BY created_at DESC").fetchall()
        by_apk: dict[str, list[dict[str, Any]]] = {}
        for a in assign_rows:
            if device_id is not None and a["device_id"] not in {device_id, "*"}:
                continue
            by_apk.setdefault(a["apk_id"], []).append({
                "id": a["id"],
                "apk_id": a["apk_id"],
                "device_id": a["device_id"],
                "status": a["status"],
                "message": a["message"],
                "created_at": _iso(float(a["created_at"])),
                "updated_at": _iso(float(a["updated_at"])),
            })
        out = []
        for r in apk_rows:
            assigns = by_apk.get(r["id"], [])
            if device_id is not None and not assigns:
                continue
            out.append(self._apk_view(r, assigns))
        return out

    def stage_apk(
        self,
        apk_bytes: bytes,
        *,
        filename: str,
        target_devices: list[str],
        label: str | None = None,
        package_name: str | None = None,
        version_name: str | None = None,
        version_code: int | None = None,
        notes: str | None = None,
        origin_host: str | None = None,
    ) -> dict[str, Any]:
        if not apk_bytes:
            raise ValueError("APK content is empty")
        if len(apk_bytes) > MAX_APK_BYTES:
            raise ValueError(f"APK exceeds maximum size ({MAX_APK_BYTES} bytes)")
        if not target_devices:
            raise ValueError("At least one target device (or '*') is required")
        cleaned_targets = sorted({_clean_device_id(d, allow_wildcard=True) for d in target_devices})
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename or "app.apk"))[:120]
        if not safe_name.endswith(".apk"):
            safe_name += ".apk"
        digest = hashlib.sha256(apk_bytes).hexdigest()
        apk_id = f"{_slugify(label or package_name or Path(safe_name).stem)}--{digest[:10]}"
        blob_name = f"{apk_id}.apk"
        now = float(self._clock())

        conn = self._connect(create=True)
        assert conn is not None
        try:
            total = conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM apks WHERE id != ?", (apk_id,)).fetchone()[0]
            if total + len(apk_bytes) > MAX_TOTAL_APK_BYTES:
                raise ValueError("APK inbox storage budget exceeded; delete old staged APKs first")
            _write_blob_atomic(self._apk_dir, blob_name, apk_bytes)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT OR REPLACE INTO apks (
                    id, label, package_name, version_name, version_code, filename, notes,
                    sha256, size_bytes, blob_name, origin_host, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    apk_id,
                    _clean_text(label or safe_name, "label", 160, required=True),
                    _clean_text(package_name, "package_name", 128),
                    _clean_text(version_name, "version_name", 64),
                    version_code if isinstance(version_code, int) else None,
                    safe_name,
                    _clean_text(notes, "notes", 512),
                    digest,
                    len(apk_bytes),
                    blob_name,
                    _clean_text(origin_host, "origin_host", 64),
                    now,
                ),
            )
            created_assigns = []
            for dev in cleaned_targets:
                aid = secrets.token_hex(8)
                conn.execute(
                    """
                    INSERT INTO apk_assignments (id, apk_id, device_id, status, message, created_at, updated_at)
                    VALUES (?, ?, ?, 'pending', NULL, ?, ?)
                    """,
                    (aid, apk_id, dev, now, now),
                )
                created_assigns.append({
                    "id": aid,
                    "apk_id": apk_id,
                    "device_id": dev,
                    "status": "pending",
                    "created_at": _iso(now),
                })
            conn.execute("COMMIT")
            row = conn.execute("SELECT * FROM apks WHERE id = ?", (apk_id,)).fetchone()
            return {"ok": True, "apk": self._apk_view(row, created_assigns)}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def list_apks(self, device_id: str | None = None) -> dict[str, Any]:
        if device_id is not None:
            device_id = _clean_device_id(device_id)
        conn = self._connect(create=False)
        if conn is None:
            return {"apks": []}
        try:
            return {"apks": self._list_apks_conn(conn, device_id=device_id)}
        finally:
            conn.close()

    def get_apk_blob(self, apk_id: str) -> tuple[dict[str, Any], Path]:
        if not isinstance(apk_id, str) or not APK_ID_RE.fullmatch(apk_id):
            raise KeyError("Unknown APK ID")
        conn = self._connect(create=False)
        if conn is None:
            raise KeyError("Unknown APK ID")
        try:
            row = conn.execute("SELECT * FROM apks WHERE id = ?", (apk_id,)).fetchone()
            if row is None:
                raise KeyError("Unknown APK ID")
            path = self._apk_dir / row["blob_name"]
            if not path.is_file():
                raise KeyError("APK blob missing")
            return self._apk_view(row, []), path
        finally:
            conn.close()

    def delete_apk(self, apk_id: str) -> dict[str, Any]:
        if not isinstance(apk_id, str) or not APK_ID_RE.fullmatch(apk_id):
            raise KeyError("Unknown APK ID")
        conn = self._connect(create=False)
        if conn is None:
            raise KeyError("Unknown APK ID")
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT blob_name FROM apks WHERE id = ?", (apk_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise KeyError("Unknown APK ID")
            blob = self._apk_dir / row["blob_name"]
            conn.execute("DELETE FROM apk_assignments WHERE apk_id = ?", (apk_id,))
            conn.execute("DELETE FROM apks WHERE id = ?", (apk_id,))
            conn.execute("COMMIT")
            try:
                blob.unlink(missing_ok=True)
            except OSError:
                pass
            return {"ok": True, "deleted": apk_id}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def ack_apk(self, device_id: str, assignment_id: str, *, status: str, message: str | None = None) -> dict[str, Any]:
        did = _clean_device_id(device_id)
        if not isinstance(assignment_id, str) or not JOB_ID_RE.fullmatch(assignment_id):
            raise KeyError("Unknown assignment ID")
        if status not in ACK_STATUSES:
            raise ValueError(f"status must be one of {sorted(ACK_STATUSES)}")
        now = float(self._clock())
        conn = self._connect(create=False)
        if conn is None:
            raise KeyError("Unknown assignment ID")
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM apk_assignments WHERE id = ?", (assignment_id,)).fetchone()
            if row is None or row["device_id"] not in {did, "*"}:
                conn.execute("ROLLBACK")
                raise KeyError("Unknown assignment ID")
            # For wildcard '*', record a per-device row so other devices still see it pending.
            if row["device_id"] == "*":
                existing = conn.execute(
                    "SELECT id FROM apk_assignments WHERE apk_id = ? AND device_id = ?",
                    (row["apk_id"], did),
                ).fetchone()
                if existing:
                    target_id = existing["id"]
                    conn.execute(
                        "UPDATE apk_assignments SET status = ?, message = ?, updated_at = ? WHERE id = ?",
                        (status, _clean_text(message, "message", 256), now, target_id),
                    )
                else:
                    target_id = secrets.token_hex(8)
                    conn.execute(
                        "INSERT INTO apk_assignments (id, apk_id, device_id, status, message, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (target_id, row["apk_id"], did, status, _clean_text(message, "message", 256), now, now),
                    )
            else:
                target_id = assignment_id
                conn.execute(
                    "UPDATE apk_assignments SET status = ?, message = ?, updated_at = ? WHERE id = ?",
                    (status, _clean_text(message, "message", 256), now, target_id),
                )
            conn.execute("COMMIT")
            return {"ok": True, "assignment_id": target_id, "device_id": did, "status": status}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    # ---- Remote Config File Jobs (Tailscale-safe, outbound pull/push) -------------------------

    def _expire_file_jobs(self, conn: sqlite3.Connection, now: float) -> None:
        conn.execute(
            "UPDATE file_jobs SET status = 'expired', updated_at = ? WHERE status = 'pending' AND expires_at <= ?",
            (now, now),
        )

    def _file_job_view(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "device_id": row["device_id"],
            "action": row["action"],
            "remote_path": row["remote_path"],
            "backup": bool(row["backup"]),
            "sha256": row["sha256"],
            "size_bytes": row["size_bytes"],
            "status": row["status"],
            "backup_path": row["backup_path"],
            "error": row["error"],
            "origin_host": row["origin_host"],
            "created_at": _iso(float(row["created_at"])),
            "updated_at": _iso(float(row["updated_at"])),
            "expires_at": _iso(float(row["expires_at"])),
            "payload_path": f"/api/android/file-jobs/{row['id']}/payload" if row["blob_name"] else None,
        }

    def queue_file_push(
        self,
        device_id: str,
        data: bytes,
        remote_path: str,
        *,
        backup: bool = True,
        origin_host: str | None = None,
        ttl_seconds: int = DEFAULT_FILE_JOB_TTL,
    ) -> dict[str, Any]:
        did = _clean_device_id(device_id)
        rpath = _clean_remote_path(remote_path)
        if len(data) > MAX_FILE_JOB_BYTES:
            raise ValueError(f"File job payload exceeds {MAX_FILE_JOB_BYTES} bytes")
        jid = secrets.token_hex(8)
        blob_name = f"{jid}.bin"
        digest = hashlib.sha256(data).hexdigest()
        now = float(self._clock())
        expires = now + max(60, min(int(ttl_seconds), 7 * 86400))

        _write_blob_atomic(self._file_dir, blob_name, data)
        conn = self._connect(create=True)
        assert conn is not None
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO file_jobs (
                    id, device_id, action, remote_path, backup, sha256, size_bytes, blob_name,
                    status, origin_host, created_at, updated_at, expires_at
                ) VALUES (?, ?, 'push', ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)
                """,
                (jid, did, rpath, 1 if backup else 0, digest, len(data), blob_name,
                 _clean_text(origin_host, "origin_host", 64), now, now, expires),
            )
            conn.execute("COMMIT")
            row = conn.execute("SELECT * FROM file_jobs WHERE id = ?", (jid,)).fetchone()
            return {"ok": True, "job": self._file_job_view(row)}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def queue_file_pull(
        self,
        device_id: str,
        remote_path: str,
        *,
        origin_host: str | None = None,
        ttl_seconds: int = DEFAULT_FILE_JOB_TTL,
    ) -> dict[str, Any]:
        did = _clean_device_id(device_id)
        rpath = _clean_remote_path(remote_path)
        jid = secrets.token_hex(8)
        now = float(self._clock())
        expires = now + max(60, min(int(ttl_seconds), 7 * 86400))
        conn = self._connect(create=True)
        assert conn is not None
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO file_jobs (
                    id, device_id, action, remote_path, backup, status, origin_host,
                    created_at, updated_at, expires_at
                ) VALUES (?, ?, 'pull', ?, 0, 'pending', ?, ?, ?, ?)
                """,
                (jid, did, rpath, _clean_text(origin_host, "origin_host", 64), now, now, expires),
            )
            conn.execute("COMMIT")
            row = conn.execute("SELECT * FROM file_jobs WHERE id = ?", (jid,)).fetchone()
            return {"ok": True, "job": self._file_job_view(row)}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def get_file_job_blob(self, job_id: str) -> tuple[dict[str, Any], Path]:
        if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id):
            raise KeyError("Unknown file job ID")
        conn = self._connect(create=False)
        if conn is None:
            raise KeyError("Unknown file job ID")
        try:
            row = conn.execute("SELECT * FROM file_jobs WHERE id = ?", (job_id,)).fetchone()
            if row is None or not row["blob_name"]:
                raise KeyError("Unknown file job payload")
            path = self._file_dir / row["blob_name"]
            if not path.is_file():
                raise KeyError("File job blob missing")
            return self._file_job_view(row), path
        finally:
            conn.close()

    def complete_file_job(
        self,
        device_id: str,
        job_id: str,
        *,
        status: str,
        backup_path: str | None = None,
        error: str | None = None,
        pulled_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        did = _clean_device_id(device_id)
        if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id):
            raise KeyError("Unknown file job ID")
        if status not in JOB_RESULT_STATUSES:
            raise ValueError(f"status must be one of {sorted(JOB_RESULT_STATUSES)}")
        now = float(self._clock())
        conn = self._connect(create=False)
        if conn is None:
            raise KeyError("Unknown file job ID")
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM file_jobs WHERE id = ? AND device_id = ?", (job_id, did)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise KeyError("Unknown file job ID")
            blob_name = row["blob_name"]
            digest = row["sha256"]
            size = row["size_bytes"]
            if row["action"] == "pull" and status == "completed" and pulled_bytes is not None:
                if len(pulled_bytes) > MAX_FILE_JOB_BYTES:
                    conn.execute("ROLLBACK")
                    raise ValueError("Pulled file exceeds limit")
                blob_name = f"{job_id}-pulled.bin"
                _write_blob_atomic(self._file_dir, blob_name, pulled_bytes)
                digest = hashlib.sha256(pulled_bytes).hexdigest()
                size = len(pulled_bytes)
            conn.execute(
                """
                UPDATE file_jobs
                SET status = ?, backup_path = ?, error = ?, blob_name = ?, sha256 = ?, size_bytes = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    _clean_text(backup_path, "backup_path", 1024),
                    _clean_text(error, "error", 512),
                    blob_name,
                    digest,
                    size,
                    now,
                    job_id,
                ),
            )
            conn.execute("COMMIT")
            updated = conn.execute("SELECT * FROM file_jobs WHERE id = ?", (job_id,)).fetchone()
            return {"ok": True, "job": self._file_job_view(updated)}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def list_file_jobs(self, device_id: str | None = None) -> dict[str, Any]:
        if device_id is not None:
            device_id = _clean_device_id(device_id)
        now = float(self._clock())
        conn = self._connect(create=False)
        if conn is None:
            return {"jobs": []}
        try:
            self._expire_file_jobs(conn, now)
            if device_id is None:
                rows = conn.execute("SELECT * FROM file_jobs ORDER BY created_at DESC LIMIT 100").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM file_jobs WHERE device_id = ? ORDER BY created_at DESC LIMIT 50",
                    (device_id,),
                ).fetchall()
            return {"jobs": [self._file_job_view(r) for r in rows]}
        finally:
            conn.close()

    def inbox(self, device_id: str) -> dict[str, Any]:
        """Return pending APK updates and pending config file jobs for `device_id`."""
        did = _clean_device_id(device_id)
        now = float(self._clock())
        conn = self._connect(create=False)
        if conn is None:
            return {"device_id": did, "apks": [], "file_jobs": []}
        try:
            self._expire_file_jobs(conn, now)
            # Find explicit assignments for `did` AND wildcard `*` assignments not yet decided for `did`.
            decided_apks = {
                r["apk_id"]
                for r in conn.execute(
                    "SELECT apk_id FROM apk_assignments WHERE device_id = ? AND status != 'pending'",
                    (did,),
                ).fetchall()
            }
            explicit_pending = conn.execute(
                """
                SELECT a.id AS assignment_id, a.device_id AS target_device, a.status, a.created_at AS assigned_at,
                       k.*
                FROM apk_assignments a
                JOIN apks k ON k.id = a.apk_id
                WHERE a.device_id = ? AND a.status = 'pending'
                ORDER BY a.created_at DESC
                """,
                (did,),
            ).fetchall()
            seen_apk_ids = {r["id"] for r in explicit_pending}
            wildcard_pending = conn.execute(
                """
                SELECT a.id AS assignment_id, a.device_id AS target_device, a.status, a.created_at AS assigned_at,
                       k.*
                FROM apk_assignments a
                JOIN apks k ON k.id = a.apk_id
                WHERE a.device_id = '*' AND a.status = 'pending'
                ORDER BY a.created_at DESC
                """
            ).fetchall()

            apk_items = []
            for row in list(explicit_pending) + list(wildcard_pending):
                if row["target_device"] == "*" and (row["id"] in seen_apk_ids or row["id"] in decided_apks):
                    continue
                seen_apk_ids.add(row["id"])
                apk_items.append({
                    "assignment_id": row["assignment_id"],
                    "apk_id": row["id"],
                    "label": row["label"],
                    "package_name": row["package_name"],
                    "version_name": row["version_name"],
                    "version_code": row["version_code"],
                    "filename": row["filename"],
                    "notes": row["notes"],
                    "sha256": row["sha256"],
                    "size_bytes": row["size_bytes"],
                    "download_path": f"/api/android/apks/{row['id']}/download",
                    "assigned_at": _iso(float(row["assigned_at"])),
                })

            job_rows = conn.execute(
                "SELECT * FROM file_jobs WHERE device_id = ? AND status = 'pending' ORDER BY created_at ASC",
                (did,),
            ).fetchall()
            return {
                "device_id": did,
                "apks": apk_items,
                "file_jobs": [self._file_job_view(r) for r in job_rows],
            }
        finally:
            conn.close()
