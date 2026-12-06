"""Fleet-wide passive AI model quota store and rollover evaluator.

Layout under `<state_dir>/ai_quota/` (directory 0700):
- `ai_quota.sqlite3` (0600, SQLite WAL): monotonic per-(account_group, provider_id) quota snapshots
  plus per-host report timestamps.

Design invariants:
- Strictly passive telemetry only: Switchyard never contacts external AI providers and rejects any
  secret/path/email-like keys in incoming payloads.
- Monotonic merge: an older report from an idle host never overwrites a newer `quota_captured_at`
  reported by another host.
- Live rollover math: reads re-evaluate `now >= resets_at` on stored percent windows so expired
  windows automatically roll back to 100% and flag `reset_ready` even while all hosts are idle.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import socket
import sqlite3
import sys
import time
from typing import Any

DEFAULT_ACCOUNT_GROUP = "personal"
ACTIVE_THRESHOLD_SECONDS = 300
DEFAULT_STALE_SECONDS = 7200
MAX_HTTP_QUOTA_BODY_BYTES = 64 * 1024
MAX_PROVIDERS_PER_REPORT = 16
MAX_ITEMS_PER_PROVIDER = 32
MAX_GROUPS = 32

GROUP_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
PROVIDER_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
HOST_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
ITEM_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")
ITEM_KINDS = frozenset({"percent", "credits"})
PROVIDER_ORDER = {"claude": 0, "agy": 1, "codex": 2}

FORBIDDEN_KEYS = frozenset({
    "cwd", "workspace", "email", "token", "access_token", "refresh_token",
    "auth", "credentials", "secret", "password", "api_key", "authorization", "cookie",
})

ALLOWED_PROVIDER_KEYS = frozenset({
    "id", "name", "short", "state", "subtitle", "model", "plan",
    "captured_at", "quota_captured_at", "credits_compact", "items",
    "bar_pct", "bar_text", "last_seen_text", "reset_ready", "source_host",
})
ALLOWED_ITEM_KEYS = frozenset({
    "key", "label", "kind", "available", "remaining_pct", "raw_remaining_pct",
    "used_pct", "resets_at", "resets_in_text", "reset_passed",
    "display_value", "note", "primary",
})


def _clean_slug(value: Any, pattern: re.Pattern[str], name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    cleaned = value.strip().lower()
    if not pattern.fullmatch(cleaned):
        raise ValueError(f"invalid {name} {value!r}")
    return cleaned


def _clean_text(value: Any, name: str, limit: int, *, required: bool = False) -> str | None:
    if value is None:
        if required:
            raise ValueError(f"{name} is required")
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    cleaned = value.strip()
    if required and not cleaned:
        raise ValueError(f"{name} must not be empty")
    if len(cleaned) > limit:
        raise ValueError(f"{name} exceeds {limit} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
        raise ValueError(f"{name} contains control characters")
    return cleaned if cleaned else None


def _clean_float(value: Any, name: str, *, min_val: float | None = None, max_val: float | None = None) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite")
    if min_val is not None and num < min_val:
        raise ValueError(f"{name} must be >= {min_val}")
    if max_val is not None and num > max_val:
        raise ValueError(f"{name} must be <= {max_val}")
    return num


def _reject_forbidden_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in FORBIDDEN_KEYS:
                raise ValueError(f"forbidden field {k!r} in AI quota report")
            _reject_forbidden_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            _reject_forbidden_keys(item)


def format_duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    sec = int(round(seconds))
    if sec <= 0:
        return "now"
    if sec < 60:
        return f"{sec}s"
    minutes, _ = divmod(sec, 60)
    if minutes < 60:
        return f"{minutes}m"
    hours, rem_m = divmod(minutes, 60)
    if hours < 48:
        return f"{hours}h {rem_m}m" if rem_m else f"{hours}h"
    days, rem_h = divmod(hours, 24)
    return f"{days}d {rem_h}h" if rem_h else f"{days}d"


def format_ago(ts: float | None, now: float) -> str:
    if ts is None:
        return "never"
    delta = max(0.0, now - ts)
    if delta < 45:
        return "just now"
    return f"{format_duration(delta)} ago"


def _sanitize_item(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("each quota item must be an object")
    _reject_forbidden_keys(raw)
    unknown = set(raw) - ALLOWED_ITEM_KEYS
    if unknown:
        raise ValueError(f"unknown quota item fields: {', '.join(sorted(unknown))}")

    key = raw.get("key")
    if not isinstance(key, str) or not ITEM_KEY.fullmatch(key.strip()):
        raise ValueError(f"invalid quota item key {key!r}")
    key = key.strip()
    label = _clean_text(raw.get("label"), "item.label", 80, required=True)
    kind = raw.get("kind", "percent")
    if kind not in ITEM_KINDS:
        raise ValueError(f"item.kind must be one of {sorted(ITEM_KINDS)}")
    available = raw.get("available", True)
    if not isinstance(available, bool):
        raise ValueError("item.available must be a boolean")
    primary = raw.get("primary", True)
    if not isinstance(primary, bool):
        raise ValueError("item.primary must be a boolean")

    raw_rem = _clean_float(
        raw.get("raw_remaining_pct") if raw.get("raw_remaining_pct") is not None else raw.get("remaining_pct"),
        "item.raw_remaining_pct",
        min_val=0.0,
        max_val=100.0,
    )
    resets_at = _clean_float(raw.get("resets_at"), "item.resets_at", min_val=0.0, max_val=1e11)
    if resets_at is not None and resets_at <= 0:
        resets_at = None
    display_value = _clean_text(raw.get("display_value"), "item.display_value", 64) or "—"
    note = _clean_text(raw.get("note"), "item.note", 160) or ""

    return {
        "key": key,
        "label": label,
        "kind": kind,
        "available": available,
        "primary": primary,
        "raw_remaining_pct": round(raw_rem, 2) if raw_rem is not None else None,
        "resets_at": resets_at,
        "display_value": display_value,
        "note": note,
    }


def _sanitize_provider(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("each provider entry must be an object")
    _reject_forbidden_keys(raw)
    unknown = set(raw) - ALLOWED_PROVIDER_KEYS
    if unknown:
        raise ValueError(f"unknown provider fields: {', '.join(sorted(unknown))}")

    pid = _clean_slug(raw.get("id"), PROVIDER_ID, "provider.id")
    name = _clean_text(raw.get("name"), "provider.name", 64) or pid.capitalize()
    short = _clean_text(raw.get("short"), "provider.short", 8) or name[:1].upper()
    subtitle = _clean_text(raw.get("subtitle"), "provider.subtitle", 128)
    model = _clean_text(raw.get("model"), "provider.model", 128)
    plan = _clean_text(raw.get("plan"), "provider.plan", 64)
    credits_compact = _clean_text(raw.get("credits_compact"), "provider.credits_compact", 32)

    captured_at = _clean_float(raw.get("captured_at"), "provider.captured_at", min_val=0.0, max_val=1e11)
    quota_captured_at = _clean_float(
        raw.get("quota_captured_at"), "provider.quota_captured_at", min_val=0.0, max_val=1e11
    )
    if quota_captured_at is None:
        quota_captured_at = captured_at
    if captured_at is None:
        captured_at = quota_captured_at

    raw_items = raw.get("items")
    if raw_items is None:
        items: list[dict[str, Any]] = []
    elif isinstance(raw_items, list):
        if len(raw_items) > MAX_ITEMS_PER_PROVIDER:
            raise ValueError(f"provider {pid} has more than {MAX_ITEMS_PER_PROVIDER} items")
        items = [_sanitize_item(item) for item in raw_items]
    else:
        raise ValueError("provider.items must be a list")

    return {
        "id": pid,
        "name": name,
        "short": short,
        "subtitle": subtitle,
        "model": model,
        "plan": plan,
        "credits_compact": credits_compact,
        "captured_at": captured_at,
        "quota_captured_at": quota_captured_at,
        "items": items,
    }


def _evaluate_item(stored: dict[str, Any], now: float) -> dict[str, Any]:
    kind = stored.get("kind", "percent")
    available = bool(stored.get("available"))
    primary = bool(stored.get("primary", True))
    if kind != "percent" or not available or stored.get("raw_remaining_pct") is None:
        return {
            "key": stored["key"],
            "label": stored["label"],
            "kind": kind,
            "available": available,
            "primary": primary,
            "remaining_pct": None,
            "raw_remaining_pct": stored.get("raw_remaining_pct"),
            "used_pct": None,
            "resets_at": stored.get("resets_at"),
            "resets_in_text": "",
            "reset_passed": False,
            "display_value": stored.get("display_value") or "—",
            "note": stored.get("note") or "",
        }

    raw_rem = max(0.0, min(100.0, float(stored["raw_remaining_pct"])))
    resets_at = stored.get("resets_at")
    valid_resets_at = float(resets_at) if (isinstance(resets_at, (int, float)) and resets_at > 0) else None
    reset_passed = bool(valid_resets_at is not None and now >= valid_resets_at)
    effective_rem = 100.0 if reset_passed else raw_rem
    used_pct = max(0.0, min(100.0, 100.0 - effective_rem))

    if reset_passed:
        resets_in_text = f"reset {format_ago(valid_resets_at, now)}"
        note = f"Window expired ({resets_in_text}) — restored to 100%"
    elif valid_resets_at is not None:
        resets_in_text = f"resets in {format_duration(valid_resets_at - now)}"
        note = resets_in_text
    else:
        resets_in_text = ""
        note = stored.get("note") or ("Unused (no active window)" if raw_rem >= 100.0 else "")

    return {
        "key": stored["key"],
        "label": stored["label"],
        "kind": "percent",
        "available": True,
        "primary": primary,
        "remaining_pct": round(effective_rem, 1),
        "raw_remaining_pct": round(raw_rem, 1),
        "used_pct": round(used_pct, 1),
        "resets_at": valid_resets_at,
        "resets_in_text": resets_in_text,
        "reset_passed": reset_passed,
        "display_value": f"{round(effective_rem):.0f}%",
        "note": note,
    }


def _compute_reset_ready(primary_items: list[dict[str, Any]]) -> bool:
    pct_items = [
        it for it in primary_items
        if it.get("kind") == "percent"
        and it.get("available")
        and isinstance(it.get("remaining_pct"), (int, float))
    ]
    if not pct_items or not any(it.get("reset_passed") is True for it in pct_items):
        return False
    raw_vals = [
        float(it["raw_remaining_pct"])
        for it in pct_items
        if isinstance(it.get("raw_remaining_pct"), (int, float))
    ]
    eff_vals = [float(it["remaining_pct"]) for it in pct_items]
    if raw_vals and min(eff_vals) > min(raw_vals):
        return True
    timed_items = [it for it in pct_items if it.get("resets_at") is not None]
    return bool(timed_items) and all(it.get("reset_passed") is True for it in timed_items)


def _evaluate_provider(
    payload: dict[str, Any],
    *,
    source_host: str,
    reported_at: float,
    now: float,
    stale_seconds: int,
) -> dict[str, Any]:
    items = [_evaluate_item(it, now) for it in payload.get("items") or []]
    primary_items = [it for it in items if it.get("primary", True) and it.get("kind") == "percent" and it.get("available")]
    all_pct_items = [it for it in items if it.get("kind") == "percent" and it.get("available")]
    chosen = primary_items or all_pct_items
    pct_vals = [float(it["remaining_pct"]) for it in chosen if isinstance(it.get("remaining_pct"), (int, float))]
    bar_pct = min(pct_vals) if pct_vals else None
    reset_ready = _compute_reset_ready(chosen)

    captured_at = payload.get("captured_at")
    quota_captured_at = payload.get("quota_captured_at")
    effective_cap = quota_captured_at if quota_captured_at is not None else captured_at
    age_seconds = max(0.0, now - float(effective_cap)) if effective_cap is not None else None
    is_live = bool(captured_at is not None and (now - float(captured_at)) <= ACTIVE_THRESHOLD_SECONDS)
    is_stale = bool(stale_seconds > 0 and age_seconds is not None and age_seconds >= stale_seconds)

    return {
        "id": payload["id"],
        "name": payload["name"],
        "short": payload["short"],
        "state": "live" if is_live else ("idle" if bar_pct is not None else "unseen"),
        "captured_at": captured_at,
        "quota_captured_at": quota_captured_at,
        "age_seconds": round(age_seconds, 1) if age_seconds is not None else None,
        "is_stale": is_stale,
        "last_seen_text": format_ago(captured_at, now),
        "source_host": source_host,
        "reported_at": reported_at,
        "subtitle": payload.get("subtitle") or payload["name"],
        "model": payload.get("model"),
        "plan": payload.get("plan"),
        "bar_pct": bar_pct,
        "bar_text": f"{round(bar_pct):.0f}%" if bar_pct is not None else "—",
        "reset_ready": reset_ready,
        "credits_compact": payload.get("credits_compact"),
        "items": items,
    }


def _provider_regression_check(
    incoming: dict[str, Any],
    stored: dict[str, Any],
    now: float,
) -> tuple[str | None, bool]:
    """Compare incoming vs stored percent buckets.

    Returns (reject_reason_or_none, has_strictly_newer_window).
    Prevents a stale idle terminal on any host from regressing the fleet store
    back to an older reset cycle or lagging usage within the same active window.
    """
    stored_by_key = {
        it["key"]: it
        for it in (stored.get("items") or [])
        if isinstance(it, dict) and it.get("kind") == "percent" and it.get("available")
    }
    any_newer_window = False
    same_window_lag = False
    for it in (incoming.get("items") or []):
        if not isinstance(it, dict) or it.get("kind") != "percent" or not it.get("available"):
            continue
        prev = stored_by_key.get(it.get("key"))
        if not prev:
            continue
        in_reset = it.get("resets_at")
        pv_reset = prev.get("resets_at")
        in_rem = it.get("raw_remaining_pct")
        pv_rem = prev.get("raw_remaining_pct")

        if isinstance(pv_reset, (int, float)) and pv_reset > 0 and isinstance(in_reset, (int, float)) and in_reset > 0:
            if in_reset < pv_reset - 60.0:
                return ("rejected_stale_window", False)
            if pv_reset > now and in_reset <= now - 60.0:
                return ("rejected_stale_window", False)
            if in_reset > pv_reset + 60.0:
                any_newer_window = True
            elif abs(in_reset - pv_reset) <= 60.0 and pv_reset > now:
                if isinstance(in_rem, (int, float)) and isinstance(pv_rem, (int, float)) and in_rem > pv_rem + 0.25:
                    same_window_lag = True

    if same_window_lag and not any_newer_window:
        return ("rejected_stale_usage", False)
    return (None, any_newer_window)


class AiQuotaStore:
    """SQLite WAL store for monotonic fleet-wide AI quota telemetry."""

    def __init__(self, state_dir: str | Path) -> None:
        self.root = Path(state_dir) / "ai_quota"
        self.db_path = self.root / "ai_quota.sqlite3"

    def _ensure_dirs(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    @contextmanager
    def _connect(self, *, create: bool = True):
        if not create and not self.db_path.exists():
            yield None
            return
        self._ensure_dirs()
        created_now = not self.db_path.exists()
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            if created_now:
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS provider_quotas (
                    account_group TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    quota_captured_at REAL NOT NULL,
                    captured_at REAL NOT NULL,
                    source_host TEXT NOT NULL,
                    reported_at REAL NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (account_group, provider_id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS host_reports (
                    account_group TEXT NOT NULL,
                    source_host TEXT NOT NULL,
                    last_reported_at REAL NOT NULL,
                    providers_json TEXT NOT NULL,
                    PRIMARY KEY (account_group, source_host)
                )
                """
            )
            yield conn
        finally:
            conn.close()

    def report(
        self,
        providers: list[dict[str, Any]],
        *,
        source_host: str,
        account_group: str = DEFAULT_ACCOUNT_GROUP,
        now: float | None = None,
    ) -> dict[str, Any]:
        group = _clean_slug(account_group, GROUP_ID, "account_group")
        host = _clean_slug(source_host, HOST_ID, "source_host")
        if not isinstance(providers, list) or not providers:
            raise ValueError("providers must be a non-empty list")
        if len(providers) > MAX_PROVIDERS_PER_REPORT:
            raise ValueError(f"at most {MAX_PROVIDERS_PER_REPORT} providers per report")

        cleaned = [_sanitize_provider(p) for p in providers]
        seen_ids: set[str] = set()
        for item in cleaned:
            if item["id"] in seen_ids:
                raise ValueError(f"duplicate provider {item['id']!r} in report")
            seen_ids.add(item["id"])

        ts = time.time() if now is None else float(now)
        results: list[dict[str, Any]] = []
        reported_ids: list[str] = []

        with self._connect(create=True) as conn:
            assert conn is not None
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing_groups = {
                    row["account_group"]
                    for row in conn.execute("SELECT DISTINCT account_group FROM provider_quotas")
                }
                if group not in existing_groups and len(existing_groups) >= MAX_GROUPS:
                    raise ValueError(f"maximum number of account groups ({MAX_GROUPS}) reached")

                for prov in cleaned:
                    pid = prov["id"]
                    qcap = prov["quota_captured_at"]
                    cap = prov["captured_at"]
                    if qcap is None or cap is None:
                        results.append({"id": pid, "status": "skipped_unseen", "quota_captured_at": None})
                        continue

                    # Guard against skewed future clocks locking out the fleet store
                    max_allowed_ts = ts + 60.0
                    if qcap > max_allowed_ts:
                        qcap = max_allowed_ts
                        prov["quota_captured_at"] = qcap
                    if cap > max_allowed_ts:
                        cap = max_allowed_ts
                        prov["captured_at"] = cap

                    reported_ids.append(pid)
                    row = conn.execute(
                        "SELECT quota_captured_at, captured_at, source_host, payload_json FROM provider_quotas "
                        "WHERE account_group = ? AND provider_id = ?",
                        (group, pid),
                    ).fetchone()

                    newer_window = False
                    reject_reason = None
                    if row is not None:
                        try:
                            stored_payload = json.loads(row["payload_json"])
                        except Exception:
                            stored_payload = {}
                        reject_reason, newer_window = _provider_regression_check(prov, stored_payload, ts)

                    wants_update = (
                        row is None
                        or newer_window
                        or qcap > float(row["quota_captured_at"])
                        or (qcap == float(row["quota_captured_at"]) and cap > float(row["captured_at"]))
                    )
                    if row is not None and not wants_update:
                        results.append({
                            "id": pid,
                            "status": "kept_newer",
                            "quota_captured_at": float(row["quota_captured_at"]),
                            "stored_source_host": row["source_host"],
                        })
                        continue
                    if reject_reason is not None:
                        results.append({
                            "id": pid,
                            "status": reject_reason,
                            "quota_captured_at": float(row["quota_captured_at"]),
                            "stored_source_host": row["source_host"],
                        })
                        continue

                    payload_blob = json.dumps(prov, separators=(",", ":"))
                    conn.execute(
                        """
                        INSERT INTO provider_quotas (
                            account_group, provider_id, quota_captured_at, captured_at,
                            source_host, reported_at, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(account_group, provider_id) DO UPDATE SET
                            quota_captured_at = excluded.quota_captured_at,
                            captured_at = excluded.captured_at,
                            source_host = excluded.source_host,
                            reported_at = excluded.reported_at,
                            payload_json = excluded.payload_json
                        """,
                        (group, pid, qcap, cap, host, ts, payload_blob),
                    )
                    results.append({"id": pid, "status": "accepted", "quota_captured_at": qcap})

                conn.execute(
                    """
                    INSERT INTO host_reports (account_group, source_host, last_reported_at, providers_json)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(account_group, source_host) DO UPDATE SET
                        last_reported_at = excluded.last_reported_at,
                        providers_json = excluded.providers_json
                    """,
                    (group, host, ts, json.dumps(sorted(reported_ids), separators=(",", ":"))),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        return {
            "account_group": group,
            "source_host": host,
            "reported_at": ts,
            "results": results,
        }

    def snapshot(
        self,
        *,
        account_group: str = DEFAULT_ACCOUNT_GROUP,
        now: float | None = None,
        stale_seconds: int = DEFAULT_STALE_SECONDS,
    ) -> dict[str, Any]:
        group = _clean_slug(account_group, GROUP_ID, "account_group")
        ts = time.time() if now is None else float(now)

        providers: list[dict[str, Any]] = []
        hosts: list[dict[str, Any]] = []
        groups: list[str] = [group]

        with self._connect(create=False) as conn:
            if conn is not None:
                group_rows = conn.execute(
                    "SELECT DISTINCT account_group FROM provider_quotas ORDER BY account_group"
                ).fetchall()
                stored_groups = [r["account_group"] for r in group_rows]
                if stored_groups:
                    groups = stored_groups if group in stored_groups else sorted(set(stored_groups) | {group})

                rows = conn.execute(
                    "SELECT provider_id, source_host, reported_at, payload_json "
                    "FROM provider_quotas WHERE account_group = ?",
                    (group,),
                ).fetchall()
                for row in rows:
                    payload = json.loads(row["payload_json"])
                    providers.append(
                        _evaluate_provider(
                            payload,
                            source_host=row["source_host"],
                            reported_at=float(row["reported_at"]),
                            now=ts,
                            stale_seconds=stale_seconds,
                        )
                    )

                host_rows = conn.execute(
                    "SELECT source_host, last_reported_at, providers_json "
                    "FROM host_reports WHERE account_group = ? ORDER BY last_reported_at DESC",
                    (group,),
                ).fetchall()
                for hrow in host_rows:
                    last_rep = float(hrow["last_reported_at"])
                    hosts.append({
                        "host_id": hrow["source_host"],
                        "last_reported_at": last_rep,
                        "last_reported_text": format_ago(last_rep, ts),
                        "providers": json.loads(hrow["providers_json"]),
                    })

        providers.sort(key=lambda p: (PROVIDER_ORDER.get(p["id"], 50), p["id"]))
        known_pcts = [float(p["bar_pct"]) for p in providers if isinstance(p.get("bar_pct"), (int, float))]

        return {
            "schema_version": 1,
            "account_group": group,
            "generated_at": ts,
            "generated_iso": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "any_live": any(p.get("state") == "live" for p in providers),
            "lowest_pct": min(known_pcts) if known_pcts else None,
            "providers": providers,
            "hosts": hosts,
            "groups": groups,
        }

    def clear(self, provider_id: str, *, account_group: str = DEFAULT_ACCOUNT_GROUP) -> dict[str, Any]:
        group = _clean_slug(account_group, GROUP_ID, "account_group")
        pid = _clean_slug(provider_id, PROVIDER_ID, "provider_id")
        with self._connect(create=False) as conn:
            if conn is None:
                raise KeyError(f"Unknown provider {pid!r} in group {group!r}")
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "DELETE FROM provider_quotas WHERE account_group = ? AND provider_id = ?",
                    (group, pid),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            if cur.rowcount == 0:
                raise KeyError(f"Unknown provider {pid!r} in group {group!r}")
        return {"deleted": True, "account_group": group, "provider_id": pid}


# ---- CLI wiring ---------------------------------------------------------------------------------

def register_cli(commands) -> None:
    aiq = commands.add_parser("ai-quota", help="Fleet-wide passive AI model quota tracking")
    sub = aiq.add_subparsers(dest="ai_quota_command", required=True)

    show = sub.add_parser("show", help="Show merged fleet AI quotas (JSON)")
    show.add_argument("--group", default=DEFAULT_ACCOUNT_GROUP, help="Account group (default: personal)")

    rep = sub.add_parser("report", help="Report sanitized local AI quota JSON from file or stdin (-)")
    rep.add_argument("file", help="Path to report JSON file, or - for stdin")
    rep.add_argument("--group", default=None, help="Account group override (default: payload or personal)")
    rep.add_argument("--origin-host", default=None, help="Source host ID override")
    rep.add_argument("--origin-user", default=None, help="Origin user (metadata only, ignored)")
    rep.add_argument("--agent-id", default=None, help="Origin agent (metadata only, ignored)")

    clr = sub.add_parser("clear", help="Remove one stored provider record")
    clr.add_argument("provider_id", help="Provider ID (e.g. claude, agy, codex)")
    clr.add_argument("--group", default=DEFAULT_ACCOUNT_GROUP, help="Account group (default: personal)")


def run_cli(args, *, state_dir: str | Path) -> dict[str, Any]:
    store = AiQuotaStore(state_dir)
    if args.ai_quota_command == "show":
        return store.snapshot(account_group=args.group)
    if args.ai_quota_command == "clear":
        return store.clear(args.provider_id, account_group=args.group)
    if args.ai_quota_command == "report":
        if args.file == "-":
            raw_bytes = sys.stdin.buffer.read(MAX_HTTP_QUOTA_BODY_BYTES + 1)
        else:
            raw_bytes = Path(args.file).read_bytes()[: MAX_HTTP_QUOTA_BODY_BYTES + 1]
        if not raw_bytes:
            raise ValueError("AI quota report payload must not be empty")
        if len(raw_bytes) > MAX_HTTP_QUOTA_BODY_BYTES:
            raise ValueError("AI quota report payload exceeds maximum size")
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("AI quota report must be a JSON object")
        group = args.group or data.get("account_group") or DEFAULT_ACCOUNT_GROUP
        host = args.origin_host or data.get("source_host") or socket.gethostname().split(".")[0]
        providers = data.get("providers")
        return store.report(providers, source_host=host, account_group=group)
    raise ValueError(f"unknown ai-quota subcommand: {args.ai_quota_command}")
