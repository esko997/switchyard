"""Stored static HTML pages and artifacts published by agents or the operator.

Layout under `<state_dir>/artifacts/` (directory 0700):
- `artifacts.sqlite3` (0600, SQLite WAL): metadata, stable project/slug uniqueness, revision counter,
  provenance (origin host, user, agent, source), and content SHA-256.
- `blobs/<id>.blob` (0600): exact file bytes, written atomically via temp file + rename.

Artifacts are kept until explicitly deleted (no automatic expiry). Size and total storage are bounded so
unbounded uploads cannot exhaust disk space. Every served HTML page is isolated in a CSP sandbox without
`allow-same-origin` by the web layer.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile
from typing import Any

MAX_ARTIFACT_BYTES = 5 * 1024 * 1024       # 5 MiB per artifact
MAX_TOTAL_BYTES = 512 * 1024 * 1024        # 512 MiB total across all stored artifacts
MAX_ARTIFACTS = 500
MAX_HTTP_ARTIFACT_BODY_BYTES = 8 * 1024 * 1024  # Covers JSON + base64 overhead for a 5 MiB file.
MAX_TAGS = 16

ARTIFACT_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
TAG = re.compile(r"[a-z0-9][a-z0-9._-]{0,47}\Z")
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
HOST_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
USER_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}\Z")
AGENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
SOURCES = frozenset({"mcp", "cli", "web"})

EXTENSION_TYPES = {
    ".html": "text/html",
    ".htm": "text/html",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".json": "application/json",
    ".md": "text/markdown",
    ".txt": "text/plain",
    ".css": "text/css",
    ".csv": "text/csv",
    ".pdf": "application/pdf",
}
ALLOWED_CONTENT_TYPES = frozenset(EXTENSION_TYPES.values())
TEXT_CONTENT_TYPES = frozenset({
    "text/html", "image/svg+xml", "application/json", "text/markdown", "text/plain", "text/css", "text/csv",
})
DEFAULT_EXTENSION = {
    "text/html": ".html",
    "image/svg+xml": ".svg",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "application/json": ".json",
    "text/markdown": ".md",
    "text/plain": ".txt",
    "text/css": ".css",
    "text/csv": ".csv",
    "application/pdf": ".pdf",
}

# Strict response security headers for serving stored artifacts.
# HTML is sandboxed WITHOUT `allow-same-origin` so scripts run in an opaque null origin and can never
# access Switchyard's operator session cookie, CSRF token, or /api/* endpoints.
HTML_SANDBOX_CSP = "sandbox allow-scripts allow-forms allow-downloads allow-popups; frame-ancestors 'self'"
SVG_SANDBOX_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'"
STATIC_VIEW_CSP = "default-src 'none'; frame-ancestors 'self'"
DOWNLOAD_CSP = "default-src 'none'"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clean_text(value: Any, name: str, limit: int, *, required: bool = True) -> str | None:
    if value is None:
        if required:
            raise ValueError(f"{name} is required")
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    stripped = value.strip()
    if required and not stripped:
        raise ValueError(f"{name} must not be empty")
    if len(stripped) > limit:
        raise ValueError(f"{name} exceeds {limit} characters")
    if any((ord(c) < 32 and c not in "\n\r\t") or ord(c) == 127 for c in stripped):
        raise ValueError(f"{name} contains control characters")
    return stripped or None


def _clean_line(value: Any, name: str, limit: int, *, required: bool = True) -> str | None:
    text = _clean_text(value, name, limit, required=required)
    if text is not None and any(c in "\n\r\t" for c in text):
        raise ValueError(f"{name} must be a single line")
    return text


def _clean_slug(value: Any, name: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a lowercase slug")
    cleaned = value.strip().lower()
    if not SLUG.fullmatch(cleaned):
        raise ValueError(f"{name} must be lowercase letters, digits and hyphens (1-64 chars)")
    return cleaned


def _clean_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_TAGS:
        raise ValueError(f"tags must be a list of at most {MAX_TAGS} strings")
    result: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            raise ValueError("each tag must be a string")
        cleaned = item.strip().lower()
        if not TAG.fullmatch(cleaned):
            raise ValueError(f"invalid tag {item!r}: use lowercase letters, digits, '.', '_' or '-' (max 48)")
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _clean_filename_and_type(filename: Any, content_type: Any) -> tuple[str, str]:
    ctype: str | None = None
    if content_type is not None and content_type != "":
        if not isinstance(content_type, str):
            raise ValueError("content_type must be a MIME type string")
        ctype = content_type.split(";", 1)[0].strip().lower()
        if ctype not in ALLOWED_CONTENT_TYPES:
            raise ValueError(f"unsupported content_type {ctype!r}; allowed: {', '.join(sorted(ALLOWED_CONTENT_TYPES))}")
    if filename is None or filename == "":
        ctype = ctype or "text/html"
        return "index" + DEFAULT_EXTENSION[ctype], ctype
    if not isinstance(filename, str):
        raise ValueError("filename must be a string")
    base = filename.strip()
    if "/" in base or "\\" in base or base in {".", ".."} or not FILENAME.fullmatch(base):
        raise ValueError("filename must be a simple name (letters, digits, '.', '_' or '-', no paths)")
    suffix = Path(base).suffix.lower()
    inferred = EXTENSION_TYPES.get(suffix)
    if inferred is None:
        raise ValueError(f"unsupported file extension {suffix!r}; allowed: {', '.join(sorted(EXTENSION_TYPES))}")
    if ctype is not None and ctype != inferred:
        raise ValueError(f"content_type {ctype!r} does not match filename extension {suffix!r} ({inferred})")
    return base, inferred


def decode_content(content: Any, *, encoding: str = "utf-8", content_type: str) -> bytes:
    """Validate and decode artifact content from text/base64 or raw bytes."""
    if encoding not in {"utf-8", "base64"}:
        raise ValueError("encoding must be 'utf-8' or 'base64'")
    if isinstance(content, bytes):
        raw = content
    elif isinstance(content, str):
        if encoding == "base64":
            try:
                raw = base64.b64decode(content.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError) as error:
                raise ValueError("content is not valid base64") from error
        else:
            if content_type not in TEXT_CONTENT_TYPES:
                raise ValueError(f"{content_type} requires encoding='base64'")
            raw = content.encode("utf-8")
    else:
        raise ValueError("content must be a string or bytes")
    if not raw:
        raise ValueError("artifact content must not be empty")
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"artifact exceeds maximum size ({MAX_ARTIFACT_BYTES // (1024 * 1024)} MiB)")
    if content_type in TEXT_CONTENT_TYPES:
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError(f"{content_type} content must be valid UTF-8") from error
    return raw


def response_headers_for(content_type: str, filename: str, *, download: bool = False) -> tuple[str, str, str, list[tuple[str, str]]]:
    """Return `(content_type_header, csp, frame_options, extra_headers)` for serving an artifact."""
    extra: list[tuple[str, str]] = []
    if download:
        safe = filename.replace('"', "").replace("\r", "").replace("\n", "")
        extra.append(("Content-Disposition", f'attachment; filename="{safe}"'))
        header_type = content_type + ("; charset=utf-8" if content_type in TEXT_CONTENT_TYPES else "")
        return header_type, DOWNLOAD_CSP, "DENY", extra
    if content_type == "text/html":
        return "text/html; charset=utf-8", HTML_SANDBOX_CSP, "SAMEORIGIN", extra
    if content_type == "image/svg+xml":
        return "image/svg+xml", SVG_SANDBOX_CSP, "SAMEORIGIN", extra
    if content_type in {"text/plain", "text/markdown", "text/css", "text/csv"}:
        return "text/plain; charset=utf-8", STATIC_VIEW_CSP, "SAMEORIGIN", extra
    if content_type == "application/json":
        return "application/json; charset=utf-8", STATIC_VIEW_CSP, "SAMEORIGIN", extra
    return content_type, STATIC_VIEW_CSP, "SAMEORIGIN", extra


def discover_public_base_url(state_dir: str | Path, *, lan_port: int = 8712) -> str | None:
    """Best-effort HTTPS Desk base URL from `SWITCHYARD_PUBLIC_URL` or `<state_dir>/tls/server.json`."""
    override = os.environ.get("SWITCHYARD_PUBLIC_URL", "").strip().rstrip("/")
    if override.startswith(("https://", "http://")):
        return override
    meta = Path(state_dir) / "tls" / "server.json"
    try:
        names = json.loads(meta.read_text(encoding="utf-8")).get("names") or []
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(names, list) or not names:
        return None
    # Prefer a DNS hostname (e.g. switchyard.example.lan) over a literal IP address.
    dns_names = [n for n in names if isinstance(n, str) and any(ch.isalpha() for ch in n)]
    host = dns_names[0] if dns_names else names[0]
    if not isinstance(host, str) or not host:
        return None
    literal = f"[{host}]" if ":" in host else host
    return f"https://{literal}:{lan_port}"


def _format_record(row: sqlite3.Row, *, base_url: str | None = None) -> dict[str, Any]:
    artifact_id = row["id"]
    path = f"/artifacts/{artifact_id}"
    download_path = f"/artifacts/{artifact_id}/download"
    desk_hash = f"#artifacts/{artifact_id}"
    record: dict[str, Any] = {
        "id": artifact_id,
        "title": row["title"],
        "project": row["project"],
        "slug": row["slug"],
        "filename": row["filename"],
        "content_type": row["content_type"],
        "size_bytes": row["size_bytes"],
        "sha256": row["sha256"],
        "revision": row["revision"],
        "notes": row["notes"],
        "tags": json.loads(row["tags"]),
        "origin_host": row["origin_host"],
        "origin_user": row["origin_user"],
        "agent_id": row["agent_id"],
        "source": row["source"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "path": path,
        "download_path": download_path,
        "desk_hash": desk_hash,
    }
    if base_url:
        record["url"] = base_url + path
        record["download_url"] = base_url + download_path
        record["desk_url"] = base_url + "/" + desk_hash
    return record


class ArtifactStore:
    """SQLite WAL metadata + atomic file blobs under `<state_dir>/artifacts/`."""

    def __init__(self, state_dir: str | Path, *, max_artifact_bytes: int = MAX_ARTIFACT_BYTES,
                 max_total_bytes: int = MAX_TOTAL_BYTES, max_artifacts: int = MAX_ARTIFACTS):
        self.state_dir = Path(state_dir)
        self.directory = self.state_dir / "artifacts"
        self.blobs_dir = self.directory / "blobs"
        self.max_artifact_bytes = max_artifact_bytes
        self.max_total_bytes = max_total_bytes
        self.max_artifacts = max_artifacts
        self.directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.blobs_dir.mkdir(mode=0o700, exist_ok=True)
        for path in (self.directory, self.blobs_dir):
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                raise ValueError("Artifact state must be an owned private directory")
            path.chmod(0o700)
        self.path = self.directory / "artifacts.sqlite3"
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise ValueError("Artifact store must be an owned private regular file")
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        db = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    project TEXT,
                    slug TEXT,
                    filename TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 1,
                    notes TEXT,
                    tags TEXT NOT NULL DEFAULT '[]',
                    origin_host TEXT,
                    origin_user TEXT,
                    agent_id TEXT,
                    source TEXT NOT NULL DEFAULT 'cli',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS artifacts_project_slug
                    ON artifacts(COALESCE(project, ''), slug) WHERE slug IS NOT NULL;
                CREATE INDEX IF NOT EXISTS artifacts_updated ON artifacts(updated_at DESC);
            """)
        finally:
            db.close()

    @contextmanager
    def _connect(self, *, write: bool = False):
        db = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA synchronous=NORMAL")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.commit()
        except BaseException:
            if write and db.in_transaction:
                db.rollback()
            raise
        finally:
            db.close()

    def _blob_path(self, artifact_id: str) -> Path:
        if not isinstance(artifact_id, str) or not ARTIFACT_ID.fullmatch(artifact_id):
            raise ValueError("invalid artifact ID")
        target = self.blobs_dir / f"{artifact_id}.blob"
        if target.parent != self.blobs_dir:
            raise ValueError("invalid artifact ID")
        return target

    def _write_blob(self, artifact_id: str, raw: bytes) -> None:
        target = self._blob_path(artifact_id)
        fd, temp_name = tempfile.mkstemp(prefix=".blob-", dir=self.blobs_dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, target)
        except BaseException:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

    def _base_url(self) -> str | None:
        return discover_public_base_url(self.state_dir)

    def publish(
        self,
        *,
        title: str,
        content: str | bytes,
        filename: str | None = None,
        content_type: str | None = None,
        encoding: str = "utf-8",
        project: str | None = None,
        slug: str | None = None,
        notes: str | None = None,
        tags: list[str] | None = None,
        origin_host: str | None = None,
        origin_user: str | None = None,
        agent_id: str | None = None,
        source: str = "cli",
    ) -> dict[str, Any]:
        clean_title = _clean_line(title, "title", 200, required=True)
        clean_project = _clean_slug(project, "project")
        clean_slug = _clean_slug(slug, "slug")
        clean_notes = _clean_text(notes, "notes", 4096, required=False)
        clean_tags = _clean_tags(tags)
        clean_filename, clean_type = _clean_filename_and_type(filename, content_type)
        if source not in SOURCES:
            raise ValueError("invalid artifact source")
        if origin_host is not None and not HOST_ID.fullmatch(origin_host):
            raise ValueError("invalid origin_host")
        if origin_user is not None and not USER_NAME.fullmatch(origin_user):
            raise ValueError("invalid origin_user")
        if agent_id is not None and not AGENT_ID.fullmatch(agent_id):
            raise ValueError("invalid agent_id")

        raw = decode_content(content, encoding=encoding, content_type=clean_type)
        if len(raw) > self.max_artifact_bytes:
            raise ValueError(f"artifact exceeds maximum size ({self.max_artifact_bytes} bytes)")
        digest = hashlib.sha256(raw).hexdigest()
        now = _now_iso()

        with self._connect(write=True) as db:
            existing = None
            if clean_slug is not None:
                existing = db.execute(
                    "SELECT * FROM artifacts WHERE COALESCE(project, '') = ? AND slug = ?",
                    (clean_project or "", clean_slug),
                ).fetchone()

            totals = db.execute("SELECT COUNT(*) AS count, COALESCE(SUM(size_bytes), 0) AS total FROM artifacts").fetchone()
            count = int(totals["count"])
            total_bytes = int(totals["total"])

            if existing is not None:
                artifact_id = existing["id"]
                new_total = total_bytes - int(existing["size_bytes"]) + len(raw)
                if new_total > self.max_total_bytes:
                    raise ValueError("artifact storage quota exceeded; delete older artifacts first")
                revision = int(existing["revision"]) + 1
                self._write_blob(artifact_id, raw)
                db.execute(
                    """UPDATE artifacts
                       SET title=?, filename=?, content_type=?, size_bytes=?, sha256=?, revision=?,
                           notes=?, tags=?, origin_host=?, origin_user=?, agent_id=?, source=?, updated_at=?
                       WHERE id=?""",
                    (clean_title, clean_filename, clean_type, len(raw), digest, revision,
                     clean_notes, json.dumps(clean_tags), origin_host, origin_user, agent_id, source, now, artifact_id),
                )
            else:
                if count >= self.max_artifacts:
                    raise ValueError(f"artifact count limit ({self.max_artifacts}) reached; delete older artifacts first")
                if total_bytes + len(raw) > self.max_total_bytes:
                    raise ValueError("artifact storage quota exceeded; delete older artifacts first")
                if clean_slug is not None:
                    candidate = f"{clean_project}--{clean_slug}" if clean_project else clean_slug
                    if db.execute("SELECT 1 FROM artifacts WHERE id = ?", (candidate,)).fetchone() is not None:
                        candidate = f"{candidate}-{secrets.token_hex(4)}"
                    artifact_id = candidate
                else:
                    suffix = secrets.token_hex(8)
                    artifact_id = f"{clean_project}--{suffix}" if clean_project else suffix
                self._write_blob(artifact_id, raw)
                db.execute(
                    """INSERT INTO artifacts
                       (id, title, project, slug, filename, content_type, size_bytes, sha256, revision,
                        notes, tags, origin_host, origin_user, agent_id, source, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (artifact_id, clean_title, clean_project, clean_slug, clean_filename, clean_type,
                     len(raw), digest, clean_notes, json.dumps(clean_tags),
                     origin_host, origin_user, agent_id, source, now, now),
                )
            row = db.execute("SELECT * FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()

        return _format_record(row, base_url=self._base_url())

    def list(self, *, project: str | None = None, tag: str | None = None) -> dict[str, Any]:
        clean_project = _clean_slug(project, "project") if project is not None else None
        clean_tag: str | None = None
        if tag is not None and tag != "":
            if not isinstance(tag, str) or not TAG.fullmatch(tag.strip().lower()):
                raise ValueError("invalid tag filter")
            clean_tag = tag.strip().lower()
        base_url = self._base_url()
        with self._connect() as db:
            if clean_project is not None:
                rows = db.execute(
                    "SELECT * FROM artifacts WHERE project = ? ORDER BY updated_at DESC, id ASC",
                    (clean_project,),
                ).fetchall()
            else:
                rows = db.execute("SELECT * FROM artifacts ORDER BY updated_at DESC, id ASC").fetchall()
            totals = db.execute("SELECT COUNT(*) AS count, COALESCE(SUM(size_bytes), 0) AS total FROM artifacts").fetchone()
            projects = [r[0] for r in db.execute(
                "SELECT DISTINCT project FROM artifacts WHERE project IS NOT NULL ORDER BY project ASC"
            ).fetchall()]
        items = [_format_record(row, base_url=base_url) for row in rows]
        if clean_tag is not None:
            items = [item for item in items if clean_tag in item["tags"]]
        return {
            "artifacts": items,
            "projects": projects,
            "total_count": int(totals["count"]),
            "total_bytes": int(totals["total"]),
            "max_artifact_bytes": self.max_artifact_bytes,
            "max_total_bytes": self.max_total_bytes,
        }

    def get(self, artifact_id: str) -> dict[str, Any]:
        self._blob_path(artifact_id)
        with self._connect() as db:
            row = db.execute("SELECT * FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
        if row is None:
            raise KeyError(f"Unknown artifact: {artifact_id}")
        return _format_record(row, base_url=self._base_url())

    def read_bytes(self, artifact_id: str) -> tuple[dict[str, Any], bytes]:
        blob = self._blob_path(artifact_id)
        record = self.get(artifact_id)
        try:
            raw = blob.read_bytes()
        except FileNotFoundError as error:
            raise KeyError(f"Artifact content missing: {artifact_id}") from error
        return record, raw

    def delete(self, artifact_id: str) -> dict[str, Any]:
        blob = self._blob_path(artifact_id)
        with self._connect(write=True) as db:
            row = db.execute("SELECT * FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
            if row is None:
                raise KeyError(f"Unknown artifact: {artifact_id}")
            db.execute("DELETE FROM artifacts WHERE id = ?", (artifact_id,))
        try:
            blob.unlink()
        except FileNotFoundError:
            pass
        return {"deleted": True, "id": artifact_id, "title": row["title"]}


def register_cli(commands: Any) -> None:
    artifact = commands.add_parser("artifact", help="Publish, list, inspect or delete stored HTML pages and artifacts")
    sub = artifact.add_subparsers(dest="artifact_command", required=True)

    publish = sub.add_parser("publish", help="Store a static HTML page or artifact (kept until deleted)")
    publish.add_argument("file", help="Path to the file to publish, or - to read raw bytes from stdin")
    publish.add_argument("--title", required=True, help="Human-readable title shown in the Desk")
    publish.add_argument("--project", help="Optional project slug (e.g. web-ui, docs)")
    publish.add_argument("--slug", help="Optional stable slug: republishing updates the same URL in place")
    publish.add_argument("--filename", help="Display/download filename (defaults to input basename or index.html)")
    publish.add_argument("--content-type", help="Optional MIME type override (must match extension)")
    publish.add_argument("--notes", help="Optional description or iteration notes")
    publish.add_argument("--tag", action="append", default=[], help="Optional tag (repeatable)")
    publish.add_argument("--origin-host", help="Origin registry host ID (supplied by switchyard-remote)")
    publish.add_argument("--origin-user", help="Origin username (supplied by switchyard-remote)")
    publish.add_argument("--agent-id", help="Origin agent ID (supplied by switchyard-remote)")

    listing = sub.add_parser("list", help="List stored artifacts (metadata only, newest first)")
    listing.add_argument("--project", help="Filter by project slug")
    listing.add_argument("--tag", help="Filter by tag")

    show = sub.add_parser("show", help="Show metadata and URLs for one artifact")
    show.add_argument("artifact_id")

    delete = sub.add_parser("delete", help="Permanently delete one artifact")
    delete.add_argument("artifact_id")


def run_cli(args: Any, *, state_dir: str | Path) -> dict[str, Any]:
    import sys

    store = ArtifactStore(state_dir)
    action = args.artifact_command
    if action == "publish":
        if args.file == "-":
            raw = sys.stdin.buffer.read(MAX_ARTIFACT_BYTES + 1)
            filename = args.filename or "index.html"
        else:
            path = Path(args.file)
            with path.open("rb") as stream:
                raw = stream.read(MAX_ARTIFACT_BYTES + 1)
            filename = args.filename or path.name
        if len(raw) > MAX_ARTIFACT_BYTES:
            raise ValueError(f"artifact exceeds maximum size ({MAX_ARTIFACT_BYTES // (1024 * 1024)} MiB)")
        return store.publish(
            title=args.title,
            content=raw,
            filename=filename,
            content_type=args.content_type,
            project=args.project,
            slug=args.slug,
            notes=args.notes,
            tags=args.tag or [],
            origin_host=args.origin_host,
            origin_user=args.origin_user,
            agent_id=args.agent_id,
            source="cli",
        )
    if action == "list":
        return store.list(project=args.project, tag=args.tag)
    if action == "show":
        try:
            return store.get(args.artifact_id)
        except KeyError as error:
            raise ValueError(str(error)) from None
    if action == "delete":
        try:
            return store.delete(args.artifact_id)
        except KeyError as error:
            raise ValueError(str(error)) from None
    raise ValueError(f"Unknown artifact command: {action}")

