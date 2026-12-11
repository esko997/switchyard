"""Plain-Markdown filesystem notes store for Switchyard.

Each note is a single plain UTF-8 `.md` file inside a configurable directory
(`SWITCHYARD_NOTES_DIR` or `<state_dir>/notes` by default). No extra database
or sidecar files are created inside the notes directory, so the folder can be
backed up, edited in external Markdown tools (e.g. SilverBullet), or versioned
directly. Revisions are content-addressed (`sha256[:16]`) so external edits are
visible immediately and concurrent autosaves detect conflicts cleanly.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import secrets
import sys
from typing import Any

MAX_NOTE_BYTES = 1 * 1024 * 1024  # 1 MiB per Markdown note
MAX_HTTP_NOTE_BODY_BYTES = 1536 * 1024  # 1.5 MiB JSON request envelope
NOTE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_SLUG_STRIP_RE = re.compile(r"[^a-z0-9]+")


class NoteConflictError(ValueError):
    """Raised when `expected_revision` does not match the current on-disk note."""

    def __init__(self, message: str, *, current: dict[str, Any]):
        super().__init__(message)
        self.current = current


def resolve_notes_dir(state_dir: str | Path, notes_dir: str | Path | None = None) -> Path:
    if notes_dir is not None and str(notes_dir).strip():
        return Path(os.path.expanduser(str(notes_dir).strip())).resolve()
    env_dir = os.environ.get("SWITCHYARD_NOTES_DIR", "").strip()
    if env_dir:
        return Path(os.path.expanduser(env_dir)).resolve()
    return (Path(state_dir) / "notes").resolve()


def _clean_id(note_id: Any) -> str:
    if not isinstance(note_id, str):
        raise ValueError("Note ID must be a string")
    raw = note_id.strip().lower()
    if raw.endswith(".md"):
        raw = raw[:-3]
    if not NOTE_ID_RE.fullmatch(raw) or ".." in raw:
        raise ValueError("Note ID must match [a-z0-9][a-z0-9._-]{0,127}")
    return raw


def _slugify(value: str) -> str:
    slug = _SLUG_STRIP_RE.sub("-", value.strip().lower()).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)[:80].strip("-")
    if not slug or not slug[0].isalnum():
        slug = "note-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return slug


def _revision(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:16]


def _extract_title(note_id: str, text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            heading = stripped.lstrip("#").strip()
            if heading:
                return heading[:160]
        break
    return note_id.replace("-", " ").replace("_", " ").strip().capitalize() or note_id


def _extract_snippet(text: str) -> str:
    lines = text.splitlines()
    skipped_title = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if not skipped_title and stripped.startswith("#"):
            skipped_title = True
            continue
        cleaned = stripped.lstrip("#>-* ").strip()
        if cleaned:
            return cleaned[:160]
    return ""


def _iso_mtime(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


class NotesStore:
    """Direct plain-Markdown `.md` directory store with atomic writes and content-hash CAS."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()

    def _path_for(self, note_id: str) -> Path:
        clean = _clean_id(note_id)
        candidate = (self.root / f"{clean}.md").resolve()
        if candidate.parent != self.root:
            raise ValueError("Invalid note path")
        return candidate

    def _read_note_file(self, path: Path, *, include_content: bool) -> dict[str, Any]:
        st = path.stat()
        if st.st_size > MAX_NOTE_BYTES:
            raise ValueError(f"Note {path.name} exceeds {MAX_NOTE_BYTES} bytes")
        raw = path.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        note_id = path.stem.lower()
        base: dict[str, Any] = {
            "id": note_id,
            "filename": path.name,
            "title": _extract_title(note_id, text),
            "snippet": _extract_snippet(text),
            "size_bytes": len(raw),
            "updated_at": _iso_mtime(st.st_mtime),
            "revision": _revision(raw),
        }
        if include_content:
            base["content"] = text
        return base

    def _atomic_write(self, target: Path, raw: bytes) -> None:
        if len(raw) > MAX_NOTE_BYTES:
            raise ValueError(f"Note content exceeds maximum size ({MAX_NOTE_BYTES} bytes)")
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.root / f".sy-note-{secrets.token_hex(6)}.tmp"
        try:
            with open(tmp, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, target)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def list(self) -> dict[str, Any]:
        if not self.root.is_dir():
            return {"notes_dir": str(self.root), "notes": []}
        rows: list[tuple[float, dict[str, Any]]] = []
        for entry in self.root.iterdir():
            if entry.name.startswith(".") or not entry.name.endswith(".md"):
                continue
            if entry.is_symlink() or not entry.is_file():
                continue
            stem = entry.stem.lower()
            if not NOTE_ID_RE.fullmatch(stem):
                continue
            try:
                st = entry.stat()
                if st.st_size > MAX_NOTE_BYTES:
                    continue
                rows.append((st.st_mtime, self._read_note_file(entry, include_content=False)))
            except OSError:
                continue
        rows.sort(key=lambda item: (-item[0], item[1]["id"]))
        return {
            "notes_dir": str(self.root),
            "notes": [item[1] for item in rows],
        }

    def get(self, note_id: str) -> dict[str, Any]:
        path = self._path_for(note_id)
        if not path.is_file() or path.is_symlink():
            raise KeyError(f"Note not found: {note_id}")
        return self._read_note_file(path, include_content=True)

    def create(
        self,
        *,
        content: str = "",
        title: str | None = None,
        slug: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        if title is not None and (not isinstance(title, str) or len(title) > 200):
            raise ValueError("title must be a string of at most 200 characters")
        body = content
        clean_title = title.strip() if isinstance(title, str) and title.strip() else None
        if clean_title and not body.lstrip().startswith("#"):
            body = f"# {clean_title}\n\n{body}" if body else f"# {clean_title}\n\n"
        if slug is not None and str(slug).strip():
            note_id = _clean_id(slug)
            target = self._path_for(note_id)
            if target.exists():
                raise ValueError(f"Note already exists: {note_id}")
        else:
            seed = clean_title or _extract_title("", body) or ""
            base = _slugify(seed) if seed else "note-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            note_id = base
            target = self._path_for(note_id)
            suffix = 2
            while target.exists():
                note_id = f"{base[:115]}-{suffix}"
                target = self._path_for(note_id)
                suffix += 1
        raw = body.encode("utf-8")
        self._atomic_write(target, raw)
        return self._read_note_file(target, include_content=True)

    def update(
        self,
        note_id: str,
        content: str,
        *,
        expected_revision: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        path = self._path_for(note_id)
        if not path.is_file() or path.is_symlink():
            raise KeyError(f"Note not found: {note_id}")
        current = self._read_note_file(path, include_content=True)
        if expected_revision is not None:
            if not isinstance(expected_revision, str) or not expected_revision.strip():
                raise ValueError("expected_revision must be a nonempty string")
            if expected_revision.strip() != current["revision"]:
                raise NoteConflictError(
                    "Note was modified elsewhere; reload the latest version or save as a copy.",
                    current=current,
                )
        raw = content.encode("utf-8")
        if _revision(raw) == current["revision"]:
            return current
        self._atomic_write(path, raw)
        return self._read_note_file(path, include_content=True)

    def append(self, note_id: str, text: str, *, create_if_missing: bool = False) -> dict[str, Any]:
        if not isinstance(text, str) or not text:
            raise ValueError("text must be nonempty")
        path = self._path_for(note_id)
        if not path.is_file():
            if not create_if_missing:
                raise KeyError(f"Note not found: {note_id}")
            return self.create(slug=note_id, content=text if text.endswith("\n") else text + "\n")
        current = self._read_note_file(path, include_content=True)
        existing = current["content"]
        sep = "" if (not existing or existing.endswith("\n")) else "\n"
        ending = "" if text.endswith("\n") else "\n"
        return self.update(note_id, existing + sep + text + ending, expected_revision=current["revision"])

    def delete(self, note_id: str, *, expected_revision: str | None = None) -> dict[str, Any]:
        path = self._path_for(note_id)
        if not path.is_file() or path.is_symlink():
            raise KeyError(f"Note not found: {note_id}")
        if expected_revision is not None:
            current = self._read_note_file(path, include_content=True)
            if expected_revision.strip() != current["revision"]:
                raise NoteConflictError(
                    "Note was modified elsewhere before deletion.",
                    current=current,
                )
        clean = _clean_id(note_id)
        path.unlink()
        return {"ok": True, "id": clean, "deleted": True}


# ---- CLI wiring -------------------------------------------------------------------------------

def register_cli(commands) -> None:
    p = commands.add_parser("notes", help="Plain-Markdown notes stored in SWITCHYARD_NOTES_DIR or <state_dir>/notes")
    sub = p.add_subparsers(dest="notes_command", required=True)

    sub.add_parser("list", help="List all notes")

    show_p = sub.add_parser("show", help="Read one note")
    show_p.add_argument("note_id")
    show_p.add_argument("--raw", action="store_true", help="Print raw Markdown content instead of JSON")

    new_p = sub.add_parser("new", help="Create a new Markdown note")
    new_p.add_argument("--title", default=None, help="Initial note heading/title")
    new_p.add_argument("--slug", default=None, help="Explicit filename slug (without .md)")
    new_p.add_argument("--content", default=None, help="Initial Markdown content (or '-' to read stdin)")

    set_p = sub.add_parser("set", help="Overwrite a note's Markdown content")
    set_p.add_argument("note_id")
    set_p.add_argument("source", help="Path to local Markdown file, or '-' to read stdin")
    set_p.add_argument("--expected-revision", default=None)

    app_p = sub.add_parser("append", help="Append text to an existing note")
    app_p.add_argument("note_id")
    app_p.add_argument("text", help="Text to append, or '-' to read stdin")
    app_p.add_argument("--create", action="store_true", help="Create the note if it does not exist")

    del_p = sub.add_parser("delete", help="Delete a note")
    del_p.add_argument("note_id")


def run_cli(args, *, state_dir: str | Path, notes_dir: str | Path | None = None) -> dict[str, Any] | None:
    store = NotesStore(resolve_notes_dir(state_dir, notes_dir))
    cmd = args.notes_command
    if cmd == "list":
        return store.list()
    if cmd == "show":
        note = store.get(args.note_id)
        if args.raw:
            sys.stdout.write(note["content"])
            sys.stdout.flush()
            return None
        return note
    if cmd == "new":
        content = ""
        if args.content == "-":
            content = sys.stdin.read()
        elif args.content is not None:
            content = args.content
        return store.create(content=content, title=args.title, slug=args.slug)
    if cmd == "set":
        content = sys.stdin.read() if args.source == "-" else Path(args.source).read_text(encoding="utf-8")
        return store.update(args.note_id, content, expected_revision=args.expected_revision)
    if cmd == "append":
        text = sys.stdin.read() if args.text == "-" else args.text
        return store.append(args.note_id, text, create_if_missing=bool(args.create))
    if cmd == "delete":
        return store.delete(args.note_id)
    raise ValueError(f"Unknown notes command: {cmd!r}")
