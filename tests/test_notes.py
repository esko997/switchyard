"""Unit tests for plain-Markdown Switchyard Notes (store, CLI, HTTP auth/CAS, remote client)."""
from __future__ import annotations

import http.client
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

from switchyard.notes import NoteConflictError, NotesStore, run_cli
from switchyard.web import create_server


class NotesStoreTests(unittest.TestCase):
    def test_crud_external_edit_conflict_and_no_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            notes_dir = Path(tmp) / "switchyard-notes"
            store = NotesStore(notes_dir)

            self.assertEqual(store.list()["notes"], [])

            created = store.create(title="Weekend Ideas", content="Build a quiet notes tab.\n")
            self.assertEqual(created["id"], "weekend-ideas")
            self.assertEqual(created["filename"], "weekend-ideas.md")
            self.assertEqual(created["title"], "Weekend Ideas")
            self.assertIn("# Weekend Ideas", created["content"])

            # Duplicate title auto-suffixes cleanly
            created2 = store.create(title="Weekend Ideas", content="Second note\n")
            self.assertEqual(created2["id"], "weekend-ideas-2")

            # Verify plain .md files only (no dotfiles / DBs left behind)
            files = sorted(p.name for p in notes_dir.iterdir())
            self.assertEqual(files, ["weekend-ideas-2.md", "weekend-ideas.md"])

            # Update with matching revision
            updated = store.update("weekend-ideas", "# Weekend Ideas\n\nUpdated body.\n",
                                   expected_revision=created["revision"])
            self.assertNotEqual(updated["revision"], created["revision"])

            # External edit directly on disk (e.g. SilverBullet) is seen immediately
            (notes_dir / "weekend-ideas.md").write_text("# Weekend Ideas\n\nEdited in SilverBullet.\n", encoding="utf-8")
            with self.assertRaises(NoteConflictError) as ctx:
                store.update("weekend-ideas", "# Weekend Ideas\n\nStale phone edit.\n",
                             expected_revision=updated["revision"])
            self.assertIn("Edited in SilverBullet", ctx.exception.current["content"])

            # Append works cleanly
            appended = store.append("weekend-ideas", "- extra line")
            self.assertIn("- extra line", appended["content"])

            # Delete works
            res = store.delete("weekend-ideas-2")
            self.assertTrue(res["deleted"])
            self.assertEqual([n["id"] for n in store.list()["notes"]], ["weekend-ideas"])

    def test_rejects_path_traversal_and_invalid_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = NotesStore(Path(tmp))
            for bad in ("../escape", "a/b", ".hidden", "x" * 200):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        store.get(bad)
                    with self.assertRaises(ValueError):
                        store.create(slug=bad, content="nope")
            with self.assertRaises(ValueError):
                store.get("")


class NotesHTTPAndAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.notes_dir = self.root / "silverbullet-notes"
        self.catalog = Path(__file__).resolve().parents[1] / "catalogs" / "example.json"
        self.env_patch = patch.dict(os.environ, {"SWITCHYARD_NOTES_DIR": str(self.notes_dir)})
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

        self.server = create_server(self.catalog, port=0, state_dir=self.root / "state")
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.port = self.server.server_address[1]

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()

    def _req(self, method: str, path: str, body: dict | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": f"127.0.0.1:{self.port}", **(headers or {})}
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(raw))
        elif method == "POST":
            raw = b""
            hdrs["Content-Length"] = "0"
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
        conn.close()
        return resp.status, data

    def test_loopback_crud_conflict_and_read_key_can_edit_notes(self):
        st, body = self._req("POST", "/api/notes", {"title": "Scratch", "content": "Hello\n"})
        self.assertEqual(st, 201)
        note_id = body["id"]
        rev1 = body["revision"]

        st, listed = self._req("GET", "/api/notes")
        self.assertEqual(st, 200)
        self.assertEqual([n["id"] for n in listed["notes"]], [note_id])

        # Enroll and approve a `read` key, and verify it CAN edit notes (user requirement)
        import hashlib
        from switchyard.auth import Identity
        auth = self.server.auth
        assert auth is not None
        secret = "sy1_" + "a" * 43
        req = auth.create_enrollment(
            {"name": "phone", "user": "operator", "scope": "read",
             "key_sha256": hashlib.sha256(secret.encode("utf-8")).hexdigest()},
            source_address="127.0.0.1", leaf_sha256=None, base_url=f"http://127.0.0.1:{self.port}",
        )
        auth.approve(req["id"], Identity("operator", username="admin"))
        read_hdr = {"Authorization": f"Bearer {secret}"}

        st, updated = self._req("POST", f"/api/notes/{note_id}",
                                {"content": "# Scratch\n\nEdited from phone\n", "expected_revision": rev1},
                                headers=read_hdr)
        self.assertEqual(st, 200)
        self.assertIn("Edited from phone", updated["content"])

        # Stale expected_revision returns 409 with latest current note
        st, conflict = self._req("POST", f"/api/notes/{note_id}",
                                 {"content": "stale overwrite", "expected_revision": rev1},
                                 headers=read_hdr)
        self.assertEqual(st, 409)
        self.assertEqual(conflict["current"]["revision"], updated["revision"])

        # Read key can also delete a note
        st, deleted = self._req("POST", f"/api/notes/{note_id}/delete", {}, headers=read_hdr)
        self.assertEqual(st, 200)
        self.assertTrue(deleted["deleted"])

    def test_remote_client_notes_commands(self):
        remote_path = Path(__file__).resolve().parents[1] / "tools" / "switchyard-remote"
        loader = importlib.machinery.SourceFileLoader("switchyard_remote_notes_mod", str(remote_path))
        spec = importlib.util.spec_from_loader("switchyard_remote_notes_mod", loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        cfg = {
            "control": "operator@192.0.2.5",
            "switchyard": "/home/operator/.local/bin/switchyard",
            "mcp": "/home/operator/.local/bin/switchyard-mcp-remote",
            "host_id": "remote-a",
        }
        seen = []

        def fake_run(argv, *, input=None, **kwargs):
            seen.append((argv, input))
            return types.SimpleNamespace(returncode=0, stdout=b"")

        local_md = self.root / "draft.md"
        local_md.write_text("# Draft\n", encoding="utf-8")
        with patch.object(mod.subprocess, "run", side_effect=fake_run):
            self.assertEqual(mod.notes_cmd(cfg, ["list"]), 0)
            self.assertEqual(mod.notes_cmd(cfg, ["new", "--title", "Hello", "--content", "Body"]), 0)
            self.assertEqual(seen[-1][1], b"Body")
            self.assertEqual(mod.notes_cmd(cfg, ["set", "hello", str(local_md)]), 0)
            self.assertEqual(seen[-1][1], b"# Draft\n")
            self.assertEqual(mod.notes_cmd(cfg, ["append", "hello", "extra"]), 0)
            self.assertEqual(seen[-1][1], b"extra")
            self.assertEqual(mod.notes_cmd(cfg, ["delete", "hello"]), 0)


if __name__ == "__main__":
    unittest.main()
