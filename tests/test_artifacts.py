"""Artifact store, sandboxed HTTP serving, MCP (local & remote) and CLI tests."""

import base64
from html.parser import HTMLParser
import http.client
import importlib.machinery
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import anyio
from mcp import ClientSession, StdioServerParameters, stdio_client

from switchyard.artifacts import (
    ArtifactStore,
    HTML_SANDBOX_CSP,
    SVG_SANDBOX_CSP,
    discover_public_base_url,
)
from switchyard.mcp_server import REMOTE_TOOLS, create_mcp
from switchyard.web import MAX_BODY_BYTES, create_server

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_CATALOG = ROOT / "catalogs" / "example.json"


class ArtifactStoreTests(unittest.TestCase):
    def test_publish_upsert_list_read_and_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            store = ArtifactStore(directory)
            html_v1 = "<!doctype html><html><body><h1>Mockup v1</h1></body></html>"
            first = store.publish(
                title="Layout Mockup",
                content=html_v1,
                filename="layout.html",
                project="alpha-app",
                slug="layout-ui",
                notes="First pass",
                tags=["UI", "Mockup", "ui"],
                origin_host="workstation-a",
                origin_user="operator",
                agent_id="agent-1",
                source="mcp",
            )
            self.assertEqual(first["id"], "alpha-app--layout-ui")
            self.assertEqual(first["revision"], 1)
            self.assertEqual(first["content_type"], "text/html")
            self.assertEqual(first["tags"], ["ui", "mockup"])
            self.assertEqual(first["path"], "/artifacts/alpha-app--layout-ui")
            self.assertEqual(first["download_path"], "/artifacts/alpha-app--layout-ui/download")
            self.assertEqual(first["desk_hash"], "#artifacts/alpha-app--layout-ui")
            self.assertEqual(first["origin_host"], "workstation-a")
            self.assertEqual(first["source"], "mcp")

            # Republishing with the same (project, slug) updates in place and keeps the URL.
            html_v2 = "<!doctype html><html><body><h1>Mockup v2</h1></body></html>"
            second = store.publish(
                title="Layout Mockup v2",
                content=html_v2,
                filename="layout.html",
                project="alpha-app",
                slug="layout-ui",
                notes="Updated spacing",
                tags=["ui"],
                origin_host="workstation-a",
                source="cli",
            )
            self.assertEqual(second["id"], first["id"])
            self.assertEqual(second["revision"], 2)
            self.assertEqual(second["created_at"], first["created_at"])
            self.assertEqual(second["title"], "Layout Mockup v2")

            record, raw = store.read_bytes(first["id"])
            self.assertEqual(record["revision"], 2)
            self.assertEqual(raw.decode("utf-8"), html_v2)

            # Binary PNG upload via base64.
            png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
            png = store.publish(
                title="Screenshot",
                content=base64.b64encode(png_bytes).decode("ascii"),
                filename="shot.png",
                encoding="base64",
                project="beta-app",
                tags=["screenshot"],
            )
            self.assertEqual(png["content_type"], "image/png")
            self.assertEqual(store.read_bytes(png["id"])[1], png_bytes)

            listed = store.list()
            self.assertEqual(listed["total_count"], 2)
            self.assertEqual(listed["projects"], ["alpha-app", "beta-app"])
            self.assertEqual(len(store.list(project="beta-app")["artifacts"]), 1)
            self.assertEqual(len(store.list(tag="screenshot")["artifacts"]), 1)

            deleted = store.delete(first["id"])
            self.assertTrue(deleted["deleted"])
            self.assertFalse((Path(directory) / "artifacts" / "blobs" / f"{first['id']}.blob").exists())
            with self.assertRaises(KeyError):
                store.get(first["id"])

    def test_public_url_discovery_prefers_dns_name_over_ip(self):
        with tempfile.TemporaryDirectory() as directory:
            tls_dir = Path(directory) / "tls"
            tls_dir.mkdir(mode=0o700)
            (tls_dir / "server.json").write_text(json.dumps({"names": ["192.0.2.10", "switchyard.example.lan"]}))
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SWITCHYARD_PUBLIC_URL", None)
                self.assertEqual(discover_public_base_url(directory), "https://switchyard.example.lan:8712")
                store = ArtifactStore(directory)
                item = store.publish(title="Hello", content="<h1>Hi</h1>", slug="hello")
                self.assertEqual(item["url"], "https://switchyard.example.lan:8712/artifacts/hello")
                self.assertEqual(item["desk_url"], "https://switchyard.example.lan:8712/#artifacts/hello")
            with patch.dict(os.environ, {"SWITCHYARD_PUBLIC_URL": "https://desk.example.test:9443/"}):
                self.assertEqual(discover_public_base_url(directory), "https://desk.example.test:9443")

    def test_validation_and_quotas(self):
        with tempfile.TemporaryDirectory() as directory:
            store = ArtifactStore(directory, max_artifact_bytes=1024, max_total_bytes=1500, max_artifacts=2)
            for kwargs in (
                {"title": "", "content": "<p>x</p>"},
                {"title": "Bad\nTitle", "content": "<p>x</p>"},
                {"title": "Empty", "content": ""},
                {"title": "Traversal", "content": "<p>x</p>", "filename": "../evil.html"},
                {"title": "Subdir", "content": "<p>x</p>", "filename": "a/b.html"},
                {"title": "Exe", "content": "x", "filename": "run.sh"},
                {"title": "Mismatch", "content": "<p>x</p>", "filename": "a.html", "content_type": "image/png"},
                {"title": "BinaryAsUtf8", "content": "notbase64", "filename": "a.png", "encoding": "utf-8"},
                {"title": "BadBase64", "content": "!!!", "filename": "a.png", "encoding": "base64"},
                {"title": "BadSlug", "content": "<p>x</p>", "slug": "UPPER CASE!"},
                {"title": "TooBig", "content": "x" * 1025},
            ):
                with self.subTest(kwargs=kwargs):
                    with self.assertRaises(ValueError):
                        store.publish(**kwargs)
            store.publish(title="One", content="a" * 900, slug="one")
            with self.assertRaises(ValueError):
                store.publish(title="ExceedQuota", content="b" * 700, slug="two")
            store.publish(title="Two", content="b" * 500, slug="two")
            with self.assertRaises(ValueError):
                store.publish(title="Three", content="c", slug="three")


class ArtifactHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.server = create_server(EXAMPLE_CATALOG, port=0, state_dir=self.temp.name)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def post_json(self, path: str, payload: dict):
        return self.request(
            "POST", path, json.dumps(payload).encode("utf-8"),
            {"Content-Type": "application/json", "Origin": self.origin},
        )

    def test_html_svg_and_download_sandbox_headers(self):
        # Desk HTML keeps strict frame-ancestors 'none' and adds frame-src 'self'.
        status, desk_headers, _ = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(desk_headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", desk_headers["Content-Security-Policy"])
        self.assertIn("frame-src 'self'", desk_headers["Content-Security-Policy"])

        # Publish an HTML page larger than MAX_BODY_BYTES (proves artifact upload limit works without raising other routes).
        large_html = "<!doctype html><html><body>" + ("<p>mockup</p>" * 12000) + "</body></html>"
        self.assertGreater(len(large_html.encode("utf-8")), MAX_BODY_BYTES)
        status, _, body = self.post_json("/api/artifacts", {
            "title": "Large Mockup",
            "content": large_html,
            "filename": "mockup.html",
            "project": "demo",
            "slug": "large-mockup",
            "tags": ["interactive"],
        })
        self.assertEqual(status, 201)
        created = json.loads(body)
        self.assertEqual(created["id"], "demo--large-mockup")

        # Existing routes still enforce MAX_BODY_BYTES with 413.
        status, _, _ = self.request(
            "POST", "/api/plans/migration", b"x" * (MAX_BODY_BYTES + 1),
            {"Content-Type": "application/json", "Origin": self.origin},
        )
        self.assertEqual(status, 413)

        # Direct view of HTML artifact is strictly sandboxed without allow-same-origin.
        status, headers, raw = self.request("GET", created["path"])
        self.assertEqual(status, 200)
        self.assertEqual(raw.decode("utf-8"), large_html)
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertEqual(headers["Content-Security-Policy"], HTML_SANDBOX_CSP)
        self.assertNotIn("allow-same-origin", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "SAMEORIGIN")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")

        # Download route forces attachment and denies framing.
        status, dl_headers, dl_raw = self.request("GET", created["download_path"])
        self.assertEqual(status, 200)
        self.assertEqual(dl_raw.decode("utf-8"), large_html)
        self.assertEqual(dl_headers["Content-Disposition"], 'attachment; filename="mockup.html"')
        self.assertEqual(dl_headers["Content-Security-Policy"], "default-src 'none'")
        self.assertEqual(dl_headers["X-Frame-Options"], "DENY")

        # SVG disables scripts in its sandbox CSP.
        status, _, body = self.post_json("/api/artifacts", {
            "title": "Icon",
            "content": '<svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>',
            "filename": "icon.svg",
            "slug": "icon",
        })
        self.assertEqual(status, 201)
        status, svg_headers, _ = self.request("GET", "/artifacts/icon")
        self.assertEqual(status, 200)
        self.assertEqual(svg_headers["Content-Security-Policy"], SVG_SANDBOX_CSP)
        self.assertNotIn("allow-scripts", svg_headers["Content-Security-Policy"])
        self.assertNotIn("allow-same-origin", svg_headers["Content-Security-Policy"])

        # List, get, and delete over HTTP.
        status, _, body = self.request("GET", "/api/artifacts")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["total_count"], 2)

        status, _, body = self.request("GET", "/api/artifacts/demo--large-mockup")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["title"], "Large Mockup")

        status, _, body = self.post_json("/api/artifacts/demo--large-mockup/delete", {})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["deleted"])
        self.assertEqual(self.request("GET", "/artifacts/demo--large-mockup")[0], 404)


class ArtifactMCPTests(unittest.IsolatedAsyncioTestCase):
    async def test_local_and_remote_mcp_artifact_tools(self):
        self.assertTrue({"artifact_publish", "artifact_list", "artifact_get", "artifact_delete"} <= REMOTE_TOOLS)
        with tempfile.TemporaryDirectory() as directory:
            # Test remote mode over official MCP SDK stdio client.
            parameters = StdioServerParameters(
                command=sys.executable,
                args=[
                    "-m", "switchyard.mcp_server",
                    "--catalog", str(EXAMPLE_CATALOG),
                    "--state-dir", directory,
                    "--remote",
                    "--origin-host", "source",
                    "--origin-user", "alice",
                    "--agent-id", "agent-42",
                ],
                cwd=ROOT,
            )
            with anyio.fail_after(20):
                async with stdio_client(parameters) as (reader, writer):
                    async with ClientSession(reader, writer) as session:
                        await session.initialize()
                        tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                        self.assertEqual(set(tools), set(REMOTE_TOOLS))

                        pub = await session.call_tool("artifact_publish", {
                            "title": "Remote Mockup",
                            "content": "<!doctype html><h1>From remote agent</h1>",
                            "project": "beta-app",
                            "slug": "remote-mockup",
                            "tags": ["ui"],
                        })
                        self.assertFalse(pub.isError)
                        record = pub.structuredContent
                        self.assertEqual(record["id"], "beta-app--remote-mockup")
                        self.assertEqual(record["origin_host"], "source")
                        self.assertEqual(record["origin_user"], "alice")
                        self.assertEqual(record["agent_id"], "agent-42")
                        self.assertEqual(record["source"], "mcp")

                        listed = await session.call_tool("artifact_list", {"project": "beta-app"})
                        self.assertFalse(listed.isError)
                        self.assertEqual(len(listed.structuredContent["artifacts"]), 1)

                        got = await session.call_tool("artifact_get", {"artifact_id": "beta-app--remote-mockup"})
                        self.assertFalse(got.isError)
                        self.assertEqual(got.structuredContent["title"], "Remote Mockup")

                        deleted = await session.call_tool("artifact_delete", {"artifact_id": "beta-app--remote-mockup"})
                        self.assertFalse(deleted.isError)
                        self.assertTrue(deleted.structuredContent["deleted"])

            # Local create_mcp also exposes artifact tools.
            local_mcp = create_mcp(EXAMPLE_CATALOG, state_dir=directory)
            local_names = {tool.name for tool in await local_mcp.list_tools()}
            self.assertTrue({"artifact_publish", "artifact_list", "artifact_get", "artifact_delete"} <= local_names)


class ArtifactCLITests(unittest.TestCase):
    def test_cli_publish_file_and_stdin_and_remote_client(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "board.html"
            sample.write_text("<!doctype html><title>Board</title><p>Hello</p>", encoding="utf-8")

            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            pub = subprocess.run(
                [sys.executable, "-m", "switchyard.cli", "--state-dir", str(root / "state"),
                 "artifact", "publish", str(sample), "--title", "Board", "--project", "demo", "--slug", "board", "--tag", "mockup"],
                capture_output=True, text=True, env=env, check=True,
            )
            record = json.loads(pub.stdout)
            self.assertEqual(record["id"], "demo--board")
            self.assertEqual(record["filename"], "board.html")

            # Stdin publish (how switchyard-remote streams bytes over SSH).
            stdin_pub = subprocess.run(
                [sys.executable, "-m", "switchyard.cli", "--state-dir", str(root / "state"),
                 "artifact", "publish", "-", "--title", "Board v2", "--project", "demo", "--slug", "board",
                 "--filename", "board.html", "--origin-host", "source", "--origin-user", "bob"],
                input=b"<!doctype html><p>v2</p>", capture_output=True, env=env, check=True,
            )
            v2 = json.loads(stdin_pub.stdout.decode("utf-8"))
            self.assertEqual(v2["revision"], 2)
            self.assertEqual(v2["origin_host"], "source")
            self.assertEqual(v2["origin_user"], "bob")

            # Verify switchyard-remote reads local file and pipes raw bytes to ssh stdin.
            loader = importlib.machinery.SourceFileLoader("switchyard_remote_artifacts", str(ROOT / "tools/switchyard-remote"))
            remote = loader.load_module()
            config_file = root / "remote.json"
            config_file.write_text(json.dumps({
                "control": "op@192.0.2.5",
                "switchyard": "/home/op/.local/bin/switchyard",
                "mcp": "/home/op/.local/bin/switchyard-mcp-remote",
                "host_id": "workstation",
            }))
            captured = {}

            def fake_run(argv, **kwargs):
                captured["argv"] = argv
                captured["input"] = kwargs.get("input")
                return subprocess.CompletedProcess(argv, 0)

            with patch.dict(os.environ, {"SWITCHYARD_REMOTE_CONFIG": str(config_file)}), \
                 patch.object(remote.subprocess, "run", side_effect=fake_run):
                code = remote.main(["artifact", "publish", str(sample), "--title", "Board", "--project", "demo", "--slug", "board"])
            self.assertEqual(code, 0)
            self.assertEqual(captured["input"], sample.read_bytes())
            self.assertIn("--origin-host", captured["argv"][-1])
            self.assertIn("workstation", captured["argv"][-1])
            self.assertIn("board.html", captured["argv"][-1])


class ArtifactMarkupTests(unittest.TestCase):
    def test_artifacts_tab_and_sandboxed_iframe_markup(self):
        class Elements(HTMLParser):
            def __init__(self):
                super().__init__()
                self.elements = []

            def handle_starttag(self, tag, attrs):
                self.elements.append((tag, dict(attrs)))

        static = ROOT / "switchyard" / "static"
        parser = Elements()
        parser.feed((static / "index.html").read_text())
        by_id = {attrs["id"]: (tag, attrs) for tag, attrs in parser.elements if "id" in attrs}
        self.assertEqual(by_id["tab-artifacts"][1]["aria-controls"], "panel-artifacts")
        self.assertEqual(by_id["panel-artifacts"][1]["aria-labelledby"], "tab-artifacts")
        self.assertIn("hidden", by_id["panel-artifacts"][1])
        self.assertIn("hidden", by_id["artifact-preview-panel"][1])
        tag, iframe_attrs = by_id["artifact-preview-frame"]
        self.assertEqual(tag, "iframe")
        sandbox = iframe_attrs.get("sandbox", "")
        self.assertIn("allow-scripts", sandbox)
        self.assertNotIn("allow-same-origin", sandbox)
        self.assertNotIn("innerHTML", (static / "app.js").read_text())


if __name__ == "__main__":
    unittest.main()
