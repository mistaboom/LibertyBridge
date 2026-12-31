"""Versioned public assets stay cacheable across page loads and safe across upgrades."""

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from libertybridge import web
from libertybridge.portal_assets import PortalAssets


class PortalAssetTests(unittest.TestCase):
    def test_cache_is_limited_to_exact_public_versions(self):
        client = TestClient(web.app, base_url="http://127.0.0.1")
        self.addCleanup(client.close)
        for name in ("mark.svg", "app.css", "forms.js"):
            with self.subTest(name=name):
                url = web.assets.urls[name]
                response = client.get(url)
                self.assertEqual(response.status_code, 200)
                self.assertIn("immutable", response.headers["cache-control"])
                self.assertEqual(response.headers["x-content-type-options"], "nosniff")
                self.assertNotIn("set-cookie", response.headers)
                self.assertEqual(response.content, (web.HERE / "static" / name).read_bytes())
                head = client.head(url)
                self.assertEqual(head.content, b"")
                self.assertEqual(head.headers["content-length"], str(len(response.content)))
                for old in ("/static/" + name, "/static/" + name + "?v=old"):
                    fallback = client.get(old)
                    self.assertEqual(fallback.headers["cache-control"], "no-store")
                    self.assertEqual(fallback.content, response.content)
        for response in (client.post(url), client.get("/static/unknown.js")):
            self.assertGreaterEqual(response.status_code, 400)
            self.assertEqual(response.headers["cache-control"], "no-store")

    def test_only_changed_files_need_a_new_url_after_install(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "controls.js").write_text("const value = 1;")
            (root / "shared.css").write_text("body { margin: 0; }")
            first = PortalAssets(root)
            (root / "controls.js").write_text("const value = 2;")
            second = PortalAssets(root)
            self.assertEqual(first.urls["shared.css"], second.urls["shared.css"])
            self.assertNotEqual(first.urls["controls.js"], second.urls["controls.js"])
