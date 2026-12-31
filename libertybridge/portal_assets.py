"""Public portal assets, keyed by the exact bytes in this installation."""

from hashlib import sha256
from pathlib import Path

from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles

MEDIA_TYPES = {".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml"}


class PortalAssets(StaticFiles):
    """Read small public assets once per portal process, never on page render."""

    def __init__(self, directory: Path):
        super().__init__(directory=directory)
        self.urls = {}
        self._files = {}
        for file in directory.iterdir():
            if file.suffix not in MEDIA_TYPES or file.is_symlink() or not file.is_file():
                continue
            data = file.read_bytes()
            version = "v=" + sha256(data).hexdigest()[:24]
            self.urls[file.name] = f"/static/{file.name}?{version}"
            self._files[file.name, version.encode()] = (data, MEDIA_TYPES[file.suffix])

    async def get_response(self, path, scope):
        asset = self._files.get((path, scope.get("query_string", b"")))
        if asset and scope["method"] in ("GET", "HEAD"):
            data, media_type = asset
            return Response(
                data if scope["method"] == "GET" else b"",
                media_type=media_type,
                headers={
                    "Content-Length": str(len(data)),
                    "Cache-Control": "private, max-age=31536000, immutable",
                },
            )
        # Old pages, unversioned links, unknown paths and unsupported methods
        # retain normal static file handling without the long cache lifetime.
        return await super().get_response(path, scope)
