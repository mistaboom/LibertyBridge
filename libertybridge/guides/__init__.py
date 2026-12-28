"""Local guides. External references are optional and never fetched by the server."""

from .android import ANDROID
from .apple import IPHONE, MAC
from .everyday import CONSOLES, MEDIA, START
from .model import SCOPES
from .pc import GAMES, WINDOWS

GUIDES = (START, IPHONE, ANDROID, WINDOWS, MAC, GAMES, CONSOLES, MEDIA)

__all__ = ["GUIDES", "SCOPES"]
