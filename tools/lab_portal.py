"""Drive the portal in process, with no listening socket or external HTTP client.

Use an initialized, empty database in an explicit temporary LIBERTYBRIDGE_DATA
directory. The caller owns its lifetime. Only operator bootstrap writes directly
to the database. All crew and policy changes use the normal forms.
"""

import os
import secrets
from contextlib import ExitStack

from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from libertybridge import admins, captive, state, web

_ORIGIN = "http://127.0.0.1:8787"
_DASHBOARD = "/dashboard"
_LAB_PORTAL = "https://portal.example/"
_CAPPORT = "/captive-portal/api"


def captive_app(policy, attachment, *, healthy):
    """Create an in-process API for one trusted observation, separate from web.app."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    @app.get(_CAPPORT)
    def status(request: Request):
        if request.scope["scheme"] != "https":
            return Response(status_code=400, headers={"Cache-Control": "no-store"})
        return captive.response(policy, attachment, healthy=healthy, portal_url=_LAB_PORTAL)

    return app


def check_capport(policy, mac, device=None, *, blocked, remaining=None, healthy=True):
    """Check the complete wire response for an independently observed virtual peer."""
    attachment = captive.Attachment(mac, device)
    app = captive_app(policy, attachment, healthy=healthy)
    with TestClient(app, base_url=_LAB_PORTAL, follow_redirects=False) as client:
        result = client.get(_CAPPORT, headers={"Accept": captive.MEDIA_TYPE})
    expected = {"captive": blocked, "user-portal-url": _LAB_PORTAL}
    if remaining is not None:
        expected["bytes-remaining"] = remaining
    if (
        result.status_code != 200
        or result.headers.get("content-type") != captive.MEDIA_TYPE
        or result.headers.get("cache-control") != "no-store"
        or result.json() != expected
    ):
        raise RuntimeError("Captive portal API disagrees with the simulated connection.")


class Portal:
    """Separate browser sessions for the administrator and every lab device."""

    def __init__(self):
        self._stack = ExitStack()
        self._devices = {}
        self._signups = {}
        self._passwords = {}
        self._database = None

    def __enter__(self):
        if (
            not os.environ.get("LIBERTYBRIDGE_DATA")
            or not state.location().is_file()
            or web.CREW_HOST
        ):
            raise RuntimeError("The lab requires an initialized disposable portal database.")
        self._database = state.location()
        username = "lab-operator"
        password = secrets.token_urlsafe()
        with state.database(write=True) as db:
            if db.execute(
                "SELECT 1 FROM accounts UNION ALL SELECT 1 FROM administrators LIMIT 1"
            ).fetchone():
                raise RuntimeError("Refusing to use a populated portal database.")
            admins.bootstrap(
                db,
                dict(
                    first_name="Lab",
                    last_name="Operator",
                    username=username,
                    password=password,
                    confirm=password,
                ),
            )
        try:
            self._admin = self._browser()
            # Stop at the redirect. Following it would enroll an operator device.
            self._post(self._admin, "/login", _DASHBOARD, username=username, password=password)
            return self
        except BaseException:
            self._stack.close()
            raise

    def __exit__(self, *exc):
        self._database = None
        self._devices.clear()
        self._signups.clear()
        self._passwords.clear()
        return self._stack.__exit__(*exc)

    def _check_database(self):
        if self._database != state.location():
            raise RuntimeError("The lab database changed or the portal is closed.")

    def _browser(self):
        self._check_database()
        client = TestClient(web.app, base_url=_ORIGIN, follow_redirects=False)
        self._stack.callback(client.close)
        client.get("/").raise_for_status()
        return client

    def _session(self, client):
        self._check_database()
        with state.database() as db:
            session = web.session(db, client.cookies[web.session_cookie])
        if not session:
            raise RuntimeError("Lab browser session ended.")
        return session

    def _post(self, client, path, redirect, **fields):
        response = client.post(
            path,
            headers={"Origin": _ORIGIN},
            data={"csrf": self._session(client)["csrf"], **fields},
        )
        if response.status_code != 303 or response.headers.get("location") != redirect:
            raise RuntimeError(
                f"Lab form {path} returned unexpected status {response.status_code}."
            )

    def _remember(self, client):
        session = self._session(client)
        device = session["device"]
        if not device or not session["account"] or session["operator"]:
            raise RuntimeError("Expected an ordinary crew device.")
        self._devices[device] = client
        self.dashboard(device)
        return device

    def signup(self, username: str) -> int:
        """Register and sign as a new member. Return the pending account number."""
        client = self._browser()
        password = secrets.token_urlsafe()
        last = f"Member {len(self._signups) + 1}"
        with state.database() as db:
            version = state.config(db)["terms"]["version"]
        self._post(
            client,
            "/join",
            _DASHBOARD,
            username=username,
            first_name="Lab",
            last_name=last,
            password=password,
            confirm=password,
            version=version,
            agree="yes",
            method="typed",
            typed=f"Lab {last}",
        )
        account = self._session(client)["account"]
        self._signups[account] = self._remember(client)
        self._passwords[username] = password
        return account

    def signup_device(self, account_id: int) -> int:
        return self._signups[account_id]

    def login(self, username: str) -> int:
        """Sign in with a fresh browser profile and return the new device ID."""
        client = self._browser()
        self._post(
            client, "/login", _DASHBOARD, username=username, password=self._passwords[username]
        )
        return self._remember(client)

    def dashboard(self, device_id: int) -> str:
        self._check_database()
        return self._devices[device_id].get(_DASHBOARD).raise_for_status().text

    def _review(self, account, action, **fields):
        self._post(
            self._admin,
            "/admin/review",
            "/admin/people?saved=1",
            id=account,
            action=action,
            **fields,
        )

    def approve(self, account_id: int):
        self._review(account_id, "approve", verified="yes")

    def suspend(self, account_id: int):
        self._review(account_id, "suspend")

    def restore(self, account_id: int):
        self._review(account_id, "restore")

    def allowance(self, account_id: int, amount: str | None):
        """Use decimal GB strings for custom limits and None for unlimited."""
        if amount is None:
            self._review(account_id, "quota", mode="unlimited")
        else:
            self._review(account_id, "quota", mode="custom", amount=amount)

    def _device(self, device, action):
        self._post(self._devices[device], "/device", _DASHBOARD, id=device, action=action)

    def pause(self, device_id: int, paused=True):
        self._device(device_id, "pause" if paused else "resume")

    def remove(self, device_id: int):
        self._device(device_id, "forget")

    def _policy(self, category, address):
        self._post(
            self._admin,
            "/admin/settings",
            "/admin/network?saved=1",
            action=category,
            label=f"Lab {category}",
            address=address,
        )

    def network(self, cidr: str):
        self._policy("network", cidr)

    def infrastructure(self, mac: str):
        self._policy("infrastructure", mac)

    def publish(self):
        self._check_database()
        with state.database() as db:
            terms = state.config(db)["terms"]
        self._post(
            self._admin,
            "/admin/settings",
            "/admin/agreement?saved=1",
            action="publish",
            version=terms["version"],
            vessel=terms["vessel"],
            publish="yes",
            body=f"Lab agreement revision {terms['version'] + 1}",
        )

    def accept(self, device_id: int):
        client = self._devices[device_id]
        account = self._session(client)["account"]
        with state.database() as db:
            name = db.execute("SELECT full_name FROM accounts WHERE id=?", (account,)).fetchone()[0]
            version = state.config(db)["terms"]["version"]
        self._post(
            client, "/accept", _DASHBOARD, agree="yes", method="typed", typed=name, version=version
        )

    def administrator_device(self):
        self._check_database()
        self._admin.get(_DASHBOARD).raise_for_status()
        device = self._session(self._admin)["device"]
        if not device:
            raise RuntimeError("Expected a personal administrator device.")
        self._devices[device] = self._admin
        return device

    def end_patrol(self):
        self._check_database()
        with state.database() as db:
            patrol = state.config(db)["patrol"]
        self._post(
            self._admin,
            "/admin/settings",
            "/admin/patrol?saved=1",
            action="retire",
            current=str(patrol),
            confirm="END PATROL",
        )
        self._admin.get("/admin").raise_for_status()
