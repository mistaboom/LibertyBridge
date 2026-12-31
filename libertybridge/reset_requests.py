"""In-person crew password recovery. A public request grants no access."""

from . import state
from .identity import check, login_name


def initialize(db):
    """Keep one outstanding request per crew account, never the submitted text."""
    db.execute("""CREATE TABLE IF NOT EXISTS password_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account INTEGER UNIQUE NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        requested TEXT NOT NULL
    )""")
    # Cover suspension, promotion, patrol closure, retained ledger references
    # and successful redemption of a code issued before the request.
    db.execute("""CREATE TRIGGER IF NOT EXISTS close_password_request
        AFTER UPDATE OF status,administrator,password_hash ON accounts
        WHEN NEW.status NOT IN ('pending','active') OR NEW.administrator IS NOT NULL
            OR NEW.password_hash IS NOT OLD.password_hash
        BEGIN
            DELETE FROM password_requests WHERE account=NEW.id;
        END""")


def submit(db, cfg, form):
    """Use the same public response for unknown, ineligible and duplicate requests."""
    username = login_name(form)
    check(3 <= len(username) <= 32, "Enter your username, 3–32 characters.")
    db.execute(
        """INSERT INTO password_requests(account,requested)
           SELECT id,? FROM crew_accounts a WHERE patrol=? AND username=?
             AND status IN ('pending','active') AND administrator IS NULL AND is_sample=0
             AND NOT EXISTS (SELECT 1 FROM password_requests WHERE account=a.id)""",
        (state.now(), cfg["patrol"], username),
    )


_PENDING = """FROM password_requests r JOIN crew_accounts a ON a.id=r.account
              WHERE a.patrol=? AND a.administrator IS NULL AND a.status IN ('pending','active')"""


def pending_count(db, cfg):
    """Count the same visible requests without preparing review tokens."""
    return db.execute("SELECT count(*) " + _PENDING, (cfg["patrol"],)).fetchone()[0]


def pending(db, cfg, account=None):
    """Bind the in-person ID check to the request and the displayed identity."""
    rows = db.execute(
        f"""SELECT a.id,a.full_name,a.username,r.requested,r.id AS request_id
            {_PENDING} AND (? IS NULL OR a.id=?) ORDER BY r.id""",
        (cfg["patrol"], account, account),
    )
    return tuple(dict(row, token=state.digest(repr(tuple(row)))) for row in rows)


def review(db, cfg, operator, form):
    """Validate the current request before dismissal or normal code issuance."""
    rows = pending(db, cfg, form.get("id", ""))
    check(
        len(rows) == 1 and rows[0]["token"] == form.get("request_token"),
        "This request changed or has already been handled. Refresh the inbox.",
        409,
    )
    if form["action"] == "dismiss-request":
        db.execute("DELETE FROM password_requests WHERE id=?", (rows[0]["request_id"],))
        state.audit(db, operator, f"Dismissed password reset request for account #{rows[0]['id']}")
