CREATE TABLE IF NOT EXISTS settings (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    vessel TEXT NOT NULL,
    plan TEXT NOT NULL,
    patrol INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS terms (
    version INTEGER PRIMARY KEY, vessel TEXT NOT NULL, body TEXT NOT NULL, published TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY, name_key TEXT NOT NULL, full_name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY, patrol INTEGER NOT NULL, person INTEGER REFERENCES people,
    username TEXT NOT NULL, full_name TEXT NOT NULL, name_key TEXT NOT NULL,
    password_hash TEXT, created TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','active','suspended','denied','archived')),
    approved_by TEXT, approved_at TEXT,
    quota_mode TEXT NOT NULL DEFAULT 'standard' CHECK(quota_mode IN ('standard','custom','unlimited')),
    custom_bytes INTEGER CHECK(custom_bytes>=0),
    UNIQUE(patrol,username), UNIQUE(patrol,person)
);
CREATE TABLE IF NOT EXISTS acceptance (
    account INTEGER NOT NULL REFERENCES accounts, version INTEGER NOT NULL REFERENCES terms,
    accepted_at TEXT NOT NULL, method TEXT NOT NULL, signature TEXT NOT NULL,
    document BLOB, PRIMARY KEY(account,version)
);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY, account INTEGER NOT NULL REFERENCES accounts,
    browser_key TEXT NOT NULL, name TEXT NOT NULL, last_login TEXT NOT NULL,
    paused INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0,
    UNIQUE(account,browser_key)
);
CREATE TABLE IF NOT EXISTS sessions (
    session_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, account INTEGER REFERENCES accounts,
    device INTEGER REFERENCES devices, operator TEXT, expires INTEGER NOT NULL,
    CHECK(operator IS NULL OR account IS NULL)
);
CREATE TABLE IF NOT EXISTS administrators (
    username TEXT PRIMARY KEY COLLATE NOCASE,
    first_name TEXT NOT NULL, middle_name TEXT NOT NULL DEFAULT '', last_name TEXT NOT NULL,
    full_name TEXT NOT NULL, password_hash TEXT NOT NULL, created TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1))
);
CREATE TABLE IF NOT EXISTS password_setup (
    account INTEGER PRIMARY KEY REFERENCES accounts,
    token_hash TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, stamp TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy (
    id INTEGER PRIMARY KEY, category TEXT NOT NULL CHECK(category IN ('network','infrastructure')),
    address TEXT NOT NULL, label TEXT NOT NULL, UNIQUE(category,address)
);
-- Future collector input. Never populated from portal requests or by the policy simulator.
CREATE TABLE IF NOT EXISTS usage (
    person INTEGER NOT NULL REFERENCES people, device INTEGER NOT NULL REFERENCES devices,
    stamp TEXT NOT NULL, uploaded INTEGER NOT NULL CHECK(uploaded>=0),
    downloaded INTEGER NOT NULL CHECK(downloaded>=0), PRIMARY KEY(person,device,stamp)
);
CREATE INDEX IF NOT EXISTS time_index ON usage(stamp);
CREATE TABLE IF NOT EXISTS admin_people (
    username TEXT PRIMARY KEY COLLATE NOCASE REFERENCES administrators(username),
    person INTEGER UNIQUE NOT NULL REFERENCES people
);
CREATE TABLE IF NOT EXISTS patrol_archives (
    patrol INTEGER PRIMARY KEY, label TEXT NOT NULL, closed_at TEXT NOT NULL,
    closed_by TEXT NOT NULL, accounts INTEGER NOT NULL, agreements INTEGER NOT NULL,
    size INTEGER NOT NULL, sha256 TEXT NOT NULL, content BLOB NOT NULL
);
