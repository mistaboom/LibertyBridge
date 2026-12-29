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
-- Collector input. Never populated from portal requests or by the policy simulator.
CREATE TABLE IF NOT EXISTS usage (
    person INTEGER NOT NULL REFERENCES people, device INTEGER NOT NULL REFERENCES devices,
    stamp TEXT NOT NULL, uploaded INTEGER NOT NULL CHECK(uploaded>=0),
    downloaded INTEGER NOT NULL CHECK(downloaded>=0), PRIMARY KEY(person,device,stamp)
);
-- Cycle totals can be read without looking up every ledger row by rowid.
CREATE INDEX IF NOT EXISTS usage_timeline ON usage(stamp,uploaded,downloaded);
CREATE TABLE IF NOT EXISTS admin_people (
    username TEXT PRIMARY KEY COLLATE NOCASE REFERENCES administrators(username),
    person INTEGER UNIQUE NOT NULL REFERENCES people
);
CREATE TABLE IF NOT EXISTS patrol_archives (
    patrol INTEGER PRIMARY KEY, label TEXT NOT NULL, closed_at TEXT NOT NULL,
    closed_by TEXT NOT NULL, accounts INTEGER NOT NULL, agreements INTEGER NOT NULL,
    size INTEGER NOT NULL, sha256 TEXT NOT NULL, content BLOB NOT NULL
);

-- No traffic control or observation on installation. The independent workers
-- publish their own heartbeats. No raw packet, destination or URL column.
CREATE TABLE IF NOT EXISTS traffic_state (
    id INTEGER PRIMARY KEY CHECK(id=1),
    requested TEXT NOT NULL DEFAULT 'monitor' CHECK(requested IN ('monitor','quota','block')),
    mode TEXT NOT NULL DEFAULT 'monitor' CHECK(mode IN ('monitor','quota','block','unknown')),
    capture INTEGER NOT NULL DEFAULT 0, controller INTEGER NOT NULL DEFAULT 0,
    drops INTEGER NOT NULL DEFAULT 0, unsupported INTEGER NOT NULL DEFAULT 0,
    fault INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO traffic_state(id) VALUES(1);
CREATE TABLE IF NOT EXISTS traffic_requests (
    device INTEGER PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    address TEXT NOT NULL, port INTEGER NOT NULL, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_links (
    device INTEGER PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    vlan INTEGER NOT NULL, mac TEXT NOT NULL, address TEXT NOT NULL,
    UNIQUE(vlan,mac), UNIQUE(vlan,address)
);
-- An owner requests a MAC. Only the meter can establish its traffic link.
CREATE TABLE IF NOT EXISTS manual_devices (
    device INTEGER PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    vlan INTEGER NOT NULL CHECK(vlan BETWEEN 0 AND 4094),
    mac TEXT NOT NULL UNIQUE
);
-- All revocation paths release the address, including password and patrol resets.
CREATE TRIGGER IF NOT EXISTS release_manual_device
AFTER UPDATE OF revoked ON devices WHEN NEW.revoked=1
BEGIN
    DELETE FROM manual_devices WHERE device=NEW.id;
    DELETE FROM traffic_links WHERE device=NEW.id;
END;
CREATE TABLE IF NOT EXISTS traffic_hours (
    patrol INTEGER NOT NULL, window TEXT NOT NULL, stamp TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('unassigned','infrastructure','assigned')),
    service TEXT NOT NULL, uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL,
    PRIMARY KEY(patrol,window,category,service)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS observed_cycle ON traffic_hours(stamp);
CREATE TABLE IF NOT EXISTS traffic_anchors (
    device INTEGER PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    person INTEGER NOT NULL, window TEXT NOT NULL, stamp TEXT NOT NULL,
    FOREIGN KEY(person,device,stamp) REFERENCES usage(person,device,stamp) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS traffic_settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    hardware_only INTEGER NOT NULL DEFAULT 1 CHECK(hardware_only IN (0,1))
);
INSERT OR IGNORE INTO traffic_settings(id) VALUES(1);

-- Prompt scope is independent of the bridge's internet policy.
CREATE TABLE IF NOT EXISTS portal_settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    mode TEXT NOT NULL DEFAULT 'off' CHECK(mode IN ('off','test','on')),
    mac TEXT NOT NULL DEFAULT '',
    CHECK((mode='test' AND length(mac)=17 AND mac=lower(mac)) OR (mode<>'test' AND mac=''))
);
INSERT OR IGNORE INTO portal_settings(id) VALUES(1);

-- Short-lived observations for the direct HTTPS captive portal API.
CREATE TABLE IF NOT EXISTS portal_peers (
    address TEXT NOT NULL, port INTEGER NOT NULL, vlan INTEGER NOT NULL,
    mac TEXT NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY(address,port)
) WITHOUT ROWID;

-- Counts from the passive observer. Never store a DNS log or remote IP list.
CREATE TABLE IF NOT EXISTS detection_hours (
    patrol INTEGER NOT NULL, window TEXT NOT NULL, stamp TEXT NOT NULL,
    queries INTEGER NOT NULL, replies INTEGER NOT NULL, matches INTEGER NOT NULL,
    dns_bytes INTEGER NOT NULL, missed_events INTEGER NOT NULL,
    PRIMARY KEY(patrol,window)
) WITHOUT ROWID;
-- Current cycle and patrol only. Summary by registrable domain for the
-- corresponding crew dashboard. Excluded from exports and rotating backups.
CREATE TABLE IF NOT EXISTS personal_sites (
    patrol INTEGER NOT NULL, cycle TEXT NOT NULL, person INTEGER NOT NULL REFERENCES people,
    domain TEXT NOT NULL, uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL,
    PRIMARY KEY(patrol,cycle,person,domain)
) WITHOUT ROWID;
