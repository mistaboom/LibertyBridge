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
-- Legacy removals and anonymous references required by the monitoring ledger.
-- A new registration can never inherit an old account number.
CREATE TABLE IF NOT EXISTS account_removals (
    account INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    username TEXT NOT NULL, person INTEGER REFERENCES people,
    reason TEXT NOT NULL CHECK(reason IN ('denied','deleted')), removed_at TEXT
);
CREATE VIEW IF NOT EXISTS account_records AS
    SELECT a.*, coalesce(r.username,a.username) AS record_username,
           coalesce(r.person,a.person) AS record_person, coalesce(r.reason,a.status) AS record_status
    FROM accounts a LEFT JOIN account_removals r ON r.account=a.id;
CREATE VIEW IF NOT EXISTS crew_accounts AS
    SELECT * FROM accounts WHERE status IN ('active','suspended','pending');
-- Voluntary account-wide schedules. Byte totals remain in the usage ledger.
CREATE TABLE IF NOT EXISTS daily_budgets (
    account INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    reset_time TEXT NOT NULL, zone TEXT NOT NULL, enabled_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS daily_budget_archive AFTER UPDATE OF status ON accounts
WHEN NEW.status IN ('archived','denied')
BEGIN
    DELETE FROM daily_budgets WHERE account=NEW.id;
END;
CREATE TABLE IF NOT EXISTS acceptance (
    account INTEGER NOT NULL REFERENCES accounts, version INTEGER NOT NULL REFERENCES terms,
    accepted_at TEXT NOT NULL, method TEXT NOT NULL, signature TEXT NOT NULL,
    document BLOB, PRIMARY KEY(account,version)
);
-- Keep the signing name if the live account is subsequently corrected.
CREATE TABLE IF NOT EXISTS agreement_names (
    account INTEGER NOT NULL, version INTEGER NOT NULL, full_name TEXT NOT NULL,
    PRIMARY KEY(account,version),
    FOREIGN KEY(account,version) REFERENCES acceptance(account,version) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE VIEW IF NOT EXISTS signed_agreements AS
    SELECT s.*,coalesce(n.full_name,a.full_name) AS signed_name
    FROM acceptance s JOIN accounts a ON a.id=s.account
    LEFT JOIN agreement_names n ON n.account=s.account AND n.version=s.version;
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
-- The warning and allowance checks need one person's cycle across all devices.
CREATE INDEX IF NOT EXISTS usage_by_person_cycle ON usage(person,stamp,uploaded,downloaded);
-- Check device references on removal without scanning every patrol's readings.
CREATE INDEX IF NOT EXISTS usage_device ON usage(device);
-- Exact per-person UTC day cache for reports. The source remains usage.
-- Keep counts to distinguish no readings from zero-byte readings, and
-- both directions separately since their sum need not fit an integer.
-- No affinity on the counters: a day that overflowed to REAL must stay
-- marked for an exact ledger read even if a later subtraction shrinks it.
CREATE TABLE IF NOT EXISTS usage_days (
    person INTEGER NOT NULL, day TEXT NOT NULL,
    readings INTEGER NOT NULL, uploaded NOT NULL, downloaded NOT NULL,
    PRIMARY KEY(person,day)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS usage_days_add AFTER INSERT ON usage
BEGIN
    INSERT INTO usage_days VALUES(NEW.person,substr(NEW.stamp,1,10),1,NEW.uploaded,NEW.downloaded)
    ON CONFLICT(person,day) DO UPDATE SET readings=readings+1,
        uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded;
END;
CREATE TRIGGER IF NOT EXISTS usage_days_remove AFTER DELETE ON usage
BEGIN
    UPDATE usage_days SET readings=readings-1,
        uploaded=uploaded-OLD.uploaded,downloaded=downloaded-OLD.downloaded
        WHERE person=OLD.person AND day=substr(OLD.stamp,1,10);
    DELETE FROM usage_days WHERE person=OLD.person AND day=substr(OLD.stamp,1,10) AND readings=0;
END;
-- The meter usually extends an existing hour. Change just one cache row.
CREATE TRIGGER IF NOT EXISTS usage_days_extend AFTER UPDATE OF uploaded,downloaded ON usage
WHEN OLD.person=NEW.person AND substr(OLD.stamp,1,10)=substr(NEW.stamp,1,10)
BEGIN
    UPDATE usage_days SET uploaded=uploaded-OLD.uploaded+NEW.uploaded,
        downloaded=downloaded-OLD.downloaded+NEW.downloaded
        WHERE person=NEW.person AND day=substr(NEW.stamp,1,10);
END;
CREATE TRIGGER IF NOT EXISTS usage_days_move AFTER UPDATE OF person,stamp ON usage
WHEN OLD.person<>NEW.person OR substr(OLD.stamp,1,10)<>substr(NEW.stamp,1,10)
BEGIN
    UPDATE usage_days SET readings=readings-1,
        uploaded=uploaded-OLD.uploaded,downloaded=downloaded-OLD.downloaded
        WHERE person=OLD.person AND day=substr(OLD.stamp,1,10);
    DELETE FROM usage_days WHERE person=OLD.person AND day=substr(OLD.stamp,1,10) AND readings=0;
    INSERT INTO usage_days VALUES(NEW.person,substr(NEW.stamp,1,10),1,NEW.uploaded,NEW.downloaded)
    ON CONFLICT(person,day) DO UPDATE SET readings=readings+1,
        uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded;
END;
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
    last_unsupported INTEGER NOT NULL DEFAULT 0,
    fault INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO traffic_state(id) VALUES(1);

-- Shared inbox preferences. A null threshold turns off that early warning.
CREATE TABLE IF NOT EXISTS usage_warning_settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    revision INTEGER NOT NULL DEFAULT 1,
    percent INTEGER DEFAULT 80 CHECK(percent BETWEEN 1 AND 99),
    rapid_bytes INTEGER DEFAULT 2000000000 CHECK(rapid_bytes BETWEEN 1000000 AND 10000000000000),
    minutes INTEGER NOT NULL DEFAULT 60 CHECK(minutes BETWEEN 1 AND 1440)
);
INSERT OR IGNORE INTO usage_warning_settings(id) VALUES(1);
-- Only the latest review of each kind is needed. Its scope includes the cycle.
CREATE TABLE IF NOT EXISTS usage_reviews (
    account INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('near','over','rapid')),
    scope TEXT NOT NULL, reviewed_at INTEGER NOT NULL,
    PRIMARY KEY(account,kind)
) WITHOUT ROWID;
-- One observation per warning episode, separate from shared Inbox suppression.
-- Store the decimal byte count as text: two valid directional sums can exceed int64.
CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY, account INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('near','over','rapid')),
    scope TEXT NOT NULL, observed TEXT NOT NULL, used TEXT NOT NULL, threshold INTEGER NOT NULL,
    percent INTEGER, minutes INTEGER, active INTEGER NOT NULL CHECK(active IN (0,1)),
    reviewed_at TEXT, operator TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS usage_event_active ON usage_events(account,kind) WHERE active=1;
CREATE INDEX IF NOT EXISTS usage_event_latest ON usage_events(observed);
-- The latest unreviewed rapid episode survives the rolling minute window.
-- Deleting the event (expiry, reset or patrol closure) also retires the item.
-- Older history has a trigger total but no directional split.
CREATE TABLE IF NOT EXISTS rapid_inbox (
    account INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    event INTEGER NOT NULL UNIQUE REFERENCES usage_events(id) ON DELETE CASCADE,
    uploaded INTEGER, downloaded INTEGER, minute INTEGER,
    last_minute INTEGER NOT NULL
);
-- Short-lived per-person minute totals. No device or destination details.
CREATE TABLE IF NOT EXISTS recent_usage (
    patrol INTEGER NOT NULL, cycle TEXT NOT NULL, minute INTEGER NOT NULL,
    person INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    uploaded INTEGER NOT NULL CHECK(typeof(uploaded)='integer' AND uploaded>=0),
    downloaded INTEGER NOT NULL CHECK(typeof(downloaded)='integer' AND downloaded>=0),
    PRIMARY KEY(patrol,cycle,minute,person)
) WITHOUT ROWID;
-- Bounded per-account intervals shared by projections and opt-in credits.
CREATE TABLE IF NOT EXISTS outage_polls (
    ended INTEGER PRIMARY KEY, sampled INTEGER NOT NULL, previous INTEGER,
    patrol INTEGER NOT NULL, cycle TEXT NOT NULL, position INTEGER NOT NULL UNIQUE,
    deltas TEXT NOT NULL, unassigned_down INTEGER CHECK(unassigned_down IN (0,1)),
    infrastructure_down INTEGER CHECK(infrastructure_down IN (0,1))
);
-- Wall-clock cutoffs in microseconds. Never post earlier observations when
-- an administrator opts in, or replay a window after a clock correction.
CREATE TABLE IF NOT EXISTS outage_settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    mode TEXT NOT NULL DEFAULT 'observe' CHECK(mode IN ('disabled','observe','auto')),
    since INTEGER NOT NULL DEFAULT 0, through INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO outage_settings(id) VALUES(1);
-- Immutable offset to a person's allowance, independent of diagnostic retention.
-- Each account's uploads in a controller interval can be credited only once.
CREATE TABLE IF NOT EXISTS outage_credits (
    patrol INTEGER NOT NULL, cycle TEXT NOT NULL, account INTEGER NOT NULL,
    person INTEGER NOT NULL REFERENCES people(id), ended INTEGER NOT NULL,
    stamp TEXT NOT NULL, uploaded INTEGER NOT NULL CHECK(typeof(uploaded)='integer' AND uploaded>0),
    incident INTEGER NOT NULL, recorded TEXT NOT NULL,
    PRIMARY KEY(account,ended)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS outage_person ON outage_credits(person,stamp,uploaded);
CREATE INDEX IF NOT EXISTS outage_timeline ON outage_credits(stamp,person,uploaded);
CREATE INDEX IF NOT EXISTS outage_incident ON outage_credits(incident,ended);
CREATE TABLE IF NOT EXISTS traffic_requests (
    device INTEGER PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    address TEXT NOT NULL, port INTEGER NOT NULL, created INTEGER NOT NULL,
    pending INTEGER NOT NULL DEFAULT 0
);
-- The observer can remember a registration across approval. This holds no
-- IP address and conveys neither ownership nor internet access.
CREATE TABLE IF NOT EXISTS approval_devices (
    device INTEGER PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    seq INTEGER NOT NULL, vlan INTEGER NOT NULL, mac TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS approval_attachment ON approval_devices(mac,vlan);
CREATE TRIGGER IF NOT EXISTS forget_approval_device
AFTER UPDATE OF revoked ON devices WHEN NEW.revoked=1
BEGIN
    DELETE FROM approval_devices WHERE device=NEW.id;
END;
CREATE TABLE IF NOT EXISTS traffic_links (
    device INTEGER PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    vlan INTEGER NOT NULL, mac TEXT NOT NULL, address TEXT NOT NULL,
    UNIQUE(vlan,mac), UNIQUE(vlan,address)
);
-- Order authenticated sign-ins independently of clock changes and delayed
-- observations. Dashboard refreshes reuse the last sign-in's sequence.
CREATE TABLE IF NOT EXISTS device_signins (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    device INTEGER NOT NULL UNIQUE REFERENCES devices ON DELETE CASCADE
);
-- Retain the last verified owner per attachment for this patrol, even when
-- the address is released. Only traffic_links can supply an internet grant.
CREATE TABLE IF NOT EXISTS device_owners (
    vlan INTEGER NOT NULL, mac TEXT NOT NULL,
    device INTEGER NOT NULL REFERENCES devices ON DELETE CASCADE,
    seq INTEGER NOT NULL, released INTEGER NOT NULL DEFAULT -1,
    PRIMARY KEY(vlan,mac)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS owner_registration ON device_owners(device);
-- A sign-out can arrive before the observer has matched a new browser.
-- This short-lived request can only release a registration, never grant one.
CREATE TABLE IF NOT EXISTS device_signouts (
    device INTEGER PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    address TEXT NOT NULL, port INTEGER NOT NULL, created INTEGER NOT NULL,
    seq INTEGER NOT NULL, released INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_by_device ON sessions(device);
CREATE TRIGGER IF NOT EXISTS revoke_browser_sessions
AFTER UPDATE OF revoked ON devices WHEN NEW.revoked=1 AND OLD.revoked=0
BEGIN
    DELETE FROM sessions WHERE device=NEW.id;
    DELETE FROM traffic_requests WHERE device=NEW.id;
    UPDATE device_owners SET released=max(seq,coalesce((SELECT max(seq) FROM device_signins),0))
        WHERE device=NEW.id AND released<seq;
END;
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

-- Automatic sign-in is independent of the bridge's internet policy.
CREATE TABLE IF NOT EXISTS portal_settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    mode TEXT NOT NULL DEFAULT 'off' CHECK(mode IN ('off','on'))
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

-- Only conflicting observations are retained. No history of routine addresses.
CREATE TABLE IF NOT EXISTS device_conflicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL, vlan INTEGER NOT NULL, mac TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, occurrences INTEGER NOT NULL,
    reviewed INTEGER NOT NULL DEFAULT 0, previous_account INTEGER, new_account INTEGER,
    UNIQUE(kind,vlan,mac)
);
CREATE INDEX IF NOT EXISTS conflicts_by_time ON device_conflicts(last_seen);

-- A live checkpoint and its ledger deltas commit together. Checkpoint keys are
-- scoped digests. They contain no remote addresses, site names or packet data.
CREATE TABLE IF NOT EXISTS kernel_meter (
    id INTEGER PRIMARY KEY CHECK(id=1), patrol INTEGER NOT NULL, stamp TEXT NOT NULL,
    secret BLOB NOT NULL, owners TEXT NOT NULL, generations TEXT NOT NULL
);
-- A verified final reading belongs to exactly one checkpoint. Replacing the
-- checkpoint (even from an older worker during upgrade) invalidates it.
CREATE TABLE IF NOT EXISTS kernel_shutdown (
    id INTEGER PRIMARY KEY CHECK(id=1) REFERENCES kernel_meter(id) ON DELETE CASCADE,
    boot TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kernel_checkpoints (
    generation TEXT NOT NULL, attachment BLOB NOT NULL,
    uploaded INTEGER NOT NULL CHECK(uploaded>=0), downloaded INTEGER NOT NULL CHECK(downloaded>=0),
    PRIMARY KEY(generation,attachment)
) WITHOUT ROWID;
-- Short-lived, optional classifier output, removed after reconciliation.
CREATE TABLE IF NOT EXISTS service_estimates (
    stamp INTEGER NOT NULL, patrol INTEGER NOT NULL, cycle TEXT NOT NULL,
    vlan INTEGER NOT NULL, mac TEXT NOT NULL, address TEXT NOT NULL, service TEXT NOT NULL,
    uploaded INTEGER NOT NULL CHECK(uploaded>=0), downloaded INTEGER NOT NULL CHECK(downloaded>=0),
    PRIMARY KEY(stamp,patrol,cycle,vlan,mac,address,service)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS site_estimates (
    stamp INTEGER NOT NULL, patrol INTEGER NOT NULL, cycle TEXT NOT NULL,
    device INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    vlan INTEGER NOT NULL, mac TEXT NOT NULL, address TEXT NOT NULL, domain TEXT NOT NULL,
    uploaded INTEGER NOT NULL CHECK(uploaded>=0), downloaded INTEGER NOT NULL CHECK(downloaded>=0),
    PRIMARY KEY(stamp,patrol,cycle,device,vlan,mac,address,domain)
) WITHOUT ROWID;
