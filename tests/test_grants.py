"""Trusted observations and portal state projected onto a disposable policy."""

import os
import unittest
from datetime import UTC, datetime
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import accounts, grants, meter, settings, state, traffic

PHONE = "02:AB:00:00:00:11"
LAPTOP = "02:AB:00:00:00:12"
SERVER = "02:AB:00:00:00:13"


class GrantTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=temp))
        self.clock = self.enterContext(patch.object(state, "datetime", wraps=datetime))
        self.clock.now.return_value = datetime(2024, 3, 12, tzinfo=UTC)
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.cfg = state.config(self.db)
        self.db.execute(
            "INSERT INTO people(id,full_name,name_key) VALUES(7,'Example User','example user')"
        )
        self.db.execute(
            """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,
                                  status,approved_at,approved_by,quota_mode,custom_bytes)
               VALUES(4,1,7,'fixture','Example User','example user',?,'active',?,'operator','custom',35)""",
            (state.now(), state.now()),
        )
        self.db.execute(
            """INSERT INTO acceptance(account,version,accepted_at,method,signature)
               VALUES(4,1,?,'typed','Example User')""",
            (state.now(),),
        )
        self.phone = accounts.bind_browser(self.db, 4, "first", "Phone")
        self.laptop = accounts.bind_browser(self.db, 4, "second", "Laptop")
        self.bindings = {LAPTOP: self.laptop, PHONE: self.phone}

    def snapshot(self):
        return grants.freeze(self.db, self.bindings)

    def add_policy(self, category, address):
        settings.save(
            self.db, self.cfg, "operator", dict(action=category, label="Lab", address=address)
        )

    def test_read_only_projection_of_observed_devices_and_saved_policy(self):
        self.assertEqual(grants.freeze(self.db, {}), grants.Policy((), (), ()))
        self.add_policy("network", "2001:0db8:1::/64")
        self.add_policy("network", "192.0.2.0/24")
        self.add_policy("infrastructure", SERVER.lower().replace(":", "-"))
        self.db.execute("PRAGMA query_only=ON")
        policy = grants.freeze(self.db, {PHONE.lower().replace(":", "-"): self.phone, LAPTOP: 999})
        self.assertEqual(policy.networks, ("192.0.2.0/24", "2001:db8:1::/64"))
        self.assertEqual(policy.infrastructure, (SERVER,))
        self.assertEqual(policy.devices, (grants.Device(PHONE, self.phone, 7, 35),))
        self.db.commit()
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_shared_pool_is_unchanged_by_pause_and_resets_at_billing_boundary(self):
        stamp = self.clock.now.return_value
        meter.import_usage(
            self.db,
            [meter.Sample(7, self.phone, stamp, 3, 4), meter.Sample(7, self.laptop, stamp, 5, 6)],
        )
        self.assertEqual([d.remaining for d in self.snapshot().devices], [17, 17])
        self.db.execute("UPDATE devices SET paused=1 WHERE id=?", (self.phone,))
        self.assertEqual(self.snapshot().devices, (grants.Device(LAPTOP, self.laptop, 7, 17),))
        self.db.execute("UPDATE devices SET paused=0")
        self.db.execute("UPDATE accounts SET custom_bytes=18")
        self.assertEqual([d.remaining for d in self.snapshot().devices], [0, 0])
        self.clock.now.return_value = datetime.fromisoformat(self.cfg["end"])
        self.assertEqual([d.remaining for d in self.snapshot().devices], [18, 18])
        for mode, expected in (("unlimited", None), ("standard", self.cfg["plan"].allowance_bytes)):
            self.db.execute("UPDATE accounts SET quota_mode=?,custom_bytes=NULL", (mode,))
            self.assertEqual([d.remaining for d in self.snapshot().devices], [expected, expected])

    def test_ambiguous_or_invalid_observations_reject_entire_snapshot(self):
        self.add_policy("infrastructure", SERVER)
        for observations in (
            None,
            {PHONE: self.phone, PHONE.lower(): self.laptop},
            {PHONE: self.phone, LAPTOP: self.phone},
            {SERVER.lower(): self.phone},
            {"01:AB:00:00:00:11": self.phone},
            *({PHONE: value} for value in (True, 0, -1, 1.5, "2", 2**63)),
        ):
            with self.subTest(bindings=observations), self.assertRaises(ValueError):
                grants.freeze(self.db, observations)

    def test_fresh_observations_replace_old_mac_without_resetting_usage(self):
        meter.import_usage(
            self.db, [meter.Sample(7, self.phone, self.clock.now.return_value, 4, 9)]
        )
        self.assertEqual(self.snapshot().devices[0], grants.Device(PHONE, self.phone, 7, 22))
        rotated = "02:AB:00:00:00:14"
        self.assertEqual(grants.freeze(self.db, {}).devices, ())
        self.assertEqual(
            grants.freeze(self.db, {rotated: self.phone}).devices,
            (grants.Device(rotated, self.phone, 7, 22),),
        )

    def test_stale_billing_window_cannot_produce_a_grant(self):
        with patch.object(state, "now", return_value=self.cfg["end"]):
            with self.assertRaisesRegex(ValueError, "Billing cycle"):
                self.snapshot()

    def test_one_eligibility_query_for_all_links_and_exact_peer_scope(self):
        devices = {
            (0, PHONE.lower(), "10.0.0.1"): self.phone,
            (7, LAPTOP.lower(), "10.0.0.2"): self.laptop,
        }
        self.db.executemany(
            "INSERT INTO traffic_links VALUES(?,?,?,?)",
            ((uid, *key) for key, uid in devices.items()),
        )
        queries = []
        self.db.set_trace_callback(queries.append)
        links = traffic.bindings(self.db, self.cfg, (), ())
        self.db.set_trace_callback(None)
        self.assertEqual(len(queries), 1)
        self.assertEqual({key: link[0] for key, link in links.items()}, devices)
        for key in devices:
            only = traffic.bindings(self.db, self.cfg, (), (), attachment=key)
            self.assertEqual(only, {key: links[key]})
        self.db.execute("UPDATE devices SET paused=1 WHERE id=?", (self.phone,))
        self.assertEqual(
            [
                link[0]
                for link in traffic.stable_bindings(self.db, self.cfg, (), (), links).values()
            ],
            [self.laptop],
        )
        self.db.execute("UPDATE acceptance SET accepted_at='2030-01-01T00:00:00+00:00'")
        self.assertFalse(traffic.bindings(self.db, self.cfg, (), ()))

    def test_invalid_saved_policy_or_missing_custom_limit_never_grants_unlimited(self):
        self.db.execute("UPDATE accounts SET custom_bytes=NULL")
        with self.assertRaises(ValueError):
            self.snapshot()
        self.db.execute("UPDATE accounts SET custom_bytes=35")
        self.db.execute(
            "INSERT INTO policy(category,address,label) VALUES('network','::/0','Invalid')"
        )
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_ineligible_bindings_are_omitted(self):
        for change in (
            "UPDATE devices SET revoked=1",
            "UPDATE devices SET paused=1",
            "UPDATE accounts SET status='pending'",
            "UPDATE accounts SET status='suspended'",
            "UPDATE accounts SET status='archived'",
            "UPDATE accounts SET status='denied'",
            "UPDATE accounts SET approved_at=NULL",
            "UPDATE accounts SET approved_at='2030-01-01T00:00:00+00:00'",
            "UPDATE acceptance SET accepted_at='2030-01-01T00:00:00+00:00'",
            "UPDATE settings SET patrol=2",
            "DELETE FROM acceptance",
            "INSERT INTO terms SELECT 2,vessel,body,published FROM terms",
        ):
            with self.subTest(change=change):
                self.db.execute("SAVEPOINT fixture")
                self.db.execute(change)
                self.assertEqual(self.snapshot().devices, ())
                self.db.execute("ROLLBACK TO fixture")
                self.db.execute("RELEASE fixture")
        self.db.execute("UPDATE accounts SET is_sample=1")
        self.db.execute("UPDATE people SET is_sample=1")
        self.assertEqual(self.snapshot().devices, ())

    def test_admin_must_be_enabled_linked_and_signed(self):
        self.db.execute(
            """INSERT INTO administrators(username,first_name,last_name,full_name,password_hash,created)
               VALUES('fixture','Example','User','Example User','',?)""",
            (state.now(),),
        )
        self.db.execute("UPDATE accounts SET administrator='fixture',quota_mode='unlimited'")
        self.assertEqual(self.snapshot().devices, ())
        self.db.execute("INSERT INTO admin_people(username,person) VALUES('fixture',7)")
        self.assertEqual([d.remaining for d in self.snapshot().devices], [None, None])
        self.db.execute("UPDATE administrators SET enabled=0")
        self.assertEqual(self.snapshot().devices, ())
        self.db.execute("UPDATE administrators SET enabled=1")
        self.db.execute("DELETE FROM acceptance")
        self.assertEqual(self.snapshot().devices, ())
