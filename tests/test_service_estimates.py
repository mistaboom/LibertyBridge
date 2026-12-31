"""A passive label can describe counter bytes but can never create them."""

import random
import unittest
from collections import Counter
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from isolated_state import writable_database

from libertybridge import (
    attribution,
    billing,
    live_meter,
    observe,
    service_estimates,
    state,
    traffic,
)

DEVICE = (7, "00:AA:00:00:00:01", "10.0.0.1")
SEEN = (7, DEVICE[1].lower(), DEVICE[2])
RESET = datetime(2025, 1, 1, tzinfo=UTC)


class ServiceEstimateTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)
        self.cfg = dict(
            state.config(self.db),
            as_of=RESET + timedelta(seconds=4),
            start=RESET.isoformat(),
            end=billing.cycle_bounds(billing.Plan(), RESET)[1].isoformat(),
        )

    def stage(self, *items):
        service_estimates.stage(self.db, self.cfg, tuple(observe.Interval(*x) for x in items))

    def reconcile(self, readings, start=RESET, owners=None):
        return service_estimates.reconcile(self.db, self.cfg, start, readings, owners=owners)

    def test_only_authoritative_counts_survive_misaligned_samples(self):
        self.stage(
            (RESET, {(*SEEN, "youtube"): (10, 4), (*SEEN, "steam"): (5, 1)}),
            (RESET + timedelta(seconds=2), {(*SEEN, "youtube"): (5, 1)}),
        )
        self.assertEqual(
            self.reconcile({DEVICE: (10, 8)}),
            {
                (*DEVICE, "youtube"): (7, 5),
                (*DEVICE, "steam"): (3, 1),
                (*DEVICE, "unknown"): (0, 2),
            },
        )
        self.assertEqual(self.reconcile({DEVICE: (5, 4)}), {(*DEVICE, "unknown"): (5, 4)})
        self.assertIsNone(self.db.execute("SELECT 1 FROM usage").fetchone())

    def test_empty_counter_poll_and_unmatched_observations(self):
        self.stage((RESET, {(*SEEN, "youtube"): (40, 60)}))
        self.assertEqual(self.reconcile({}), {})
        self.assertEqual(self.reconcile({DEVICE: (0, 0)}), {})
        self.assertEqual(self.reconcile({DEVICE: (40, 60)}), {(*DEVICE, "unknown"): (40, 60)})
        self.stage((RESET, {(*SEEN, "netflix"): (3, 4)}))
        others = [(0, *DEVICE[1:]), (7, DEVICE[1], "10.0.0.2"), (7, "00:AA:00:00:00:02", DEVICE[2])]
        self.assertEqual(
            self.reconcile(dict.fromkeys(others, (3, 4))),
            {(*key, "unknown"): (3, 4) for key in others},
        )
        self.assertIsNone(self.db.execute("SELECT 1 FROM service_estimates").fetchone())

    def test_interleaved_cycles_and_current_patrol_only(self):
        previous = RESET - timedelta(microseconds=1)
        before = billing.cycle_bounds(self.cfg["plan"], previous)[0]
        self.stage((previous, {(*SEEN, "youtube"): (3, 4)}), (RESET, {(*SEEN, "site"): (4, 3)}))
        self.assertEqual(self.reconcile({DEVICE: (4, 3)}), {(*DEVICE, "site"): (4, 3)})
        self.assertEqual(self.reconcile({DEVICE: (3, 4)}, before), {(*DEVICE, "youtube"): (3, 4)})
        self.stage((RESET, {(*SEEN, "youtube"): (4, 3)}))
        self.cfg["patrol"] += 1
        self.assertEqual(self.reconcile({DEVICE: (4, 3)}), {(*DEVICE, "unknown"): (4, 3)})

    def test_stale_future_and_unknown_evidence_cannot_supply_labels(self):
        self.stage(
            (self.cfg["as_of"] + timedelta(seconds=1), {(*SEEN, "youtube"): (8, 10)}),
            (RESET, {(*SEEN, "not-a-catalog-key"): (4, 7)}),
        )
        self.assertEqual(self.reconcile({DEVICE: (8, 10)}), {(*DEVICE, "unknown"): (8, 10)})
        self.stage((RESET, {(*SEEN, "instagram"): (8, 10)}))
        self.cfg["as_of"] += timedelta(seconds=6)
        self.assertEqual(self.reconcile({DEVICE: (8, 10)}), {(*DEVICE, "unknown"): (8, 10)})
        self.stage((RESET, {(*SEEN, "instagram"): (8, 10)}))
        self.assertIsNone(self.db.execute("SELECT 1 FROM service_estimates").fetchone())

    def test_capacity_and_storage_failure_leave_missing_bytes_unknown(self):
        with (
            patch.object(service_estimates, "_MAX_ROWS", 1),
            self.assertLogs(service_estimates.LOG, "WARNING") as warnings,
        ):
            self.stage((RESET, {(*SEEN, "steam"): (1, 2), (*SEEN, "site"): (2, 1)}))
            self.stage((RESET + timedelta(seconds=2), {(*SEEN, "youtube"): (1, 1)}))
        self.assertEqual(len(warnings.output), 2)
        self.assertIn("Capacity reached for service_estimates", warnings.output[0])
        self.assertEqual(self.db.execute("SELECT count(*) FROM service_estimates").fetchone()[0], 1)
        self.assertEqual(
            self.reconcile({DEVICE: (4, 4)}),
            {(*DEVICE, "steam"): (1, 2), (*DEVICE, "unknown"): (3, 2)},
        )
        self.db.execute("DROP TABLE service_estimates")
        with self.assertLogs(service_estimates.LOG, "WARNING"):
            self.stage((RESET, {(*SEEN, "youtube"): (1, 1)}))
            self.assertEqual(self.reconcile({DEVICE: (7, 8)}), {(*DEVICE, "unknown"): (7, 8)})

    def test_rollback_restores_estimates_for_exactly_one_retry(self):
        self.stage((RESET, {(*SEEN, "youtube"): (8, 9)}))
        self.db.execute("SAVEPOINT ledger")
        first = self.reconcile({DEVICE: (4, 9)})
        self.db.execute("ROLLBACK TO ledger")
        self.assertEqual(first, self.reconcile({DEVICE: (4, 9)}))
        self.assertEqual(self.reconcile({DEVICE: (4, 9)}), {(*DEVICE, "unknown"): (4, 9)})

    def test_exact_integer_conservation_and_no_label_inflation(self):
        rng = random.Random(1701)
        for limit in (0, 1, 3, 2**53 + 7, 2**63 - 1):
            for _ in range(40):
                evidence = Counter({str(i): rng.randrange(2**62) for i in range(rng.randrange(10))})
                actual = service_estimates._allocate(limit, evidence)
                self.assertEqual(sum(actual.values()), limit)
                self.assertTrue(all(type(n) is int and n >= 0 for n in actual.values()))
                self.assertTrue(all(actual[key] <= value for key, value in evidence.items()))
                self.assertEqual(actual.get("unknown", 0), max(0, limit - sum(evidence.values())))

    def personal(self):
        self.db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Lab')")
        self.db.execute("""INSERT INTO people(id,full_name,name_key,first_name,last_name)
                        VALUES(1,'Test User','test user','Test','User')""")
        stamp = (RESET - timedelta(days=1)).isoformat()
        self.db.execute(
            """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,
                        created,status,approved_at,first_name,last_name)
                        VALUES(1,1,1,'test','Test User','test user',?,'active',?,'Test','User')""",
            (stamp, stamp),
        )
        self.db.execute("INSERT INTO acceptance VALUES(1,1,?,'typed','Test User',NULL)", (stamp,))
        self.db.execute(
            "INSERT INTO devices(id,account,browser_key,name,last_login) VALUES(1,1,'test','Lab',?)",
            (stamp,),
        )
        self.db.execute("INSERT INTO traffic_links VALUES(1,?,?,?)", SEEN)
        return traffic.bindings(self.db, self.cfg, *traffic.policy(self.db))

    def stage_sites(self, owners):
        batch = observe.Interval(
            RESET,
            {(*SEEN, "site"): (20, 30), (*SEEN, "steam"): (10, 10)},
            sites={(SEEN, "example.org"): (5, 24), (SEEN, "example.com"): (15, 6)},
        )
        service_estimates.stage(self.db, self.cfg, (batch,), owners=owners)

    def test_site_breakdown_capped_per_direction_and_visible_on_dashboard(self):
        owners = self.personal()
        self.stage_sites(owners)
        result = self.reconcile({SEEN: (12, 20)}, owners=owners)
        self.assertEqual(result, {(*SEEN, "site"): (8, 15), (*SEEN, "steam"): (4, 5)})
        live_meter.record(self.db, self.cfg, result, *traffic.policy(self.db), owners)
        actual = {e.key: (e.up, e.down) for e in attribution.usage_month(self.db, self.cfg, 1)}
        self.assertEqual(actual, {"example.org": (2, 12), "example.com": (6, 3), "steam": (4, 5)})
        self.assertIsNone(self.db.execute("SELECT 1 FROM site_estimates").fetchone())

    def test_private_sites_require_continuous_nonmanual_ownership(self):
        owners = self.personal()
        self.stage_sites({})
        self.assertIsNone(self.db.execute("SELECT 1 FROM site_estimates").fetchone())
        for changed in (None, {SEEN: (42, owners[SEEN][1])}):
            self.stage_sites(owners)
            self.reconcile({DEVICE: (20, 30)}, owners=changed)
            self.assertIsNone(self.db.execute("SELECT 1 FROM personal_sites").fetchone())
            self.assertIsNone(self.db.execute("SELECT 1 FROM site_estimates").fetchone())
        self.db.execute("INSERT INTO manual_devices VALUES(1,?,?)", SEEN[:2])
        self.stage_sites(owners)
        self.assertIsNone(self.db.execute("SELECT 1 FROM site_estimates").fetchone())

    def test_older_bank_preserves_pending_current_sites_and_revocations_win(self):
        owners = self.personal()
        self.stage_sites(owners)
        before = billing.cycle_bounds(self.cfg["plan"], RESET - timedelta(seconds=1))[0]
        self.reconcile({DEVICE: (10, 20)}, before, owners)
        self.assertIsNone(self.db.execute("SELECT 1 FROM personal_sites").fetchone())
        self.assertEqual(self.db.execute("SELECT count(*) FROM site_estimates").fetchone()[0], 2)
        self.db.execute("UPDATE devices SET revoked=1")
        self.reconcile({DEVICE: (10, 20)}, owners=owners)
        self.assertIsNone(self.db.execute("SELECT 1 FROM personal_sites").fetchone())
        self.assertIsNone(self.db.execute("SELECT 1 FROM site_estimates").fetchone())

    def test_site_write_error_cannot_rollback_counter_bytes_or_replay_details(self):
        owners = self.personal()
        self.stage_sites(owners)
        with (
            patch.object(live_meter, "sites", side_effect=ValueError),
            self.assertLogs(service_estimates.LOG),
        ):
            result = self.reconcile({DEVICE: (10, 40)}, owners=owners)
        self.assertEqual(result, {(*DEVICE, "site"): (7, 30), (*DEVICE, "steam"): (3, 10)})
        self.assertIsNone(self.db.execute("SELECT 1 FROM site_estimates").fetchone())
