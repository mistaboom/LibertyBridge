"""Exercise delayed approvals with independent HTTPS browsers and simulated LAN traffic."""

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta
from threading import Event
from unittest.mock import Mock, patch

from test_portal import DeviceOwnershipCase

from libertybridge import approval_devices, cli, kernel_meter, policy_index, state, traffic
from libertybridge import traffic_runtime as runtime
from libertybridge.kernel_counters import Snapshot


class ApprovalDeviceTests(DeviceOwnershipCase):
    private = (4, "02:00:5e:00:53:04", "192.168.3.13")

    def register(self, device=None):
        self.applicant = self.browser(device or self.laptop)
        self.uid = self.join(
            self.applicant, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
        )

    def expire_request(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_requests SET created=0")
        self.observe()

    def watch(self):
        with state.database() as db:
            return approval_devices.watch(db)

    def observe_traffic(self, previous, *attachments):
        with state.database(write=True) as db:
            approval_devices.match(db, previous, set(attachments), *traffic.policy(db))

    def delayed_approval(self):
        self.register()
        self.observe()
        self.expire_request()
        self.approve(self.uid)
        return self.watch()

    def test_observer_starts_watching_after_approval_and_consumes_registration(self):
        self.register()
        self.observe()
        self.expire_request()
        with closing(sqlite3.connect(cli.backup())) as backup:
            self.assertIsNone(backup.execute("SELECT 1 FROM approval_devices").fetchone())
        ports = runtime.Ports("lan", "wan", (), self.host)
        stop = Event()
        source = Mock(drops=0, unsupported=0, attachments=set())
        source.take_frame_details.return_value = ""
        source.peers.return_value = {}

        def poll(networks, delay, *, changed):
            if source.poll_billing.call_count == 1:
                self.assertNotIn(self.laptop[1], source.watch_macs)
                self.approve(self.uid)
            else:
                self.assertIn(self.laptop[1], source.watch_macs)
                source.attachments.add(self.laptop)
                stop.set()
            return ()

        source.poll_billing.side_effect = poll
        self.enterContext(patch.object(policy_index, "Index"))
        self.enterContext(patch.object(runtime.Ports, "load", return_value=ports))
        self.enterContext(patch.object(runtime, "ParallelObserver", return_value=source))
        runtime.observe(ports, stop)
        self.check_access({self.phone: self.member, self.laptop: self.applicant})
        self.assertIsNone(self.row("SELECT 1 FROM approval_devices"))

    def test_approval_links_current_address_without_a_second_portal_visit(self):
        self.register()
        self.observe()
        self.expire_request()
        self.check_access({self.phone: self.member})
        self.assertIsNone(self.row("SELECT 1 FROM device_owners WHERE mac=?", self.laptop[1]))
        before_approval = self.watch()
        self.approve(self.uid)
        # A LAN reading collected before approval cannot validate the current address.
        self.observe_traffic(before_approval, self.laptop)
        self.check_access({self.phone: self.member})
        current = (*self.laptop[:2], "192.168.3.33")
        self.observe_traffic(self.watch(), current)
        self.check_access({self.phone: self.member, current: self.applicant})

    def test_monitor_assigns_earlier_and_new_usage_once_without_a_status_check(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET mode='monitor', requested='monitor'")
        self.register()
        self.observe()
        self.expire_request()
        self.download(120)
        person = self.approve(self.uid)
        self.observe_traffic(self.watch(), self.laptop)
        with state.database(write=True) as db:
            cfg = state.config(db)
            start = datetime.fromisoformat(cfg["start"])
            for seconds, downloaded in ((3, 0), (9, 30), (12, 30)):
                sample = Snapshot("test", start, {self.laptop: (0, downloaded)})
                current = dict(cfg, as_of=cfg["as_of"] + timedelta(seconds=seconds))
                kernel_meter.commit(db, current, (sample,), *traffic.policy(db))
                expected = 0 if seconds == 3 else 150
                self.assertEqual(state.totals(db, current, person)["down"], expected)
            totals = traffic.status(db, cfg, totals=True)
            self.assertEqual((totals["observed"], totals["assigned"]), (150, 150))

    def test_ip_alone_cannot_identify_the_registration_device(self):
        self.register()
        # The LAN observer missed the HTTPS request. Seeing its IP later is insufficient.
        self.expire_request()
        self.approve(self.uid)
        self.observe_traffic(self.watch(), self.laptop)
        self.check_access({self.phone: self.member})
        self.get(self.applicant, "/dashboard")
        self.observe()
        self.check_access({self.phone: self.member, self.laptop: self.applicant})

    def test_wrong_vlan_ambiguous_addresses_and_an_existing_link_do_not_match(self):
        self.delayed_approval()
        vlan, mac, address = self.laptop
        for observations in (
            {(vlan + 1, mac, address)},
            {self.laptop, (vlan + 1, mac, address)},
            {self.laptop, (vlan, mac, "192.168.3.33")},
            {self.laptop, (vlan, self.tablet[1], address)},
            {(vlan, mac, self.phone[2])},
        ):
            with self.subTest(observations=observations):
                self.observe_traffic(self.watch(), *observations)
                self.check_access({self.phone: self.member})

    def test_fast_approval_cannot_replace_another_mac_at_the_registration_ip(self):
        self.register((*self.laptop[:2], self.phone[2]))
        self.observe()
        self.approve(self.uid)
        self.observe()
        self.check_access({self.phone: self.member})

    def shared_applications(self):
        self.register()
        other = self.browser(self.laptop)
        second = self.join(
            other, username="robin", first_name="Robin", last_name="Shore", typed="Robin Shore"
        )
        return other, second

    def test_two_approvals_before_first_poll_are_ambiguous(self):
        _, second = self.shared_applications()
        self.approve(self.uid)
        self.approve(second)
        self.observe()
        self.check_access({self.phone: self.member})

    def test_two_applications_on_a_shared_device_need_a_fresh_sign_in(self):
        other, second = self.shared_applications()
        self.observe()
        self.approve(self.uid)
        self.observe()
        self.expire_request()
        self.approve(second)
        self.observe_traffic(self.watch(), self.laptop)
        self.check_access({self.phone: self.member})
        self.get(other, "/dashboard")
        self.observe()
        self.check_access({self.phone: self.member, self.laptop: other})

    def test_private_registration_never_links_automatically_with_permissive_policy(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_settings SET hardware_only=0")
        self.register(self.private)
        self.observe()
        # The original HTTPS endpoint is still fresh at approval.
        self.approve(self.uid)
        self.observe()
        self.observe_traffic(self.watch(), self.private)
        self.check_access({self.phone: self.member})
        # A new, explicit post-approval login still follows the configured policy.
        signed_in = self.sign_in("tom", self.browser(self.private))
        self.check_access({self.phone: self.member, self.private: signed_in})

    def test_check_status_refreshes_a_private_request_on_the_same_connection(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_settings SET hardware_only=0")
        self.register(self.private)
        self.get(self.applicant, "/dashboard")
        self.observe()
        self.approve(self.uid)
        # This is a user-initiated request after approval, on the original HTTPS socket.
        self.get(self.applicant, "/dashboard")
        self.observe()
        self.check_access({self.phone: self.member, self.private: self.applicant})

    def test_private_registration_approved_before_first_observation_is_not_a_login(self):
        self.register(self.private)
        self.approve(self.uid)
        self.observe()
        self.observe_traffic(self.watch(), self.private)
        self.check_access({self.phone: self.member})

    def test_delayed_approval_cannot_claim_a_private_mac(self):
        self.register(self.private)
        self.observe()
        self.assertIsNone(self.row("SELECT 1 FROM approval_devices"))
        self.expire_request()
        self.approve(self.uid)
        self.observe_traffic(self.watch(), self.private)
        self.check_access({self.phone: self.member})

    def test_signout_invalidates_a_match_already_in_progress(self):
        previous = self.delayed_approval()
        self.post(self.applicant, "/logout", "/")
        self.assertIsNone(self.row("SELECT 1 FROM approval_devices"))
        self.observe_traffic(previous, self.laptop)
        self.check_access({self.phone: self.member})
        self.assertIsNone(self.row("SELECT 1 FROM traffic_links WHERE mac=?", self.laptop[1]))

    def test_auto_link_cannot_take_a_device_from_a_newer_sign_in(self):
        previous = self.delayed_approval()
        owner = self.sign_in("morgan")
        self.observe_traffic(previous, self.laptop)
        self.check_access({self.phone: self.member, self.laptop: owner})

    def test_status_check_on_a_different_adapter_supersedes_the_registration(self):
        previous = self.delayed_approval()
        current = self.browser(self.tablet)
        current.cookies.update(self.applicant.cookies)
        self.get(current, "/dashboard")
        self.observe()
        self.observe_traffic(previous, self.laptop)
        self.check_access({self.phone: self.member, self.tablet: current})

    def test_new_infrastructure_bypass_prevents_an_automatic_link(self):
        previous = self.delayed_approval()
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(2,'infrastructure',?,'Lab')", (self.laptop[1],))
        self.observe_traffic(previous, self.laptop)
        self.assertIsNone(self.row("SELECT 1 FROM traffic_links WHERE mac=?", self.laptop[1]))
        self.assertIsNone(self.row("SELECT 1 FROM device_owners WHERE mac=?", self.laptop[1]))
