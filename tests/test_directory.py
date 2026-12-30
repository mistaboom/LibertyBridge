"""Bounded account directory queries, comparison display and review options."""

import os
import unittest
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from libertybridge import accounts, samples, state, traffic, web


class DirectoryTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=temp))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.cfg = state.config(self.db)

    def add(self, index, middle=""):
        return accounts.insert_pending(
            self.db,
            self.cfg,
            dict(
                username=f"applicant{index}",
                first_name="Riley",
                middle_name=middle,
                last_name="Test",
            ),
            None,
        )

    def page(self, **query):
        context = dict(
            cfg=self.cfg,
            traffic=traffic.status(self.db, self.cfg),
            terms=self.cfg["terms"],
            plan=self.cfg["plan"],
            user=None,
            session=dict(operator="tester", csrf="form"),
        )
        return web.admin_page(
            self.db, SimpleNamespace(query_params=query, headers={}), context, "admin/people"
        ).body.decode()

    def test_directory_matches_one_account_queries_at_every_allowance(self):
        samples.create(self.db, self.cfg, "tester")
        for index in range(140):
            self.add(index)
        members = [dict(row) for row in self.db.execute("SELECT * FROM accounts")]
        queries = []
        self.db.set_trace_callback(queries.append)
        try:
            matches = accounts.directory_details(self.db, self.cfg, members)
        finally:
            self.db.set_trace_callback(None)
        self.assertLessEqual(len(queries), 3)
        for row in members:
            balance = state.balance(self.db, self.cfg, row)
            self.assertEqual(row["balance"]["used"], balance["used"])
            self.assertEqual(row["balance"]["limit"], balance["limit"])
            if row["status"] != "pending":
                continue
            self.assertEqual(row["prior"], accounts.matching_people(self.db, self.cfg, row))
            self.assertEqual(len(matches[row["id"]]), 1 if row["is_sample"] else 139)
        self.assertEqual(sum(row["signed"] for row in members), len(samples.CREW))

    def test_large_name_cluster_renders_only_one_complete_comparison_on_request(self):
        # The common summary is linear even if an entire queue has the same name.
        for index in range(140):
            self.add(index, "Alex" if index % 2 else "Taylor")
        page = self.page(status="duplicates")
        self.assertEqual(page.count('class="duplicate-flag"'), 140)
        self.assertNotIn('class="match-list"', page)
        self.assertIn('href="/admin/people?account=1&amp;status=duplicates#details-1"', page)
        self.assertIn("applicant2 · Pending +138 more", page)
        detail = self.page(account="1", status="duplicates")
        self.assertEqual(detail.count('class="match-list"'), 1)
        self.assertEqual(detail.count("Exact full name"), 69)
        self.assertEqual(detail.count("First and last names match"), 70)
        self.assertIn('name="return_status" data-copy-filter="status" value="duplicates"', detail)
        self.assertNotIn('class="match-list"', self.page(account="-1"))

    def test_existing_matches_are_ranked_before_pending_and_exact_names_first(self):
        people = [
            dict(
                id=idx,
                username=f"user{idx}",
                name_key="test",
                is_sample=0,
                status=status,
                full_name=name,
            )
            for idx, (status, name) in enumerate(
                [
                    ("pending", "Alex C Test"),
                    ("active", "Alex Q Test"),
                    ("pending", "Alex C Test"),
                    ("suspended", "Alex C Test"),
                    ("denied", "Alex C Test"),
                    ("pending", "Alex S Test"),
                ],
                start=1,
            )
        ]
        candidates = accounts.request_matches(people[::-1])
        self.assertEqual([m["id"] for m in candidates[1]], [4, 2, 3, 6])
        self.assertEqual(candidates[3][0]["id"], 4)
        self.assertEqual(candidates[6][0]["id"], 2)
