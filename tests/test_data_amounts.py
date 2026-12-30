"""Editable quantities retain exact bytes while usage summaries stay readable."""

import unittest
from types import SimpleNamespace

from libertybridge import data_amounts
from libertybridge.billing import GB


class DataAmountTests(unittest.TestCase):
    def test_accepted_capacity_values_round_trip(self):
        for value, unit in (
            ("5", "TB"),
            ("0.000001", "GB"),
            ("12.5", "GB"),
            ("999999.123456", "TB"),
        ):
            with self.subTest(value=value, unit=unit):
                amount = data_amounts.capacity(value, unit)
                fields = data_amounts.capacity_input(amount)
                self.assertEqual(fields, {"amount": value, "unit": unit})
                self.assertEqual(data_amounts.capacity(fields["amount"], fields["unit"]), amount)

    def test_warnings_use_threshold_precision_for_both_amounts(self):
        warning = SimpleNamespace(kind="rapid", limit=GB + 1_000_000)
        self.assertEqual(data_amounts.warning_volume(warning.limit, warning), "1.001 GB")
        self.assertEqual(data_amounts.warning_volume(GB + 2_000_000, warning), "1.002 GB")
        warning.limit = GB
        self.assertEqual(data_amounts.warning_volume(GB, warning), "1.00 GB")
        warning.limit = 1_000_000
        self.assertEqual(data_amounts.warning_volume(warning.limit, warning), "1.00 MB")
