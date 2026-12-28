"""Check all guides, including new ones, without contacting the vendors."""

import re
import unittest
from urllib.parse import urlsplit

from libertybridge.guides import GUIDES, SCOPES


class GuideTests(unittest.TestCase):
    def test_unique_local_anchors_and_valid_topics(self):
        self.assertEqual(len(GUIDES), len({guide.key for guide in GUIDES}))
        for guide in GUIDES:
            with self.subTest(guide=guide.key):
                self.assertRegex(guide.key, r"^[a-z][a-z0-9-]*$")
                self.assertTrue(guide.label and guide.lead and guide.ashore)
                self.assertTrue(1 <= guide.expanded <= len(guide.topics))
                for topic in guide.topics:
                    self.assertIn(topic.scope, SCOPES)
                    self.assertTrue(topic.title and topic.steps and all(topic.steps))
                    for line in (*topic.steps, topic.note, topic.warning, guide.ashore):
                        self.assertNotIn("**", re.sub(r"\*\*[^*]+\*\*", "", line))
                for label, link in guide.sources:
                    parsed = urlsplit(link)
                    self.assertEqual(parsed.scheme, "https")
                    self.assertTrue(label and parsed.hostname and not parsed.username)
