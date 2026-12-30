"""Offline suffix checks. Keep service keys distinct from fallback estimates."""

import unittest

from libertybridge import classify


class CatalogTests(unittest.TestCase):
    def test_each_suffix_has_one_canonical_owner(self):
        owners = {}
        for key, (label, suffixes) in classify._CATALOG.items():
            self.assertRegex(key, r"^[a-z][a-z0-9_]*$")
            self.assertFalse(key.startswith(("net_", "proto_")))
            self.assertEqual(classify.LABELS[key], label)
            self.assertTrue(suffixes)
            for name in suffixes:
                host = name.encode("ascii")
                self.assertNotIn(host, owners)
                self.assertNotIn(host, classify._DELIVERY)
                self.assertIn(b".", host)
                self.assertEqual(classify.domain_service(host.upper(), shared=True), key)
                owners[host] = key
        self.assertEqual(owners, classify._DOMAINS)

    def test_downloads_use_dedicated_hosts_not_just_storefronts(self):
        for host, expected in (
            (b"images.nflximg.net", "netflix"),
            (b"i.ytimg.com", "youtube"),
            (b"edge.aiv-cdn.net", "primevideo"),
            (b"vod.hulustream.com", "hulu"),
            (b"clips.twitchcdn.net", "twitch"),
            (b"audio.spotifycdn.com", "spotify"),
            (b"v19.tiktokcdn-us.com", "tiktok"),
            (b"edge.sc-cdn.net", "snapchat"),
            (b"content.dropboxapi.com", "dropbox"),
            (b"dl.boxcloud.com", "box"),
            (b"cdn.steamstatic.com", "steam"),
            (b"epicgames-download1.akamaized.net", "epic"),
            (b"updates-http.cdn-apple.com", "apple_updates"),
            (b"play-lh.googleusercontent.com", "playstore"),
            (b"mail-attachment.googleusercontent.com", "gmail"),
            (b"mask-h2.icloud.com", "private_relay"),
            (b"www.icloud.com", "icloud"),
            (b"apps.itunes.apple.com", "appstore"),
            (b"audio-ssl.itunes.apple.com", "apple_music"),
            (b"dl.delivery.mp.microsoft.com", "microsoft_downloads"),
            (b"download.windowsupdate.com", "windows_update"),
            (b"officecdn.microsoft.com", "office_updates"),
        ):
            with self.subTest(host=host):
                self.assertEqual(classify.domain_service(host), expected)
                self.assertEqual(classify.domain_service(host, shared=True), expected)

    def test_no_app_guess_for_related_infrastructure_or_lookalikes(self):
        for host in (
            b"other.akamaized.net",
            b"other.cdn-apple.com",
            b"lh3.googleusercontent.com",
            b"shared.googleapis.com",
            b"cache.googlevideo.com",
            b"static.fbcdn.net",
            b"tenant.cloudfront.net",
            b"media.amazonaws.com",
            b"content.live.com",
            b"mp.microsoft.com",
            b"play-lh.googleusercontent.com.example",
            b"notsteamstatic.com",
            b"youtubei-googleapis.com",
            b"fakeupdates.cdn-apple.com",
        ):
            with self.subTest(host=host):
                self.assertEqual(classify.domain_service(host), "unknown")
                self.assertNotIn(classify.domain_service(host, shared=True), classify._CATALOG)
