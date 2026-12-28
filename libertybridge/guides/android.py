"""Android phone and tablet instructions for the offline data guide."""

from .model import Guide, Topic

ANDROID = Guide(
    key="android",
    label="Android",
    lead="Mark the onboard Wi-Fi as metered so apps know to limit background downloads.",
    topics=(
        Topic(
            title="Set up metered Wi-Fi",
            scope="network",
            steps=(
                "Join the onboard Wi-Fi and open **Settings**.",
                "On **Pixel** and similar phones, tap **Network & internet** → **Internet**. "
                "On **Samsung Galaxy**, tap **Connections** → **Wi-Fi**.",
                "Tap the connected network or the gear beside it. Tap **View more** if shown.",
                "Tap **Network usage** or **Metered network** → **Treat as metered**.",
            ),
            note="Apps can still transfer data. A “Wi-Fi only” setting can include this network.",
        ),
        Topic(
            title="Pause Google Photos uploads",
            scope="app",
            steps=(
                "Open **Google Photos** and tap your picture or initial at the top right.",
                "Tap **Photos settings** → **Backup**. Turn **Backup** off if you can wait "
                "to upload new photos and videos.",
            ),
            warning="New photos may have no second copy until you resume. Leave the separate "
            "**Android Google Backup** setting alone. Turning it off erases device backups.",
        ),
        Topic(
            title="Pause Play Store and Galaxy Store auto-updates",
            scope="app",
            steps=(
                "Open **Play Store** and tap your picture at the top right.",
                "Tap **Settings** → **Network preferences** → **Auto-update apps**. "
                "Choose **Don’t auto-update apps**.",
                "On Samsung, also open **Galaxy Store** → **Menu** → the gear. "
                "Tap **Auto update apps** → **Never** if available.",
            ),
            note="These choices apply on every network. Keep security fixes current. "
            "Google Play may still deliver critical updates.",
        ),
        Topic(
            title="Find the apps using the most Wi-Fi",
            scope="check",
            steps=(
                "Open **Settings**. On **Pixel**, tap **Network & internet** → **Internet** "
                "→ **Non-carrier data usage**. On **Galaxy**, tap **Connections** → "
                "**Data usage** → **Wi-Fi data usage**.",
                "Check the dates and find the app using the most data. Open that app and "
                "check its settings for automatic downloads, backups or autoplay.",
            ),
            note="Your phone can include local traffic and other Wi-Fi networks in these totals. "
            "Check LibertyBridge for your account usage.",
        ),
    ),
    ashore="Leave the onboard Wi-Fi metered. On unrestricted Wi-Fi, restore app updates in "
    "each store you changed. Turn Google Photos backup back on if you paused it. Tap your "
    "picture and check for **Backup complete**.",
    sources=(
        ("Google · Metered Wi-Fi", "https://support.google.com/android/answer/9654714?hl=en"),
        (
            "Samsung · Galaxy Wi-Fi settings",
            "https://www.samsung.com/ca/support/mobile-devices/"
            "connect-your-samsung-galaxy-to-the-internet/",
        ),
        (
            "Android Authority · Galaxy metered Wi-Fi walkthrough",
            "https://www.androidauthority.com/android-setting-metered-connected-wi-fi-mobile-hotspots-3649733/",
        ),
        (
            "Google Photos · Backup controls",
            "https://support.google.com/photos/answer/6193313?co=GENIE.Platform%3DAndroid&hl=en",
        ),
        (
            "Google One · Device backup and deletion",
            "https://support.google.com/googleone/answer/9149304?co=GENIE.Platform%3DAndroid&hl=en",
        ),
        ("Google Play · App updates", "https://support.google.com/googleplay/answer/113412?hl=en"),
        (
            "Samsung · Galaxy Store updates",
            "https://www.samsung.com/us/support/answer/ANS10002628/",
        ),
        ("Verizon · Pixel Wi-Fi usage", "https://www.verizon.com/support/knowledge-base-308405/"),
        ("Samsung · Galaxy data usage", "https://www.samsung.com/us/support/answer/ANS10002914/"),
    ),
)
