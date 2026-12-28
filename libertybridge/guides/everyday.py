"""Advice shared across devices plus app and console settings."""

from .model import Guide, Topic

START = Guide(
    key="start",
    label="Start here",
    lead="Set up each device before you sign in for internet access.",
    topics=(
        Topic(
            title="Before going online",
            scope="check",
            steps=(
                "Join the onboard Wi-Fi. Open your device guide and follow the steps "
                "for **Low Data Mode** or a **metered connection**.",
                "Check cloud backups and photo uploads. **Wi-Fi only** still includes the "
                "boat’s Wi-Fi. Take a screenshot of the switches you change.",
                "Pause active downloads and quit unused game launchers. Recheck the queue "
                "after a restart or when a timed pause ends.",
            ),
            note="Keep security protection on. If an important update is due, allow for "
            "it in your data budget or install it promptly on unrestricted Wi-Fi.",
        ),
        Topic(
            title="Cut everyday use",
            scope="app",
            steps=(
                "Choose an **onboard service** or a video already saved on your device. "
                "Streaming from the internet uses your allowance.",
                "For online video, select **Data saver** or try **360p** and turn off autoplay. "
                "Switch to voice calls when you can.",
                "Ask messaging apps to wait for you to tap a video before downloading it. "
                "Save large attachments and offline playlists for shore Wi-Fi.",
            ),
        ),
        Topic(
            title="If usage climbs while you’re away",
            scope="check",
            steps=(
                "Check every signed-in phone, laptop and console, including devices left charging. "
                "Look for an active backup, a game patch or a download queue.",
                "Pause the transfer in the app. If you cannot identify it, disconnect the "
                "idle device from Wi-Fi while you investigate.",
                "Remember that a VPN still uses internet data. A device’s network totals "
                "can include local transfers and other Wi-Fi networks.",
            ),
            note="A 2 GB upload and a 3 GB download use 5 GB together, even on separate devices.",
        ),
    ),
    ashore="Reconnect to unrestricted Wi-Fi. Resume backups and photo sync, check the "
    "latest backup date and install pending system, app and game updates.",
)

CONSOLES = Guide(
    key="consoles",
    label="Consoles",
    lead="Set up your console ashore. Opening a game can still trigger a required patch.",
    topics=(
        Topic(
            title="Before connecting a console",
            scope="check",
            steps=(
                "Finish updates on unrestricted Wi-Fi and test any games you plan to play offline.",
                "Check your console below. Turn off automatic game downloads and check for "
                "transfers already in progress.",
                "If you only play offline, disconnect from Wi-Fi or unplug the network cable. "
                "A console in sleep mode can still download updates.",
            ),
            note="Some consoles cannot complete a browser sign-in. These steps only control downloads.",
        ),
        Topic(
            title="PlayStation 5",
            scope="device",
            steps=(
                "Open **Settings** → **Saved Data and Game/App Settings** → **Automatic Updates**. "
                "Turn off **Auto-Download** and **Auto-Install in Rest Mode**.",
                "Open **Settings** → **System** → **Power Saving** → **Features Available in Rest Mode**. "
                "Turn off **Stay Connected to the Internet**.",
                "Press the **PS** button. In **Downloads/Uploads**, select a running game download "
                "and choose **Pause**.",
            ),
        ),
        Topic(
            title="PlayStation 4",
            scope="device",
            steps=(
                "Open **Settings** → **System** → **Automatic Downloads**. Clear "
                "**Application Update Files**.",
                "Open **Settings** → **Power Save Settings** → **Set Features Available in Rest Mode**. "
                "Clear **Stay Connected to the Internet**.",
                "Open **Notifications** → **Downloads**. Select a running game download and "
                "choose **Pause**.",
            ),
        ),
        Topic(
            title="Xbox Series X, Series S and Xbox One",
            scope="device",
            steps=(
                "Press the **Xbox** button. Open **Profile & system** → **Settings** → "
                "**System** → **Updates**.",
                "Clear **Keep my games & apps up to date**.",
                "Open **My games & apps** → **See all** → **Manage** → **Queue**. "
                "Pause any game downloads already running.",
            ),
        ),
        Topic(
            title="Nintendo Switch",
            scope="device",
            steps=(
                "From **HOME**, open the gear labeled **System Settings**. Scroll down to **System**.",
                "Set **Auto-Update Software** to **Off**. If a game asks to download an update, "
                "wait until you have unrestricted Wi-Fi.",
            ),
        ),
    ),
    ashore="Restore the automatic updates and rest mode settings you changed. Resume queued "
    "downloads and install console and game updates before you leave.",
    sources=(
        (
            "PlayStation · Automatic downloads and rest mode",
            "https://www.playstation.com/en-us/support/hardware/automatic-updates-playstation/",
        ),
        (
            "PlayStation · Download controls",
            "https://www.playstation.com/en-gb/support/games/troubleshoot-downloaded-playstation-game/",
        ),
        (
            "Team17 · Xbox update settings",
            "https://support.team17.com/en/articles/317037-xbox-system-update",
        ),
        (
            "Xbox · Finding the queue",
            "https://news.xbox.com/en-us/2021/03/17/xbox-insider-release-notes-alpha-skip-ahead-2108-210315-1900/",
        ),
        (
            "Nintendo · Switch game updates",
            "https://en-americas-support.nintendo.com/app/answers/detail/a_id/22767/",
        ),
    ),
)

MEDIA = Guide(
    key="media",
    label="Video & chat",
    lead="Streaming apps often use their highest quality on Wi-Fi. Change the Wi-Fi setting in each app.",
    topics=(
        Topic(
            title="YouTube on phones and tablets",
            scope="app",
            steps=(
                "Tap your profile picture → **Settings** → **Video quality preferences**. "
                "Choose **Data saver** for **Wi-Fi**.",
                "In **Settings** → **General**, set **Playback in feeds** to **Off** if available. "
                "This stops previews while scrolling.",
                "Tap a playing video. Turn **Autoplay** off at the top of the player.",
                "With Premium, tap your profile picture → **Downloads**. In the downloads menu, "
                "open **Settings** and turn off **Smart Downloads**.",
            ),
            note="Only changing the mobile network option leaves Wi-Fi playback unchanged.",
        ),
        Topic(
            title="Netflix playback quality",
            scope="app",
            steps=(
                "Open Netflix in a browser and sign in. Open **Account** → **Profiles**. "
                "Select your own profile.",
                "Open **Playback settings**. Under data usage, choose **Low**. Save if prompted.",
            ),
            note="Netflix estimates up to 0.3 GB per hour on Low and up to 3 GB per hour in HD. "
            "This change follows the profile across devices.",
        ),
        Topic(
            title="Netflix automatic downloads",
            scope="app",
            steps=(
                "In the phone or tablet app, tap **My Netflix** → your profile name "
                "→ **App Settings**.",
                "Under **Downloads**, tap **Smart Downloads**. Turn off **Download Next Episode** "
                "and **Downloads for You** where available.",
            ),
        ),
        Topic(
            title="WhatsApp group photos and videos",
            scope="app",
            steps=(
                "In WhatsApp, tap **Settings**. On Android, tap the **three dots** first. "
                "Open **Storage and data** → **Media auto-download**.",
                "On **Android**, tap **When connected on Wi-Fi**. Clear **Videos**, **Photos** "
                "and any other types you want to fetch yourself. Tap **OK**.",
                "On **iPhone**, select **Videos** → **Never**. Repeat for **Photos** and "
                "**Documents** if desired.",
                "Tap individual attachments to download just the ones you want.",
            ),
        ),
    ),
    ashore="Download videos for offline use and reset any quality or automatic download "
    "preferences you want back. Recheck them before the next patrol.",
    sources=(
        ("YouTube · Video quality", "https://support.google.com/youtube/answer/91449?hl=en"),
        ("YouTube · Feed previews", "https://support.google.com/youtube/answer/7640367?hl=en"),
        ("YouTube · Autoplay", "https://support.google.com/youtube/answer/6327615?hl=en"),
        ("YouTube · Smart Downloads", "https://support.google.com/youtube/answer/12002587?hl=en"),
        ("Netflix · Playback settings and data estimates", "https://help.netflix.com/en/node/87"),
        ("Netflix · Smart Downloads", "https://help.netflix.com/en/node/122916"),
        (
            "WhatsApp · Android media downloads",
            "https://faq.whatsapp.com/366146522333492/?cms_platform=android",
        ),
        (
            "WhatsApp · iPhone media downloads",
            "https://faq.whatsapp.com/366146522333492/?cms_platform=iphone",
        ),
    ),
)
