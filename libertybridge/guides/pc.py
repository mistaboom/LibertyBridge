"""Offline steps for Windows and desktop game launchers."""

from .model import Guide, Topic

WINDOWS = Guide(
    key="windows",
    label="Windows",
    lead="Meter the onboard connection, then check OneDrive and any game launchers.",
    topics=(
        Topic(
            title="Set Wi-Fi as metered",
            scope="network",
            steps=(
                "Join the onboard Wi-Fi. Press **Windows key + I** to open **Settings**.",
                "Select **Network & internet** → **Wi-Fi** → the connected network’s name.",
                "Turn on **Metered connection**. On Windows 10, open **Properties** and "
                "turn on **Set as metered connection**.",
            ),
            note="Using a cable? Open **Network & internet** → **Ethernet**, select the "
            "connection if needed and turn on metering there too.",
        ),
        Topic(
            title="Check Windows Update",
            scope="metered",
            steps=(
                "Open **Settings** → **Windows Update**. On Windows 10, go through "
                "**Update & Security** first.",
                "Select **Advanced options**. Leave **Download updates over metered "
                "connections** off.",
            ),
            note="Priority updates can still download. Keep security protection on and "
            "save large optional updates for shore Wi-Fi.",
        ),
        Topic(
            title="Check OneDrive uploads",
            scope="temporary",
            steps=(
                "Find the white or blue cloud by the clock. Click the **up arrow** to see "
                "hidden icons. OneDrive may already be paused on metered Wi-Fi.",
                "If syncing, right-click the cloud → **Pause syncing** → **24 hours**. "
                "Check each cloud if you have more than one.",
                "Confirm it says **Paused**. Check again tomorrow or after a restart.",
            ),
            warning="New edits won’t reach the cloud while paused. Keep a local copy of "
            "important files and avoid opening online-only files underway.",
        ),
        Topic(
            title="Pause Microsoft Store app and game updates",
            scope="temporary",
            steps=(
                "Open **Start** → **Microsoft Store**. Click your profile picture → "
                "**Store Settings**.",
                "Under **App updates**, choose **Pause** and select one to five weeks. "
                "If you see a switch instead, turn it off.",
                "Check **Downloads** for anything already running. Pause large transfers "
                "and note when automatic updates resume.",
            ),
            note="Some publishers use their own updaters. See **PC games** for Steam, "
            "Epic Games and Battle.net.",
        ),
        Topic(
            title="Find the apps using the most data",
            scope="check",
            steps=(
                "Press **Ctrl + Shift + Esc** to open **Task Manager**. Choose "
                "**More details** if shown.",
                "Open **Processes**. Click **Network** until the largest numbers appear "
                "at the top.",
                "Open the busy app and pause its download or sync.",
                "For past usage, press **Windows key + I** and search for **Data usage**. "
                "Select your Wi-Fi connection and check the dates.",
            ),
            note="Windows can include local traffic. Check your LibertyBridge "
            "dashboard for your account’s internet usage.",
        ),
    ),
    ashore="On unrestricted Wi-Fi, resume OneDrive and confirm your files sync. "
    "Resume Store updates and check Windows Update. Leave the onboard network metered.",
    sources=(
        (
            "Microsoft · Metered connections and Windows Update",
            "https://support.microsoft.com/en-us/windows/experience/connectivity-networking/"
            "metered-connections-in-windows",
        ),
        (
            "Microsoft · Pause and resume OneDrive",
            "https://support.microsoft.com/en-us/onedrive/how-to-pause-and-resume-onedrive-sync",
        ),
        (
            "Microsoft · Store app updates",
            "https://support.microsoft.com/en-us/accounts-billing/"
            "get-updates-for-apps-and-games-in-microsoft-store",
        ),
        (
            "Microsoft · Task Manager",
            "https://support.microsoft.com/en-us/windows/experience/performance-optimization/"
            "tips-to-improve-pc-performance-in-windows",
        ),
    ),
)

GAMES = Guide(
    key="games",
    label="PC games",
    lead="A single game patch can use several gigabytes even on metered Wi-Fi.",
    topics=(
        Topic(
            title="Stop downloads before going online",
            scope="check",
            steps=(
                "Set up each launcher on shore Wi-Fi if possible. Leave unused launchers "
                "closed aboard.",
                "In any open launcher, open **Downloads** or its queue. Pause active "
                "downloads, including preloads. Check again after restarting.",
                "On Windows, click the **up arrow** by the clock. Right-click unused "
                "launchers and choose **Exit** or **Quit**. Closing the window can leave "
                "them running.",
            ),
            note="A speed limit only makes the download take longer. The full file "
            "still counts against your allowance.",
        ),
        Topic(
            title="Steam",
            scope="app",
            steps=(
                "Open **View** → **Downloads** and pause any active download.",
                "Go to **Steam** → **Settings** → **Downloads**. Under **Updates to "
                "installed games**, choose the option to wait until you launch a game.",
                "Check **Manage Exceptions** if shown. For a game with its own setting, "
                "right-click it in **Library** → **Properties** → **Updates**.",
                "Under **Automatic Updates**, choose **Wait until I launch the game** "
                "or **Only update this game when I launch it**.",
            ),
            warning="Clicking **Play** can start the entire update. Check the download "
            "size before starting a game online.",
        ),
        Topic(
            title="Epic Games Launcher",
            scope="app",
            steps=(
                "Open **Downloads** at the bottom, or **Download Manager** at the "
                "lower left. Pause active downloads.",
                "Open **Library**. Hover over a game and click its **three dots** → **Manage**.",
                "Switch **Auto Update** off. Blue means on. Repeat for each installed game.",
            ),
        ),
        Topic(
            title="Battle.net and World of Warcraft (WoW)",
            scope="app",
            steps=(
                "Click the **Battle.net** logo at the top left → **Settings** → **Downloads**.",
                "Look for **Game Updates** or **Automatic Updates**. Choose "
                "**Never automatically apply updates** and click **Done**.",
                "Open **Download Manager** near the top. Pause any WoW, Classic or "
                "pre-release downloads that are already running.",
            ),
            warning="WoW may require a patch before you can play. If **Update** "
            "replaces **Play**, check the size before clicking.",
        ),
        Topic(
            title="Keep launchers closed when Windows starts",
            scope="device",
            steps=(
                "Open **Start** → **Settings** → **Apps** → **Startup**.",
                "Turn off any listed game launchers you want to open manually. "
                "Exit any that are already running.",
            ),
        ),
    ),
    ashore="On unrestricted Wi-Fi, restore your usual automatic updates and resume paused "
    "downloads. Finish installing patches and test any offline games before leaving.",
    sources=(
        (
            "Steam · Downloads and game updates",
            "https://help.steampowered.com/en/faqs/view/71AB-698D-57EB-178C",
        ),
        (
            "Steam · Default update settings and exceptions",
            "https://steamcommunity.com/games/593110/announcements/detail/4696782040345941642",
        ),
        (
            "Epic Games · Automatic updates",
            "https://www.epicgames.com/help/c-32735058/c-31292734/a12539006",
        ),
        (
            "Blizzard · WoW community discussion of pre-release downloads",
            "https://us.forums.blizzard.com/en/wow/t/91-is-out-why-a-pre-release-download/1014736",
        ),
        (
            "Microsoft · Startup apps",
            "https://support.microsoft.com/en-us/windows/experience/startup-boot/"
            "configure-startup-applications-in-windows",
        ),
    ),
)
