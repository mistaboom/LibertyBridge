"""Onboard Wi-Fi guidance for Apple devices."""

from .model import Guide, Topic

_PHOTOS = ("Apple · Pause iCloud Photos uploads", "https://support.apple.com/en-us/108782")

IPHONE = Guide(
    key="iphone",
    expanded=2,
    label="iPhone & iPad",
    lead="Turn on Low Data Mode for this Wi-Fi and switch off iCloud Backup separately.",
    topics=(
        Topic(
            title="Turn on Low Data Mode",
            scope="network",
            steps=(
                "Join the onboard Wi-Fi. Open **Settings** → **Wi-Fi**.",
                "Tap the circled **i** beside the network with the checkmark.",
                "Switch **Low Data Mode** on. The switch should turn green.",
            ),
            note=(
                "This reduces background traffic on this Wi-Fi. Check the separate iCloud "
                "Backup switch below even if Low Data Mode is already on."
            ),
        ),
        Topic(
            title="Turn off iCloud Backup",
            scope="device",
            steps=(
                "Go to **Settings** → **your name** → **iCloud** → **iCloud Backup**.",
                "Check the last backup date under **Back Up Now**. Save manual backups "
                "for shore Wi-Fi.",
                "Turn off **Back Up This iPhone** or **Back Up This iPad**.",
                "Reopen **iCloud Backup** and check that the switch is off.",
            ),
            warning=(
                "New changes will lack an iCloud backup on every network. Never delete "
                "an existing backup to save data. Apple keeps stopped backups for up to "
                "180 days. Turn backups back on ashore."
            ),
        ),
        Topic(
            title="Stop automatic iOS or iPadOS downloads",
            scope="device",
            steps=(
                "Open **Settings** → **General** → **Software Update** → **Automatic Updates**.",
                "Find **iOS Updates** or **iPadOS Updates**. Turn off the switch for "
                "**Automatically Install**.",
                "Now turn off **Automatically Download**. This switch may only appear after "
                "the previous step.",
                "Leave **System Files** and security protections on.",
            ),
            warning="Delays can leave your device vulnerable. Update promptly on shore Wi-Fi.",
        ),
        Topic(
            title="Check for photo uploads",
            scope="temporary",
            steps=(
                "Open **Photos** → **Collections** and tap your profile picture. On iOS 18, "
                "tap the profile picture directly.",
                "If uploads are paused, leave them paused. If photos are uploading, tap "
                "**Pause** if available.",
            ),
            note="A manual pause lasts one day. On iOS 17 or earlier, look at the bottom of "
            "**Photos** → **Library** → **All Photos**.",
        ),
        Topic(
            title="Review Saved to iCloud, including Photos and Drive",
            scope="device",
            steps=(
                "Open **Settings** → **your name** → **iCloud**. Tap **See All** beside "
                "**Saved to iCloud**.",
                "Open **Photos** and check **Sync this iPhone** or **Sync this iPad**. "
                "Go back and repeat for **Drive** (sometimes **iCloud Drive**).",
                "Avoid opening large cloud files aboard. If you see a prompt to remove or "
                "download copies, cancel and wait for shore Wi-Fi.",
                "To stop syncing this device on all networks, first save and verify local copies ashore. "
                "Then turn off **Sync this iPhone** or **Sync this iPad** for each app.",
            ),
            warning=(
                "Turning sync off can remove local copies or prompt a large download. "
                "Cancel if unsure. Never choose **Turn Off and Delete** to save data."
            ),
        ),
        Topic(
            title="Stop App Store downloads on every network",
            scope="app",
            steps=(
                "Open **Settings** → **Apps** → **App Store**. On older devices, "
                "go straight to **App Store** in Settings.",
                "Under **Automatic Downloads**, turn off **App Updates**, **App Downloads** "
                "and **In-App Content** where shown.",
            ),
        ),
    ),
    ashore=(
        "On shore Wi-Fi, turn **Back Up This iPhone** or **Back Up This iPad** back on. "
        "Tap **Back Up Now** and check the new backup date. Restore sync and app updates, "
        "then re-enable automatic system updates and run **Software Update**."
    ),
    sources=(
        ("Apple · Wi-Fi Low Data Mode", "https://support.apple.com/en-us/102433"),
        ("Apple · Automatic iOS and iPadOS updates", "https://support.apple.com/en-us/118575"),
        _PHOTOS,
        ("Apple · iCloud Backup", "https://support.apple.com/en-us/108366"),
        ("Apple · Backup retention", "https://support.apple.com/en-us/108922"),
        ("Apple · Saved to iCloud", "https://support.apple.com/en-us/118225"),
        ("Apple · Turning off iCloud Photos safely", "https://support.apple.com/en-us/102179"),
        ("Apple · iCloud Drive", "https://support.apple.com/guide/icloud/mm203b05aec8/icloud"),
        ("Apple · App Store settings", "https://support.apple.com/guide/iphone/iph3dfd91de/ios"),
    ),
)

MAC = Guide(
    key="mac",
    label="Mac",
    lead="Limit background data, then check Photos, synced folders and app downloads.",
    topics=(
        Topic(
            title="Turn on Low Data Mode",
            scope="network",
            steps=(
                "Join the onboard Wi-Fi. Click the **Apple menu** at the top left.",
                "Open **System Settings** → **Wi-Fi**. Click **Details** beside the "
                "connected network.",
                "Turn on **Low Data Mode**. Click **OK** or **Done** if shown.",
            ),
            note="If the switch is missing on an older Mac, use the individual controls below.",
        ),
        Topic(
            title="Pause iCloud Photos uploads",
            scope="temporary",
            steps=(
                "Open **Photos**. Select **Library** in the sidebar, then **All Photos**.",
                "Scroll to the bottom. If uploads are running and **Pause** appears, click it.",
            ),
            note="Check again tomorrow. A manual pause lasts one day.",
        ),
        Topic(
            title="Check whether Desktop and Documents upload to iCloud",
            scope="check",
            steps=(
                "Open **Apple menu** → **System Settings** → **your name** → **iCloud**.",
                "Click **Drive** or **iCloud Drive**. Look for **Desktop & Documents Folders**.",
                "If enabled, files saved in either folder upload automatically. Save new large "
                "files in a local folder outside iCloud Drive, such as **Downloads**.",
            ),
            warning="Leave the switch alone aboard. Turning it off creates new local folders "
            "and leaves existing files in iCloud Drive.",
        ),
        Topic(
            title="Defer large macOS downloads",
            scope="device",
            steps=(
                "Open **Apple menu** → **System Settings** → **General** → **Software Update**.",
                "Click the circled **i** beside **Automatic Updates**.",
                "Turn off **Download new updates when available**. If needed, first turn off "
                "**Install macOS updates**. Keep security and system file updates enabled.",
            ),
            warning="Delaying updates can leave your Mac vulnerable. Install them promptly ashore.",
        ),
        Topic(
            title="Stop background App Store downloads",
            scope="app",
            steps=(
                "Open the **App Store**. In the menu bar, choose **App Store** → **Settings**.",
                "Uncheck **Automatic Updates** and the options to automatically download "
                "purchases from other devices and in-app content.",
            ),
            note="Apps from other sources, including game launchers, have their own controls.",
        ),
        Topic(
            title="Check what is still using data",
            scope="check",
            steps=(
                "Press **Command + Space**, type **Activity Monitor** and press **Return**.",
                "Click **Network**. Click a bytes sent or received column to sort by it. "
                "Watch which totals keep rising.",
                "Pause the transfer inside the app you recognize. Leave system processes alone.",
            ),
            note="These totals include local traffic. Use LibertyBridge for your allowance.",
        ),
    ),
    ashore=(
        "Restore any automatic downloads you changed. Run **Software Update**, open "
        "**App Store** → **Updates** and let Photos finish uploading on shore Wi-Fi."
    ),
    sources=(
        ("Apple · Wi-Fi settings", "https://support.apple.com/guide/mac-help/mh11935/mac"),
        _PHOTOS,
        ("Apple · Desktop and Documents in iCloud", "https://support.apple.com/en-us/109344"),
        ("Apple · macOS updates", "https://support.apple.com/guide/mac-help/mchla7037245/mac"),
        ("Apple · App Store settings", "https://support.apple.com/guide/app-store/mchlp2257/mac"),
        (
            "Apple · Network activity",
            "https://support.apple.com/guide/activity-monitor/actmntr1006/mac",
        ),
    ),
)
