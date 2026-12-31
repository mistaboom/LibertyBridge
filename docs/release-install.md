# Install or update LibertyBridge on Debian 13

## Start with a verified release

Use a dedicated Debian 13 host with systemd. For a new appliance, configure Debian's management interface for DHCP during OS installation. Leave the second cable disconnected. Setup uses the address Debian obtained and leaves interfaces, routes and DNS alone. It never puts the appliance inline.

For an existing installation, keep independent management access and a [verified backup](operations.md#backups). Choose a maintenance window and read the [mode table](#update-behavior) below. The first upgrade installs the update service. Future releases can be installed in **System → Status → Software updates**.

1. Install the bootstrap prerequisites if missing. On a minimal Debian host, run `sudo apt-get update`, then `sudo apt-get install --no-install-recommends python3 openssl ca-certificates`.
2. Obtain `libertybridge-install.py` from the [official LibertyBridge release](https://github.com/mistaboom/LibertyBridge/releases/latest). Keep a trusted copy. The installer contains the public verification key, so the source of this first file matters. Never execute an installer from a mirror or an unverified message.
3. At a terminal in the download directory, run the installer as root.

```sh
sudo /usr/bin/python3 -IB ./libertybridge-install.py
```

The installer downloads and verifies the signed release information, verifies the package and stages it in a private directory. Installed appliances use their pinned public key. A fresh setup installs missing Debian packages. An update skips package installation, account creation and interface selection.

The same signed release includes packet readers for Debian amd64 and arm64. The installer selects the matching module using Debian’s package architecture. Other architectures and source-only installations use the Python reader. The appliance needs no compiler or emulator. To check the installed reader, run the following as an ordinary user.

```sh
cd /opt/libertybridge/current
/usr/bin/python3 -B -s -E -c 'from libertybridge import packet_ring as r; print("native" if r._scan else "Python")'
```

For an offline installation, bring the trusted installer, `libertybridge.json` and `libertybridge.tar.gz` from the same release. Preinstall the [Debian dependencies](../README.md#software-and-tests) including `nftables`, or supply a local Debian package source. From the directory containing all three files, run `sudo /usr/bin/python3 -IB ./libertybridge-install.py --offline .`.

## First startup

Setup uses text prompts at the console. After sign-in, use the normal administration pages for configuration, including [management addresses and interface assignments](operations.md#management-network).

1. Enter the first administrator's name and username at the terminal and set a password at the private prompt. If setup ran without a terminal, use `sudo /usr/local/sbin/libertybridge bootstrap-admin` before exposing the portal.
2. Select the management interface from the displayed addresses to configure HTTPS. Choose explicitly whether administrators may sign in over the LAN. Press Enter to keep local access only. You can [configure LAN HTTPS](tls.md) later.
3. Verify the certificate fingerprint before signing in. In **Settings → Agreement**, replace the fictional vessel name. Add local links in **Settings → Services**. Review the agreement, plan, time zone and networks before registration.
4. Follow the separate [bridge commissioning](inline.md) and [monitoring](monitoring.md#installation-and-recovery) procedures when ready. Software installation does not enable metering or enforcement.

## Update behavior

An upgrade retains the database, current accounts and their signatures, service directory, vessel and plan settings, local TLS files and host network configuration. **Version 0.20** permanently removes agreements and profiles for previously denied and deleted crew in the open patrol. [Review the removal rules](operations.md#denying-suspending-and-deleting-accounts) before updating. The updater takes a verified local database snapshot before replacing the application. The web portal restarts briefly.

| Installation or confirmed mode | Expected impact |
| --- | --- |
| Portal only | No traffic workers are started. Previously active, enabled or partially configured bridge workers require review. |
| Monitor only | Forwarding stays open. Collection pauses briefly and traffic during the gap goes uncounted. |
| Enforce quotas | Internet access pauses while workers are replaced. The controller confirms the block before collection stops and verifies fresh workers before restoring quotas. |
| Block all internet, unknown, changing or unhealthy | Installation stops. Check the bridge before retrying. |

After installation, check the version in **System → Status** and the [portal and worker health](operations.md#routine-checks). Run `systemctl is-active libertybridge-update.socket` to check the updater. An interrupted quota update can leave internet access blocked. Verify both workers, the database, installed version and confirmed mode before restoring quotas. Keep the previous code and a matching database backup together when planning recovery.

### If the updater cannot switch accounts

On Debian 13, the original v0.16.0 and v0.17.0 updater may stop before reading the internet mode. Check `sudo journalctl -b -u 'libertybridge-update@*.service'` for both `runuser: cannot set user id: Operation not permitted` and `Unable to read the installed internet mode.` This check runs before the backup or any service restart.

Inspect `systemctl cat libertybridge-update@.service` and review any local changes first. For the original unit with `User=root`, run `sudo systemctl edit libertybridge-update@.service` and save this override above the comment marking the end of the edit area.

```ini
[Service]
User=
```

The empty setting restores the system service default so the installer can switch to the LibertyBridge account. Leave `NoNewPrivileges=yes` enabled. Check for updates again and retry. The [signed terminal installer](#start-with-a-verified-release) can also run outside the affected service.

## Local release interface

The installer and the appliance update service share `deploy/apply-release.sh`. The caller must authenticate the entire release **before** running any bundled code. Use a private, root-owned staging directory containing the complete `deploy/` and `libertybridge/` trees. Only root-owned regular files and directories without group or public write access are accepted.

The wrapper reads SQLite as the service account and checks the expected portal or bridge mode. The privileged worker installer checks live state again under its maintenance lock. Customized updater units or a different public verification key require operator review. A failed update can leave the new code installed. Never restore an older application against an incompatible schema.

Developers can exercise the installation and worker paths with `bash tools/test-release-install.sh` and `bash tools/test-monitor-update.sh` as an ordinary user on Debian 13 with the application packages, Bubblewrap and unprivileged user namespaces. Both run in disposable network and filesystem namespaces.
