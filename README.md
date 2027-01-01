# LibertyBridge

LibertyBridge 0.30.2 manages individual internet allowances on a Debian 13 appliance. The [transparent two-port bridge](docs/inline.md) supports [live metering and service estimates](docs/monitoring.md) without a cloud service, subscription or router API. Linux counts forwarded bytes independently of service estimates. **Monitor only** records usage while leaving internet access open. Selecting a different mode or returning to monitoring requires the current administrator password.

[Desktop preview](docs/portal-preview.png) · [Phone preview](docs/phone-preview.png) · [Accounts preview](docs/accounts-preview.png) · [Domain alerts preview](docs/policy-preview.png) · [Billing overview](docs/overview-preview.png) · [Usage stats](docs/service-preview.png) · [Operations](docs/operations.md) · [Bridge lab](docs/lab.md) · [Stress tests](docs/performance.md) · [Architecture review](docs/architecture-review.md) · [Inline deployment plan](docs/inline.md)

See the [0.30.2 release notes](docs/releases/v0.30.2.md) for stricter outage checks, saved availability history and upgrade guidance.

## Install and update

Use a dedicated Debian 13 machine set up for DHCP. Download [the installer](https://github.com/mistaboom/LibertyBridge/releases/latest/download/libertybridge-install.py) from the [latest signed release](https://github.com/mistaboom/LibertyBridge/releases/latest) and follow the [installation guide](docs/release-install.md). It covers first setup, offline installation and upgrading an older appliance. Setup leaves the host network in place and keeps bridge commissioning separate.

For later updates, open **System → Status → Software updates**. Check for a new version, review the expected interruption and confirm with your administrator password. Version 0.20 removes [previously denied and deleted crew records](docs/operations.md#denying-suspending-and-deleting-accounts), including their signed agreements, from the open patrol. It keeps current accounts and their signatures, monitoring history, settings and closed archives. No GitHub login is needed on the appliance.

## Using the onboard portal

Open the appliance’s HTTPS address from the onboard LAN. Find the address with `ip -br -4 address` at the Debian console and [verify the onboard certificate](docs/tls.md) before signing in. On a workstation with a [local Firefox trust profile](docs/tls.md#device-trust), you can use the optional launcher.

```sh
bash tools/open-onboard.sh
```

1. Sign in with an administrator account to see your own usage. Select **Administration** in the top bar to open the console. Select **My usage** to return. The Administration button repeats the Inbox count when items need attention. Both pages share your four-hour administrator session. Use **Sign out** when finished. The SSH recovery launcher `bash tools/open-preview.sh` provides loopback URLs for use if the LAN portal is unavailable.
2. In **Accounts**, use **+ Account** to add crew or administrators. Expand **Manage** to edit names, allowances and administrator access. Changing roles requires your current administrator password. The initial administrator is created locally with `sudo /usr/local/sbin/libertybridge bootstrap-admin`. It prompts privately and only works before any administrator exists. No administrator sign-in code is required.
3. For a second user at the same time, open the portal in a private window or a different browser profile. Test with fictitious details. The app persists real changes across restarts.
4. Select **Create account**, sign the draft agreement and submit. Normal registration requires no code. Correct a mistyped name or an incomplete drawing in place. The same inline messages appear when renewing an agreement. Once signed, bring your ID and request number to one of the listed administrators. From **Accounts**, compare ID and request number in person, resolve possible duplicate identities and approve. After approval, the bridge can [link the signup device automatically](docs/operations.md#signing-and-approval) when it sees the same hardware MAC on the same network. If the device does not link, select **Check status** or open **My usage** on that device.
5. Sign in to the same account on a second downstream device to try naming, pausing and removal. For a TV or console, [add its built-in hardware MAC](docs/operations.md#devices-without-a-browser) under **Your devices**. Review any private address warning before enabling quotas. Device pauses and the [hardware address requirement](docs/monitoring.md#matching-and-limitations) apply to internet access only in **Enforce quotas**.
6. Under **Network**, review all routed local prefixes and the infrastructure bypass list. Edits affect live measurement when the monitor is enabled.
7. [Captive portal prompts](docs/operations.md#captive-portal) are optional. Choose **Off** or **On for all devices** under **Network → Captive portal**. They run on untagged and single-tag private IPv4 networks during **Enforce quotas**, including new VLANs. Direct HTTPS access works in every mode.

For SSH recovery, pass `user@host` to `bash tools/open-preview.sh` or save the destination in `local/ssh-target`. Verify the SSH host key. The optional, untracked `tools/local-known-hosts` pins it for the saved destination. Keep the Debian password out of the crew portal.

### Crew data guides

**Data tips** works before sign-in, with no internet connection. Choose a device, game launcher or media app. Each guide labels the settings that follow you across networks and lists what to restore ashore. The optional sources open external sites.

### Understanding usage

The [automatic update indicator](docs/operations.md#automatic-updates) turns slowly while a reading is live and makes a quick turn after each successful check, even when the reading stays the same. Close an expandable card to pause its detail checks. Your visible balances keep updating.

- **My usage** shows your balance, uploads, downloads and next reset. Expand **Usage stats** for your own billing graph and one ranked list for the cycle. [Internet traffic estimates](docs/monitoring.md#how-service-and-site-estimates-work) show separate shares for apps and sites, network owners, protocols and unclassified traffic. Local traffic stays out of usage. Expand **Onboard services** to see links your administrator has configured.
- Under **Usage controls**, set an optional [daily budget](docs/operations.md#daily-budgeting) across all your devices. Choose a resume time and time zone. In **Enforce quotas**, reaching the daily budget pauses internet access until the next reset. To pause or rename just one device, open **Your devices → Manage**.
- **Overview** compares recorded vessel usage with even pace across the ISP plan. Hover, tap, use the arrow keys or expand **Daily figures**. **Live traffic this cycle** includes aggregate estimates and an hourly CSV. See [how attribution works](docs/monitoring.md#reading-the-dashboard).
- The bridge [automatically assigns earlier usage](docs/operations.md#assigning-earlier-usage) when an eligible device matches the same VLAN and apparent hardware MAC. Earlier traffic from private MACs or devices with conflicting owners stays **Unassigned**. The vessel total stays the same.
- **[Inbox](docs/operations.md#administrator-inbox)** groups pending applications, crew password reset requests, policy alerts, device conflicts, traffic worker issues and allowance warnings. For a device handoff, compare the owners and keep the registration or remove the device from one or all current registrations.
- Open **Alerts → Domain alerts** to [manage policies](docs/operations.md#policy-alerts), edit blocklist URLs, set a per-connection download threshold or test a domain. Adult, Gambling and Piracy start enabled. VPN / Proxy starts disabled. Use [Usage alerts](docs/operations.md#usage-warning-settings) to adjust rapid-use and allowance warnings. [Alert history](docs/operations.md#alert-history) combines them with domain matches. Review [matching downloads](docs/monitoring.md#policy-alerts) in **Inbox**. The appliance refreshes [domain lists](docs/domain-sources.md) automatically.
- **Network → Infrastructure bypass list** maintains labeled server and container MACs. Use **Appliance IP and DNS** to review and apply address changes. [Network interfaces](docs/operations.md#changing-network-interfaces) lets you reassign wired ports for the next startup.
- Open **System → Status** for software updates, appliance health and logs. **Appliance health** shows the provider clock, synchronization status, latest snapshot, disk space and database usage.
- Select the administrator header’s connection status to open [Upstream connectivity](docs/monitoring.md#upstream-connectivity). Compare crew traffic with failed checks over **24 h** or **3 min**. The rolling percentage online covers measured time in the last 24 hours, including earlier sessions after an observer restart. By default a commissioned bridge checks HTTPS every five seconds. These [configurable checks](docs/monitoring.md#configuring-checks-on-a-metered-connection) use provider data and stay out of crew totals.
- Outage credits start in **Observation only**. Any device download rules out that interval, including a download to bypassed infrastructure. The checks work with an empty bypass list. Review projections by account before enabling **Automatic outage credits** under **Credit settings**. Only applied credits restore allowance. Gross traffic records stay intact. Administrators can download a CSV of credits applied this billing cycle.

## Data plan

| Setting | Initial value |
| --- | --- |
| Capacity | 5 TB, decimal units |
| Planned users | 140, independent of the registration count |
| Reserve | 25% provisional, adjustable by percentage, GB or TB |
| Standard allowance | 26.78 GB per person across every device |
| Total assigned at 140 standard allowances | 3,749.20 GB |
| Unassigned including rounding | 1,250.80 GB |
| Reset | Last calendar day at 4 PM in America/Los_Angeles, provisional |
| Overall cap | Handled by the provider, no automatic vessel-wide stop |
| Rollover | None |

Allowance equals capacity less reserve, divided by planned users, rounded down to 0.01 GB. Uploads and downloads both reduce that single allowance. Unlimited accounts still accumulate usage. Choosing a custom or unlimited allocation does not reduce everyone else's limits. The admin overview flags when capped allowances exceed the planned pool. Infrastructure and unlimited accounts can consume the reserve.

The billing clock uses UTC timestamps converted to the provider’s time zone, independently of the Linux display time zone. A cycle includes the instant of reset and excludes the next reset. A reset on day 31 uses month end in shorter months. Saving a change recalculates the current window immediately. Review changes before saving.

## Accounts and agreements

- Only people requesting internet access need accounts. Set the vessel name in **Settings → Agreement**. Configure public onboard links in **Settings → Services**. New installations use the fictional name **Cutter Harbor Star** and an empty directory. Set the name before enrollment. Upgrades retain saved names, links and current accounts’ signed agreements. Existing DNS, TLS and service permissions still apply.
- First and last names are required. Middle names are optional and appear on signatures and approval records. Duplicate review uses the first and last names, even if the applicant leaves the middle name blank. Compare the full name with the ID in person. The system has no ID image or number field. Names with similar spelling, aliases or name changes can evade automatic matching. An operator must confirm identity. Select a separate identity only for a genuine namesake.
- Manual crew enrollment and forgotten passwords use a ten-minute setup code issued after an ID check. Crew can select **Set or reset password → Request a password reset** to notify the shared Inbox. Successful redemption signs out other devices and keeps the original usage. Manual creation still requires a signature and approval. Suspend access to revoke a member's sessions and device registrations.
- Review the [draft agreement and its references](docs/agreement.md) before operational use. Typed names or pointer strokes are stored with the terms version, acceptance time and approval record. PDF receipts contain a hash of the terms. Publishing new terms requires signatures again. The signature is a record of acceptance without a signing certificate.
- Administrator usage starts with an unlimited allowance each patrol. Viewing usage and managing the appliance are available before signing the current agreement. Personal internet access still requires a signature. Only enabled administrators on management-enabled portals see **Administration** and the **Internet mode** control. The latter appears once the traffic workers have reported in. Public registration creates regular accounts.
- **Accounts** lists the current patrol in a sortable table. Search by name, username or a number such as `#32`. Filter by status, role or allowance. Leave **Pending** selected to see new requests automatically, even after clearing the queue. Select **possible duplicates** to compare flagged requests with their matches.
- **Deny request** and **Delete account** permanently remove the registration and all its signed agreements. Monitoring history stays on file. Use **Suspend account** to keep the account and its agreements while revoking access.
- Download individual signed PDFs for the current patrol under **Agreement → Current signed agreements**. Closing the patrol in **System → Patrol** saves a named or dated [ZIP for offline analysis](docs/operations.md#patrol-archives), revokes crew sessions and clears crew credentials. Returning crew register again. Relink a returning member during approval to preserve current-cycle usage. The billing cycle, administrator accounts and network settings continue. Agree on retention rules before real enrollment.

## Software and tests

For development, use a trusted checkout and the standard Debian packages. See the [portal interface guide](docs/interface.md) for shared components, formatting and browser checks. Run the tests as an unprivileged user. Enable the [local publication checks](docs/updates.md) in each checkout before committing. Start with `deploy/install.sh` only on a fresh host.

```sh
bash tools/enable-public-checks.sh
sudo apt-get install --no-install-recommends python3-fastapi python3-uvicorn python3-argon2 python3-jinja2 python3-reportlab fonts-dejavu-core python3-httpx tzdata openssl iproute2 nftables ca-certificates publicsuffix
python3 -B -m unittest discover -s tests -v
sudo bash deploy/install.sh
sudo /usr/local/sbin/libertybridge bootstrap-admin  # First installation only
ip -br -4 address
# Replace enp1s0 with the management interface on this appliance.
sudo /usr/local/sbin/libertybridge-lan enp1s0 --admin
```

The four PDF text tests also use `pdftotext` from `poppler-utils`. Without it, those checks are skipped. Run `python3 -B -m tools.scale_check` to generate 140 synthetic accounts and two registrations per person in temporary storage. It reconciles a simulated week of 47,040 hourly readings and service estimates. The [integrated bridge lab](docs/lab.md) runs as a regular user on a Debian 13 system with user namespaces. Run `bash tools/run-bridge-lab.sh` from the checkout. It uses disposable accounts, a virtual switch, a two-port bridge and a virtual router. The portal installer never starts a collector or connects to a physical port.

For the [performance results and reproduction commands](docs/performance.md), use the disposable HTTPS, accounting and virtual forwarding tools. Run them from an unprivileged development account. They generate synthetic data and traffic on the test machine.

On a development machine with Python Playwright and Chromium available, run `python3 -B -m tools.browser_check` to test the mobile and desktop flows on a temporary loopback port with disposable data. To choose a specific browser executable set `LB_TEST_CHROMIUM`. These developer tools are optional on the appliance.

The installer creates a service account, installs root-owned application files under `/opt/libertybridge`, installs a maintenance command, enables the local web service and schedules a daily SQLite snapshot. It installs a restricted network configuration helper and leaves network settings untouched until an administrator explicitly applies changes. The [LAN setup command](docs/tls.md) provisions HTTPS locally and schedules renewal. Omit `--admin` to keep administrator access on the SSH tunnel. The project has no published apt repository yet.
