# LibertyBridge

A local crew internet quota manager for a Debian 13 appliance. Version 0.10 is a single-interface preview. It stores accounts, agreement records and settings on the appliance. **It does not see or control live network traffic.** No cloud service, subscription or router API is required.

[Desktop preview](docs/portal-preview.png) · [Phone preview](docs/phone-preview.png) · [Accounts preview](docs/accounts-preview.png) · [Billing overview](docs/overview-preview.png) · [Service estimates](docs/service-preview.png) · [Operations](docs/operations.md) · [Bridge lab](docs/lab.md) · [Inline deployment plan](docs/inline.md)

## Try the running preview

Open [LibertyBridge](https://172.16.4.2/) from the onboard LAN. Everyone uses the same sign-in form. Verify the [onboard certificate](docs/tls.md) first. On the prepared Debian laptop, this command opens a fresh Firefox ESR window with that issuer trusted only inside the disposable profile.

```sh
bash tools/open-onboard.sh
```

1. Sign in with an administrator account to see your own usage. Select **Administrator** at the lower right to open the console. Select **My usage** to return. Both pages share your four-hour administrator session. Use **Sign out** when finished. The SSH recovery launcher `bash tools/open-preview.sh` provides loopback URLs for use if the LAN portal is unavailable.
2. In **Administrators**, add administrators, disable access or change your own password. Administrative changes require your current password. The initial administrator is created locally with `sudo /usr/local/sbin/libertybridge bootstrap-admin`. It prompts privately and only works before any administrator exists. No administrator sign-in code is required.
3. For a second user at the same time, open the portal in a private window or a different browser profile. Test with fictitious details. The app persists real changes across restarts.
4. Select **Create account**, sign the draft agreement and submit. Normal registration requires no code. Correct a mistyped name or an incomplete drawing in place. The same inline messages appear when renewing an agreement. Once signed, bring your ID and request number to one of the listed administrators. From **Accounts**, compare ID and request number in person, resolve possible duplicate identities and approve. Return to the pending request, then select **Check status**.
5. Sign into the same account from a second profile to try device naming, pausing and removal. Each profile represents a device for this preview. Changes save locally. They have no effect on internet access.
6. Under **Network**, add a test local prefix such as `192.0.2.0/24`. Try a guest visiting `192.0.2.10` and then `198.51.100.1`. Test each device state. Remove test entries afterwards. No packets leave the simulator.

The prepared laptop stores the SSH target under `local/ssh-target`. The optional, untracked `tools/local-known-hosts` pins this Dell's public key on the setup laptop. For another installation pass `user@host` as the first argument and verify the SSH host key. Never put the Debian password in the crew portal.

### Crew data guides

[Data tips](https://172.16.4.2/tips) works before sign-in, with no internet connection. Choose a device, game launcher or media app. Each guide labels the settings that follow you across networks and lists what to restore ashore. The optional sources open external sites.

### Try the usage displays

- On [Overview](https://172.16.4.2/admin?view=sample), compare cumulative usage with even pace across the entire ISP plan. Hover, tap, use the arrow keys or expand **Daily figures**. **Sample data** uses an in-memory example. **Recorded** reads the current ledger. The default switches to recorded usage as soon as the cycle has traffic.
- Open the [sample crew breakdown](https://172.16.4.2/admin?view=sample&crew=1#crew-preview) and expand a day. Actual crew see their own estimates on **My usage**. The service classifier has only been exercised with synthetic input. It does not monitor the LAN.
- [Network → Infrastructure bypass list](https://172.16.4.2/admin/network#bypass) maintains labeled server and container MACs. Use **Test bypass** or **Check decision** to see a dismissible result beside the control. Management IP and DNS changes remain separate.
- **Appliance health** shows the provider clock, synchronization status, latest snapshot, disk space and database usage.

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

- Only people requesting internet access need accounts. Configure the vessel name and public onboard links in **Cutter settings**. The current directory includes Jellyfin and ship information. New installations start with a blank directory. Existing DNS, TLS and service permissions still apply.
- First and last names are required. Middle names are optional and appear on signatures and approval records. Duplicate review uses the first and last names, even if the applicant leaves the middle name blank. Compare the full name with the ID in person. The system has no ID image or number field. Names with similar spelling, aliases or name changes can evade automatic matching. An operator must confirm identity. Select a separate identity only for a genuine namesake.
- Manual addition and forgotten passwords use a ten-minute setup code issued after an ID check. Successful redemption signs out other devices and keeps the original usage. Manual creation still requires a signature and approval. Suspend access to revoke a member's sessions and device registrations.
- Review the [draft agreement and its references](docs/agreement.md) before operational use. Typed names or pointer strokes are stored with the terms version, acceptance time and approval record. PDF receipts contain a hash of the terms. Publishing new terms requires signatures again. The signature is a record of acceptance without a signing certificate.
- Administrator usage starts with an unlimited allowance each patrol. Viewing usage and managing the appliance are available before signing the current agreement. Personal internet access still requires a signature. The Administrator button is visible to signed-in accounts on management-enabled portals. Only enabled administrators can open the console. Public registration creates regular accounts.
- **Accounts** lists the current patrol in a sortable table. Search by name or username and filter by status or allowance. Open the pending banner to review requests oldest first. Select **possible duplicates** to compare flagged requests with their matches.
- **Accounts → Test crew** adds sample users, shows their simulated usage and lets you switch to a test session. Remove the test crew before real enrollment. Leave them in place to exercise archiving with synthetic records.
- **Patrol** lets you download individual signed PDFs for the current patrol. Closing it saves a named or dated [ZIP for offline analysis](docs/operations.md#patrol-archives), revokes crew sessions and clears crew credentials. Returning crew register again. Relink a returning member during approval to preserve current-cycle usage. The billing cycle, administrator accounts and network settings continue. Agree on retention rules before real enrollment.

## Software and tests

For a new, dedicated Debian 13 host, use a trusted checkout and the standard Debian packages. Run the test command as an unprivileged user.

```sh
sudo apt-get install --no-install-recommends python3-fastapi python3-uvicorn python3-argon2 python3-jinja2 python3-reportlab fonts-dejavu-core python3-httpx tzdata openssl iproute2
python3 -B -m unittest discover -s tests -v
sudo bash deploy/install.sh
sudo /usr/local/sbin/libertybridge bootstrap-admin  # First installation only
ip -br -4 address
# Replace enp1s0 with the management interface on this appliance.
sudo /usr/local/sbin/libertybridge-lan enp1s0 --admin
```

The four PDF text tests also use `pdftotext` from `poppler-utils`. Without it, those checks are skipped. Run `python3 -B -m tools.scale_check` to generate 140 synthetic accounts and two registrations per person in temporary storage. It reconciles a simulated week of 47,040 hourly readings and service estimates. The [integrated bridge lab](docs/lab.md) runs as a regular user on a Debian 13 system with user namespaces. Run `bash tools/run-bridge-lab.sh` from the checkout. It uses disposable accounts, a virtual switch, a two-port bridge and a virtual router. The portal installer never starts a collector or connects to a physical port.

On a development machine with Python Playwright and Chromium available, run `python3 -B -m tools.browser_check` to test the mobile and desktop flows on a temporary loopback port with disposable data. To choose a specific browser executable set `LB_TEST_CHROMIUM`. These developer tools are optional on the appliance.

The installer creates a service account, installs root-owned application files under `/opt/libertybridge`, installs a maintenance command, enables the local web service and schedules a daily SQLite snapshot. It installs a restricted network configuration helper and leaves network settings untouched until an administrator explicitly applies changes. The [LAN setup command](docs/tls.md) provisions HTTPS locally and schedules renewal. Omit `--admin` to keep administrator access on the SSH tunnel. The project has no published apt repository yet.
