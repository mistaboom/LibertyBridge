# Operating the preview

Use [HTTPS administration](https://172.16.4.2/admin) on the LAN after [verifying the certificate](tls.md). The standalone local listener on `127.0.0.1:8787` is also available through the SSH recovery tunnel. Both endpoints use the same persistent administrator accounts.

## Crew data guides

Share [Data tips](https://172.16.4.2/tips) before crew members sign in. The guide loads entirely from the appliance. Only the optional **Sources** links need internet access. The page also preserves the provider reset time and your configured onboard services.

Direct links open the [iPhone and iPad](https://172.16.4.2/tips#iphone), [Android](https://172.16.4.2/tips#android), [Windows](https://172.16.4.2/tips#windows), [Mac](https://172.16.4.2/tips#mac), [PC games](https://172.16.4.2/tips#games), [consoles](https://172.16.4.2/tips#consoles) and [video and chat](https://172.16.4.2/tips#media) instructions. Select **Expand all** to review a guide in full. Without scripting the links move to the corresponding article in a continuous page.

The iPhone checklist covers Low Data Mode and the separate device-wide iCloud Backup switch. Remind crew that disabling backups puts new changes at risk and that removing cloud files can cause data loss. Review **Back ashore** to restore backups, sync and automatic updates. The guide does not change settings on anyone’s device.

For maintainers, edit the guide records in `libertybridge/guides/`. Use the shared `Guide` and `Topic` fields, keep fragment identifiers stable and check vendor references when operating systems or launchers change. Only paired double asterisks mark emphasized labels. The template escapes the rest as plain text.

## Form feedback

Routine checks and correctable errors appear next to the relevant control. Dismiss a message with **×** or correct the entry. Successful saves briefly confirm the change. Signing in, switching accounts, applying network settings and closing a patrol still take you to the resulting page. Without JavaScript, the portal uses ordinary form submissions.

## Overview and billing pace

**Sample data** generates a curve and example crew usage in memory. It writes no traffic, credentials, test accounts or archives. **Recorded** counts both directions of crew traffic, including unlimited users and any saved test crew, plus infrastructure. The overview starts in sample mode when the cycle has no traffic. Use **Recorded** to see a zero ledger. The separate account, plan and health panels always use saved data.

The dashed line is the elapsed fraction of the whole ISP plan. The reserve reduces the crew allocation and remains available for infrastructure and unlimited traffic. The solid line stops at the current time. Each point is a cumulative reading through that provider-local reset hour, with a final partial day. The projection scales the average since reset to the full cycle. It is sensitive to bursts early in a cycle. Exceeding the plan triggers no global cutoff. Refresh the page to get a new reading.

Tap or hover on the graph, use the arrow keys, or expand **Daily figures** for a table. The direct [crew example](https://172.16.4.2/admin?view=sample&crew=1#crew-preview) demonstrates the same ranked bars and daily upload and download totals as a signed-in member sees. Service labels are estimates. **Unclassified** accounts for everything left over, including untagged historical usage. An estimate never adds bytes to a bill.

**Appliance health** shows the provider clock and the operating system’s clock synchronization status, cached for up to a minute. Unknown means the local check was unavailable. Review missing or stale snapshots, future timestamps and low free space before starting a patrol. Archive sizes are part of the database. Snapshots consume additional disk space. The status command performs the same checks.

## Server and container bypasses

Under **Network → Infrastructure bypass list**, enter a descriptive name and the unicast MAC that will be visible on the crew side of the bridge. Select **Add bypass**.

Search saved bypasses by name or MAC address. Select **Name** or **MAC address** to sort, then select the same heading again to reverse the order. **Unmetered networks** has its own search and sort controls for names and CIDR ranges. Choose **Edit** in either table to change or remove an entry. Saving keeps the current search and sort order. If a changed entry no longer matches, select **Show all**. Without JavaScript, the edit and removal forms appear below each entry.

Use **Test bypass** to simulate a signed-out request. The result appears under that entry. **Check decision** shows its result in the simulator. Changing an input clears the old decision. The simulator uses the saved rules and sends no packets. Saving these entries has no effect on the laptop, LAN, management IP or DNS.

A trusted server skips personal approval and quota checks. Both directions of its internet traffic count toward the provider total. Local services use the separate **Unmetered networks** list. A container that shares the host MAC shares its bypass. Give separately visible addresses their own entries. Do not add a shared gateway, access point, or proxy that forwards arbitrary crew traffic. A MAC alone cannot establish trust. Verify the physical attachment and addressing before going inline. External IPv6 remains blocked in the lab. A failed accounting lease stops external access, including infrastructure, while configured local networks remain available.

## Management network

Under **Network**, review the stored Debian address and resolver. Save a draft, compare it with the installed settings and explicitly apply it with your current password. IP, DHCP and gateway changes take effect at the next boot. Explicit static DNS servers take effect immediately. Blank DNS leaves the existing system resolver in place. DHCP requires blank DNS fields. Client DNS is configured separately on the devices or through DHCP. Service links retain their DNS names for TLS verification.

This helper supports a simple single-interface ifupdown installation with ordinary resolver files. Other layouts fall back to draft and export only. The socket-activated helper validates the fields and revision independently of the web service. It keeps root-only original files under `/var/lib/libertybridge-network` before changes. It cannot detect all addressing mistakes or fix a broken network remotely. Keep local console access for address changes. After an address change, update the SSH target and verify the new [IP-specific trust anchor](tls.md). When a different interface is selected, run the LAN setup command again.

## Portal updates and the test lab

For a tested application-only upgrade on an existing installation with unchanged service files, use `sudo bash deploy/install.sh --app-only` from the trusted release directory. Take a verified backup first. This updates the application files, runs normal database migrations at startup and restarts the portal. It skips installation of service definitions, TLS scripts and network helpers. Release 0.8 upgrades the application database to version 5. It adds optional service totals and patrol attribution for infrastructure. Existing signatures and terms are preserved.

Run the [virtual lab](lab.md) separately as an ordinary user. Its account and usage records live only in temporary storage. No production device binding, traffic collection or enforcement service is installed.

## Routine checks

```sh
sudo /usr/local/sbin/libertybridge status
systemctl is-active libertybridge.service libertybridge-backup.timer libertybridge-network.socket libertybridge-crew.service libertybridge-redirect.service libertybridge-tls.timer
systemctl list-timers libertybridge-backup.timer libertybridge-tls.timer --no-pager
timedatectl show -p Timezone -p NTPSynchronized
sudo journalctl -u libertybridge.service -u libertybridge-backup.service -n 40 --no-pager
```

The status command checks SQLite and shows the next reset in UTC. The portal displays it in provider time. The health URL through the tunnel is `/health`, with `mode` set to `preview` and `enforcement` set to false.

## Backups

The database is `/var/lib/libertybridge/libertybridge.sqlite3`. The daily job runs at 03:15 UTC. It keeps the seven most recent UTC dates in `/var/lib/libertybridge/snapshots/`. A manual snapshot replaces that day's file. The job uses SQLite's backup API, removes session and setup credentials from the copy, vacuums it and verifies integrity and foreign keys before renaming it into place.

```sh
sudo /usr/local/sbin/libertybridge backup
sudo ls -lh /var/lib/libertybridge/snapshots
```

A snapshot includes names, password hashes, agreement signatures, settings, device history and usage. Older snapshots can retain credentials from before a patrol ended. Keep snapshots private. A second copy on the same SSD cannot protect against drive loss. Set the retention and external backup policy before real enrollment.

For recovery, first verify a candidate separately with the same software version. Keep the original database and any journal files together. Stop the web service and backup timer, wait for any running backup to finish and set aside the entire state directory. Create a new directory owned by `libertybridge:libertybridge` with mode 0700, copy the selected snapshot into it as `libertybridge.sqlite3` with the same owner and mode 0600, then start the service. Check integrity, patrol, terms and plan before restarting the timer. A restore can re-enable old accounts and change balances. Reconcile access and usage before admitting anyone.

## Signing and approval

A typed signature must match the applicant's name including any middle name. On first signing and renewal, the panel under the signature shows the expected name and returns focus to the field. For a drawn signature, drag to leave a line. A blank pad or taps alone show a prompt under the pad. Dismissing the prompt preserves the form, including consent, and leaves validation in place. If browser scripting is off, the server restores the form and requires password re-entry during signup. After signing, a pending applicant sees the request number, instructions to bring ID and the names of enabled administrators. Disabled administrators and their login details are omitted.

After **End patrol**, administrator credentials and console access continue. The administrator must sign the agreement for the new patrol to qualify for personal internet access, including when their allowance is unlimited.

## Reviewing accounts

The **Accounts** tab shows the number waiting for approval. Select the banner above the table or **Review requests** on Overview to see only pending requests, oldest first. Choose **Review** to check the request number, signed PDF and possible matches. Verify the ID in person before approving. Approving or denying a request in this view keeps the queue open. **Show all** returns to the full list. The count and banner disappear when the queue is empty.

**Possible duplicate** marks a pending request whose first and last names match an active account, a suspended account or another pending request this patrol. Both requests in a pending pair are flagged. The count is the number of flagged requests. Select it to [review just those requests](duplicate-review.png). The warning names the matching username and status. **Review** compares the full names and account numbers, including any additional matches. Check the ID before deciding which request to keep. Use **Different person with the same name** only for verified namesakes.

Middle names can be omitted or different. Matching also ignores accents, capitalization and word order. A match alone cannot establish identity. Test accounts only match test accounts. Returning crew without a current account remain available for relinking and do not count as duplicates.

Search by name or username, combine the status and allowance filters, or select a column heading to sort. Select it again to reverse the order. Usage combines uploads and downloads for the current billing cycle. **Manage** opens the selected account's allowance, status and recovery options. Signed copies are available in the expanded row. Approvals and allowance changes preserve your filters, search and sort order. When issuing a password setup code, give the code to the verified user before closing the dialog.

## Test crew and administrator usage

Use **Accounts → Test crew** to add, try or remove seven fictional accounts on the preview. Approval, allowance, agreement and dashboard controls operate on the saved test data. Look for the Test label and the simulated signature notice. These records affect preview totals. Switching to an active or pending sample ends the admin session. No shared test password is needed. Removal affects only marked current test accounts and their records. The audit trail stays. Console equivalents are `sudo /usr/local/sbin/libertybridge add-test-crew` and `sudo /usr/local/sbin/libertybridge remove-test-crew`.

All accounts sign in through the main portal. The dashboard is the landing page. **Administrator** in the footer opens the console for enabled administrators. **My usage** returns to the dashboard without a new sign-in. Ordinary accounts receive an access-denied message from the server if they try to enter the console. Public registration can only create ordinary accounts. The first dashboard visit per patrol links the administrator to a personal account with an unlimited allowance. The agreement is required for personal internet use. Change the allowance under Accounts. Administrator password changes end all their sessions. Disabling an administrator revokes personal devices too. After upgrading, sign in again if you previously used a crew-only session with an administrator username.

## Patrol archives

In **Patrol**, search for a name or username and download individual signed PDF versions for the current patrol. Select **Review and close patrol**, enter an optional name and type `END PATROL`. Unnamed archives use the closing date and provider time. Empty patrols cannot be closed. The internal patrol key isolates each enrollment period and protects against duplicate submissions.

The appliance builds the ZIP, re-reads its contents and verifies the stored bytes before committing the closure. If verification fails, the active records remain available. On success, previous PDF URLs stop working. Sample data is included if present at closing and removed from active totals. Crew accounts and devices are retired. The system retains real identity and billing history so re-enrollment does not grant another allowance. Only whole archives can be downloaded afterward.

Each ZIP contains the following files.

- `patrol.sqlite3` contains the patrol's crew, approvals, devices, usage, signatures, terms, audit events and settings for offline queries. Archive schema 2 includes available per-device service estimates and infrastructure usage attributable to that patrol. Older infrastructure rows without a provable patrol still count on the billing graph. They are omitted from exports. Existing ZIPs keep their original schema. It excludes password hashes, session credentials, device secrets, setup codes, administrator logins and other archives. Use the separate backup process to restore the appliance.
- `agreements/` holds signed PDFs. Match the account and version to `index.csv`.
- `manifest.json` describes the format, dates, row counts and SHA-256 hashes. Reconstructed legacy archives identify missing historical information.

Download the ZIP to a protected location. Compare its SHA-256 against **Verify or delete archive**. Archives contain sensitive data and are unencrypted at rest. To remove one, type `DELETE` and enter your administrator password. This deletes that ZIP from the live catalog. The SQLite file can reuse freed space. Copies already downloaded or included in earlier daily snapshots persist. Archive deletion does not clear the billing ledger, audit trail or identity history.

## Export current signed agreements

The console export contains one PDF per current signed version and an `index.csv` with acceptance and approval data and SHA-256 hashes. It includes pending, denied and approved records from the open patrol. Use a private directory on the Dell for a manual export. The archive is **unencrypted**. This example uses a unique output directory and only publishes the ZIP after success.

```sh
(
    set -eu
    umask 077
    folder=$(mktemp -d "$HOME/agreement-export.XXXXXXXX")
    sudo /usr/local/sbin/libertybridge export-agreements > "$folder/archive.part"
    python3 -m zipfile -t "$folder/archive.part"
    mv "$folder/archive.part" "$folder/agreements.zip"
    printf '%s\n' "$folder/agreements.zip"
)
```

Automatic archival to an Unraid share is not connected. Configure a restricted share, permissions and retention first. Future automatic export should check the actual mount, queue work locally during outages, verify each delivered file and report failures. Registration should remain available when the share goes offline.

## Updates and stopping the preview

Run the tests from the new checkout, make a private snapshot and retain a separate copy before any schema change. Run `sudo bash deploy/install.sh` from a trusted checkout. It preserves the database and retains the previous release via `/opt/libertybridge/previous`. A code rollback may also require restoring a matching database.

Stop the preview with `sudo systemctl disable --now libertybridge-tls.timer libertybridge-crew.service libertybridge.service libertybridge-backup.timer libertybridge-network.socket`. To resume this configured installation run `sudo systemctl enable --now libertybridge-tls.timer libertybridge-network.socket libertybridge.service libertybridge-crew.service libertybridge-backup.timer`. Data stays in place. Use the [LAN setup command](tls.md) on a new installation.

The preview uses twelve-hour crew web sessions and four-hour administrator sessions. The existing sign-in throttle is shared within each listener. Review rates and concurrent enrollment before a full rollout. Administrator accounts survive crew patrol changes. Use the Administrators page to disable former operators.
