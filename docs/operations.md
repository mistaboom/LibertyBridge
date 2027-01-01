# Operating LibertyBridge

Open **Administration** on the LAN portal after [verifying the certificate](tls.md). The standalone local listener on `127.0.0.1:8787` is also available through the SSH recovery tunnel. Both endpoints use the same persistent administrator accounts.

## Finding your way around

The portal follows your browser’s light or dark appearance. On **My usage**, check your remaining data and reset time. Unlimited accounts show the amount used. Expand **Usage stats** to see your own cumulative billing graph and the largest data users first. The dashed line runs from zero at the start of the cycle to your allowance at the next reset. Unlimited accounts use the standard allowance for comparison only. The solid line shows your usage through the latest reading, including usage from removed devices. **Your devices** lists current registrations and lets you rename, pause, resume or remove one. Expand **Onboard services** to see links your administrator has configured. Use **Data tips** in the top bar for device guides.

Administrators can open **Administration** from the top bar and return with **My usage**. On smaller screens, tap **Administration** above the page heading to show the same groups as the sidebar. Without JavaScript all the links are visible.

| Group | Pages |
| --- | --- |
| Operations | Overview, Inbox, Accounts |
| Settings | Data plan, Network, Services, Agreement |
| Alerts | Domain alerts, Usage alerts, Alert history |
| System | Status, Patrol |

### Automatic updates

With JavaScript enabled, a small arrow beside a page or card title turns slowly while automatic checks are active. A quick turn confirms a successful check, even when the values are unchanged or the Pending queue is empty. Accounts and Inbox use a page indicator. Other live readings use the card title. Configuration pages can still update badges and review notices without a page indicator. Hover over the arrow to see the last successful check. An amber exclamation mark means updates are delayed. If it persists, reload the page and sign in again if prompted. Your browser’s reduced motion setting stops the animation.

Expandable cards start closed unless you follow a link to a specific item or need to see an error, an active update or a health warning. Opening a card requests fresh details. Closing it stops those detail requests. Visible summaries, such as the daily balance and Inbox count, keep updating. Background tabs pause checks until you return. With scripting disabled, expand cards normally and reload to see newer readings.

| Where | Usual check interval while visible |
| --- | --- |
| My usage, daily balance, Inbox and its badges, internet mode, upstream indicator, Overview totals and account changes | 5 seconds |
| Usage stats, Overview chart and ranking, Accounts usage column, alert history, logs, connectivity report and software status | 10 seconds |
| Appliance health | 30 seconds |
| Active update progress | 3 seconds, including retries during restart |

Checks read the latest saved meter totals. The time between a transfer and an on-screen change also includes the meter’s recording interval. An open editor can delay replacement of its section. In Accounts, existing balances can still change while you type. Save or close the editor to see pending roster changes. Background checks never submit a form or change the bridge mode.

### Working with tables

Use **+ Account**, **+ Policy** or **+ Service** beside the page title to open the creation form. On narrow screens the button moves below the title.

With JavaScript enabled, select a column heading to sort and select it again to reverse the order. Search and filters work together. **Show all** clears them while keeping the sort order. Narrow screens stack each record’s values. In [landscape](accounts-landscape.png) or on a tablet, figures fit beside the name and the actions stay on the right. Rotating the screen keeps open editors and filters in place.

You can edit several rows in Accounts, Domain alerts and the Network tables. Saving one row keeps unsaved edits in other rows on the page. If an editor is hidden, clear the filters and open the row again or choose **Discard hidden edits**. Discard affects all hidden drafts in that table. Save before leaving the page. If someone else changed the record, reload and check the latest values before retrying.

Without JavaScript, use the review links and the controls in or below each row. When correcting a rejected form, check the restored fields and re-enter passwords and confirmations. Enter a service address again if the portal omitted it for privacy.

## First installation

Start Debian 13 with DHCP on the management interface. A DHCP reservation keeps the HTTPS address stable. LibertyBridge leaves Debian networking in place, including any existing static address and resolver. Use **Network → Appliance IP and DNS** to review installed settings or pending changes. **Network → Network interfaces** lists the wired ports available for a [planned change](#changing-network-interfaces).

New databases use the fictional vessel **Cutter Harbor Star** and an empty service directory. Open **Settings → Agreement** and review the vessel name and agreement text together. Publishing either change creates a new version that everyone must sign. Earlier signed PDFs retain their original name and wording. Use **Settings → Services → + Service** to add public links. Review **Data plan** before inviting crew. Software upgrades preserve vessel names, links, pending network changes, agreement versions and signatures for current accounts. See [account removal](#denying-suspending-and-deleting-accounts) for the version 0.20 cleanup.

## Daily budgeting

Open **My usage → Usage controls**. Check **Use a daily budget**, enter the daily resume time in 24-hour format such as **06:30** or **18:00**, choose your time zone and select **Save daily budget**. This optional setting covers uploads and downloads on all your devices. Unlimited allowances have no daily cap. Clear the checkbox and save to turn it off.

Your first budget starts when you enable it. The bridge divides your remaining cycle data by the number of budget days left, including today. A partial day at either end of the cycle gets one share. For example, with 12 GB left and four days to go you get 3 GB today. If you use only 1.5 GB, the next three days share 10.5 GB, starting with 3.5 GB tomorrow. Changing the schedule starts a new share from the data still available. Saving an unchanged schedule keeps today's usage.

**Usage controls** shows today's balance and the next reset in the selected time zone even when the card is collapsed. A repeated local time uses the first occurrence. A missing time moves forward by the daylight saving gap. The billing cycle takes priority if it resets sooner.

In **Enforce quotas**, reaching the budget pauses internet access across your devices. The controller checks every few seconds, so a transfer can exceed the threshold slightly. The meter records every forwarded byte. Any applied [outage credits](monitoring.md#choosing-an-outage-credit-mode) reduce usage against both the daily budget and the cycle allowance. Onboard services and the portal remain available. At the next reset, eligible devices resume automatically. Manually paused devices, suspended accounts and exhausted monthly allowances stay blocked. **Monitor only** displays the budget without enforcing it, and **Block all internet** takes priority.

## Shared devices and signing out

Before handing over a borrowed device, select **Sign out**. This removes it from **My usage → Your devices** and ends your sessions in all browsers the bridge has matched to that device. You can also select **Manage → Remove** from another signed-in device. Your other devices stay connected. Closing a tab or letting the portal session expire leaves the registration in place.

Each account can have multiple devices. Each device has one owner at a time. Several browsers signed in to the same account share one entry, name and pause setting. When another approved user signs in, the bridge transfers the registration after verifying the new connection. A pending request cannot take ownership, claim earlier usage or trigger an ownership warning. A new application on a shared device can interrupt the previous user's connection to protect their allowance. After approval, select **Check status** if the connection needs to be matched again. The former owner's browser sessions on that device end. Both accounts keep their own earlier usage. Approval, agreement, address and allowance checks still apply to the new owner.

In **Enforce quotas**, allow a few seconds for the controller to withdraw internet access. **Monitor only** leaves internet access open after sign-out. Onboard services remain available. If the connection check fails, verify the device list from your own phone or computer and remove any remaining entry before handing the device over.

The bridge matches browsers by the network and MAC address observed on the onboard LAN. A different adapter, VLAN or private address can appear as a separate device. A shared proxy or address translator can make separate computers appear to be one. Use the direct HTTPS portal and see [matching and limitations](monitoring.md#matching-and-limitations).

## Devices without a browser

Crew and administrators use the same **My usage → Your devices → Add a device by MAC address** form. Sign the current agreement first. Crew also need approval.

1. On a phone or computer, sign in to the HTTPS portal from the same downstream network as the TV, game console or other personal device. Give the bridge a few seconds to match the browser.
2. On the device you’re adding, choose **Use device MAC** or **Hardware MAC** for this Wi-Fi network. Turn off private addresses, including **Fixed**, **Rotating** and **Randomized**. Reconnect and find the built-in Wi-Fi address in network settings. For a cable, use the Ethernet adapter’s hardware MAC.
3. Enter a name and that hardware MAC. Colons, hyphens and twelve plain hexadecimal digits are accepted. Select **Add device**.
4. While the entry says **Waiting for connection**, open an online app on that device. Wait a few seconds and select **Check again**. After **Linked** appears, retry the app if needed. This device shares your allowance with your other devices, including any [earlier usage the bridge can match](#assigning-earlier-usage).

Open **Manage** beside a device to change its name, pause or resume internet access, or remove it. To correct a MAC, remove the entry and add it again. Removing a device keeps its previous usage. A direct portal sign-in on the device takes priority over a manual entry.

If a device stays pending, check the active adapter, the network and the [metering requirements](monitoring.md#matching-and-limitations). A reserved or registered address cannot be claimed. Contact an administrator for a conflict or a hardware MAC flagged as private. Avoid adding personal devices to the infrastructure bypass list.

## Live traffic

Use the **Internet mode** menu in the top bar on a management-enabled portal, including your personal dashboard. It appears once the traffic workers have reported in. **Monitor only** measures without cutting off traffic. **Enforce quotas** applies account and device permissions. **Block all internet** includes administrators and server bypasses. Every change requires the current operator's password. Review the [metering guide](monitoring.md) before changing modes. The [emergency cable bypass](inline.md#emergency-bypass-with-one-cable) works without the portal.

Review **Network → Device addresses** before enforcement. The default warns users about private addresses in monitoring and denies those personal connections in quota mode. See [address checks](monitoring.md#matching-and-limitations) for exceptions. Use [Inbox](monitoring.md#policy-alerts) to review substantial downloads associated with listed domains. The [domain catalog](domain-sources.md) refreshes automatically.

### Worker health and recovery

**Overview → Live traffic this cycle** and `sudo /usr/local/sbin/libertybridge status` show the meter and controller heartbeat ages. In quota mode, the controller reads back both port leases and the installed permission sets. Counts refer to personal device links and infrastructure MACs. They do not measure connected people or prove end-to-end service. Missing, failed or expired confirmation hides unverified counts. A fresh sample is required after a controller restart or adapter change, even after a clock correction. Check the reason shown, the requested and confirmed modes and the clock. Confirm actual traffic from a crew device and a server.

Check the management address before narrowing **Unmetered networks**. Add a covering replacement first. A commissioned bridge also checks a new static address before applying it. If a previous configuration omitted management, use the local console with the correct adapter pair attached.

1. Run `sudo /usr/local/sbin/libertybridge status`. Review the requested mode. Repair may allow a previously requested return to Monitor only to take effect immediately.
2. Run `sudo /usr/local/sbin/libertybridge repair-management`. Check the displayed management address locally. Type the displayed host prefix to confirm or press Enter to cancel. This adds only the live bridge IPv4 address as a /32 if missing. IP, DNS, TLS, cabling, DHCP and the requested mode stay unchanged.
3. Check both services, the confirmed mode, verified permissions in quotas and actual connectivity. Add all intended routed LAN prefixes. The host entry alone cannot restore every service. If the address or cabling is incorrect, use console access and the [physical bypass](inline.md#emergency-bypass-with-one-cable). Changing to DHCP can change the portal address and certificate. It is a separate management change.

### Administrator inbox

Open **Administration → Inbox** to see the queue shared by all administrators. The badge counts every outstanding item, including those beyond the previews. On management-enabled portals, administrators see the same number on the **Administration** button when loading **My usage** or **Data tips**. Reload either page for a fresh count. The collapsed mobile menu repeats the badge too. A zero count hides it. For example, three pending applications and two rapid-use warnings add five to the badge. One account can contribute to several cards.

Expand a card to see individual items and their actions. You can keep several cards open. Opening or closing a card leaves its items pending. When the last item clears, the card disappears for everyone. The Inbox checks for changes about every 5 seconds while visible. An unsaved review stays in place while other groups refresh. Use **Refresh** for an immediate check or when JavaScript is unavailable.

- **Check internet controls** keeps the fault and **Check bridge** shortcut visible. Expand the card for the last reports from the meter and controller. The fault clears when the workers confirm a healthy state.
- **Account approvals** previews the five oldest applicants. Select **Review requests** for the [full queue](#reviewing-accounts) even when the card is closed. Account alerts show the full name, username and account number when available. **View account** opens the registration.
- Expand **Password reset requests** to issue a setup code or dismiss a request. **Device conflicts** and **Domain alerts** keep the **Review network** and **View alert history** shortcuts visible even when closed.
- **Rapid use** shows the threshold, window and total. When available, it also shows the upload and download split and the last recorded minute. **Near limit** and **Allowance reached** show the balance or overage and next reset. Rapid use can appear alongside either allowance warning for the same account.

**Monitor only** records usage while allowing internet access without sign-in. LibertyBridge does not enforce allowances in this mode. A historical unsupported frame count stays visible under **Live traffic this cycle**. Older versions did not record the last report time. New unsupported copies trigger a five-minute advisory there. See [monitoring](monitoring.md) for the distinction between service estimates and forwarded byte counts.

#### Password reset requests

Crew can choose **Set or reset password → Request a password reset** on the sign-in page and enter their username. The public reply is the same for an unknown username. Pending and active crew can have one open request each. A request leaves the password and access unchanged.

In **Inbox**, expand **Password reset requests**. Check the person's ID and username in person before using **Help with password setup → Issue one-time setup code**. Give the ten-minute code directly to the verified applicant. Anyone can enter a username, so use **Dismiss request** if the person did not request help. Issuing a code here or through **Accounts** clears the request for everyone. On their device the applicant enters the username, code and new password. This signs out previous sessions and revokes previous device registrations. Administrator passwords stay separate from crew recovery.

#### Policy alerts

Open **Alerts → Domain alerts**. New installations start with four editable policies. Each uses **All lists** and counts downloads on a single connection.

| Policy | Starts | Lists required | Download threshold |
| --- | --- | --- | --- |
| Adult | Enabled | Both | 64 KiB |
| Gambling | Enabled | Both | 64 KiB |
| Piracy | Enabled | One | 256 KiB |
| VPN / Proxy | Disabled | Both | 256 KiB |

Use **Manage** on any row to change the name, lists, matching rule, exceptions or threshold, or to delete the policy. To turn on VPN / Proxy, select **Enabled** and **Save changes**. You can test it while disabled without generating alerts. Saved settings persist across patrols, and removing a default keeps it removed.

Review the [list sources and exceptions](domain-sources.md#starter-policies) before enabling more alerts. A piracy match can involve legitimate file sharing. A VPN provider's website can offer support or downloads. Neither match establishes a violation.

1. Select **+ Policy** beside the page title. Give the policy a unique name of up to 60 characters.
2. Enter one blocklist address per line in **Public list URLs**. Use direct public HTTPS links. Scroll horizontally inside the field to see the rest of a long address. Each line counts as one list. **Manual domains** together count as another list and also work on their own. Each policy supports up to eight lists. The appliance supports 16 policies and 20 distinct list URLs.
3. Choose **Any list**, **All lists** or **At least N lists**. For the last option, enter the required count in **Minimum lists**. For example, requiring two of three sources lets one source miss a domain. Each list gets one vote. Sources can share upstream data.
4. Add **Exceptions** to ignore specific domains for this policy. Manual domains and exceptions each accept up to 500 registrable names such as `example.org`. The rule also covers child hosts such as `www.example.org`. Enter the parent domain without a wildcard, scheme or path.
5. Set **Download threshold (KiB)**. Policies created with **+ Policy** start at **64 KiB**. Enter a whole number from 1 to 1,048,576. Lower values can pick up more background activity. Larger values require a bigger transfer before an alert appears.
6. Compare the domain counts under **Domain coverage**. Local previews show the effect of the rule and exceptions. Select **Check lists** to request missing sources or to update the preview without JavaScript. A dash means a count is unavailable. Expand **Manage** after refreshing the page to check individual [source status](domain-sources.md#automatic-updates).
7. Choose **Save policy**. Saving also queues new lists. An enabled policy needs enough usable lists to meet its match rule. Check **Test a domain** against the saved policies, including disabled policies. It shows which lists matched without visiting the site, recording an alert or sending the domain to a provider.

On a commissioned appliance, a warning above the table appears if a list in an enabled policy fails to refresh or becomes overdue. Check the last successful refresh, internet access and the addresses under **Manage**. The updater retries daily. Removing a URL from all policies ends scheduled downloads for that URL.

The monitor picks up saved rules between capture batches. Downloaded lists can take another minute after refresh. Changes apply to new connections. Review the [crew agreement](agreement.md) when changing what the vessel monitors.

When alerts need attention, select **Review in Inbox** above the [policy table](policy-preview.png) to go straight to the unreviewed downloads. The card disappears when the queue is clear. With JavaScript enabled, Domain alerts and Overview check their review cards about every 5 seconds while the page is visible. Without JavaScript, reload to update the count.

In **Inbox**, expand **Domain alerts** to review the 25 most recent unreviewed groups. The card shows the full count. Each group counts once, even when a download matches several policies. Review the matched lists, transfer evidence and associated full name, account and device. **Unassigned** shows the local address when there was no reliable account link. Embedded content and background activity can also trigger alerts. A match alone cannot establish what a person viewed.

Select **Review** to open the confirmation. Enter an optional note of up to 500 characters, then choose **Mark reviewed for all admins**. **Cancel** leaves the alert pending. No password is required. This clears only the displayed activity for everyone. New activity reopens the alert, even in the same 15-minute group. Reviews leave access and usage unchanged.

**View alert history** opens **Alerts → Alert history**. Previous matches retain their policy names even after edits or deletion. The reviewing username, time and note are visible to administrators and expire with the alert. Avoid including sensitive information in notes. See [how the monitor identifies transfers](monitoring.md#policy-alerts).

#### Usage warning settings

Open **Alerts → Usage alerts** or expand a usage warning in **Inbox** and select **Usage alert settings** to jump to the relevant card. Each card saves independently. The settings apply to all administrators and leave access and billing unchanged. If another administrator changed the same card, reload the saved settings before retrying.

- Under **Rapid use**, choose **On**, set the threshold in GB and the time window in minutes, then select **Save rapid use**. Saving **Off** clears the threshold and keeps the window.
- Under **Allowance**, choose **On** for the near-limit warning, enter a whole percentage from 1 to 99, then select **Save allowance**. Saving **Off** clears the percentage. The warning at 100% stays on.

| Warning | Default and range | What counts |
| --- | --- | --- |
| Near limit | 80%, adjustable from 1 to 99% | Active capped accounts at or above the threshold. This includes earlier patrols linked to the same person in this billing cycle. |
| Rapid use | 2 GB in 60 minutes, adjustable from 0.001 to 10,000 GB and 1 to 1,440 minutes | Assigned uploads and downloads across all devices for one active person, including unlimited accounts. Only the current patrol and billing cycle count. |
| Allowance reached | Always enabled | A capped account with recorded usage at or above its allowance. This replaces a near-limit warning even if someone reviewed it. |

The rapid-use window includes the current UTC minute and the preceding whole minutes. Bytes enter the window when the bridge records a counter reading. For example, the 60-minute setting at 12:15 includes readings from 11:16 through the current part of 12:15. Minute totals start at upgrade and cannot be reconstructed from hourly history. The bridge keeps up to 24 hours of these totals without device or destination details. Sample accounts, infrastructure and unassigned traffic do not generate personal warnings.

The Inbox keeps the latest unreviewed rapid-use alert for each eligible account in the current patrol and billing cycle. While the threshold is met, the Inbox shows the rolling total. After the burst ends, **At alert** shows the time and amount when the meter first detected it. A new burst replaces that account’s pending rapid-use item. The previous entry stays in Alert history. Changing the rapid threshold or window, disabling the rule or reaching the history retention limit clears the saved alert.

**Mark reviewed** clears that account's warning for everyone. A rapid-use warning can return after one configured window if use is still high. Allowance reviews apply to the current allowance and billing cycle. Changing a threshold rechecks the affected warnings. A review leaves other accounts and other kinds of warnings visible. Review actions appear in **System → Status → Logs**. Patrol closure and usage reset clear the short-lived totals, reviews and alert history. Snapshots omit these records and preserve the warning settings.

#### Alert history

Open [Alerts → Alert history](alert-history-preview.png) to see the latest 250 alerts for the current patrol, newest observations first. Search by account, domain or policy. Filter by alert type or review status. Select **Show all** to clear the filters. Without JavaScript, the same entries appear in order and you can use the browser’s Find command. Select **Review in Inbox** to act on an outstanding alert.

Domain entries show the matching policies, download evidence and any review notes. Usage entries show the amount and threshold when the warning first appeared. Ongoing usage does not create a new entry on each reading. Reaching an allowance creates a separate alert from nearing it. **No longer active** means an unreviewed alert no longer applies or was superseded. A pending rapid-use alert can remain reviewable after traffic slows. A reviewed entry keeps the administrator’s username and review time.

The appliance retains up to 20,000 domain groups and 20,000 usage alerts for up to 30 days. Closing the patrol or resetting usage clears both histories. The list is shared by administrators only.

#### Device conflicts

Conflict warnings cover registered and manually requested MACs and infrastructure bypasses. They flag simultaneous IPv4 address or VLAN conflicts during one observation interval, a personal sign-in on an infrastructure address, or reassignment of a registered MAC to another account. A shared device, a server with several addresses or a lease change can explain a warning. An identical cloned connection may be indistinguishable. Verify the device and switch or access point before taking action.

In **Inbox**, expand **Device conflicts** to see the previous owner and current registrations by full name, username and account number. Follow the account links to check the details. If the owner has changed again, compare the owner at the time with the current registrations. Check the MAC, network, device name and connection status. A normal handoff on a shared laptop can trigger this warning.

- Choose **Keep current owner** or **Keep current registrations** when the handoff is correct. This clears the warning for everyone.
- To disconnect a device, expand **Remove device**. When several registrations exist for the same MAC, choose the affected account and network or **All accounts on all networks**. Confirm the removal. A former owner who already lost the registration has nothing left to remove. If the registrations change before confirmation, refresh and review them again.
- Removal ends matched sessions on that device. Other devices, accounts, monitoring records and earlier charges stay intact. **Monitor only** leaves internet access open. A member can sign in again. Use **Suspend account** to prevent sign-in.
- **Mark reviewed** clears other incidents and handoffs with no current registration. It leaves access unchanged.

Every verified handoff is audited and reopens the warning. Other conflict types reappear after more than 15 minutes of quiet. The bridge retains at most 512 conflict groups for up to seven days after their last observation, clears them at patrol closure and omits them from snapshots and patrol exports.

## Captive portal

For manual sign-in, enter the appliance’s HTTPS address in a browser. It works without internet access, including when an allowance is exhausted. Verify [device trust](tls.md#device-trust) before signing in. A device that cannot verify the certificate may suppress the sign-in window. Never enter credentials through a certificate warning.

For an easy-to-remember shortcut, point an [onboard DNS name](tls.md#optional-onboard-dns-names) directly to the appliance. The browser changes to the HTTPS IP address on redirect. Keep the IP address available in case the browser checks the name against the IP certificate before it can follow the redirect. These shortcuts work even with automatic prompts off.

Open **Administration → Network → Captive portal**. In **Automatic sign-in prompts**, choose **Off** or **On for all devices** and confirm with your administrator password. This setting controls prompts independently of internet access. **Monitor only** and **Block all internet** keep prompts inactive. In **Enforce quotas**, only devices without a current grant or infrastructure exception are prompted. Allow a few seconds for a change to reach the bridge.

### If a phone cannot open the portal

Keep the phone connected to the onboard Wi-Fi. Open a regular browser and enter `https://<LAN-IP>/health` in the address bar. Find the address on the LAN console under **Network → Captive portal → When a phone cannot open the portal**. This check works in every internet mode. If the IP triggers a certificate warning, stop and [verify the issuer](tls.md#device-trust).

- **Local network permission prompt.** On Android, check **Settings → Apps → [browser] → Permissions → Nearby devices** if available. [Android controls local network access per app](https://developer.android.com/privacy-and-security/local-network-permission). A browser may also have a [permission for the individual site](https://support.google.com/chrome/answer/114662?co=GENIE.Platform%3DAndroid&hl=en). Only grant access to a browser and site you trust. If you already allowed access, close and reopen the browser, then try the same address in another browser on that phone. Check permissions separately in each.
- **A short status report appears.** The phone reached LibertyBridge. Open `https://<LAN-IP>/` in that browser. If only a shortcut fails, check that onboard DNS points the name to the appliance. A browser using HTTPS can stop at the name check before the redirect because the certificate covers only the IP.
- **Both browsers fail.** Note the exact error code and whether the address bar shows the name or the IP. Compare with another device on the same Wi-Fi and check access to TCP 443. If the phone switches networks, temporarily turn off mobile data for this test and restore it afterward. On Galaxy phones, check [Samsung’s Intelligent Wi-Fi settings](https://www.samsung.com/us/support/answer/ANS10002546/).

### Testing a prompt

1. Leave UniFi Hotspot, External Portal Server and RADIUS off. Keep the existing DHCP service and onboard DNS. Check direct HTTPS from the crew Wi-Fi and confirm that the crew internet path crosses the bridge. Keep separate management access available.
2. Choose **On for all devices**. Use a downstream phone without a current grant on a private IPv4 network. Turn off cellular data during the test. If the hardware address requirement is enabled, use the device’s built-in MAC for this network. **Enforce quotas affects every downstream network.** Use an isolated bridge for a limited trial.
3. During a supervised test, switch **Internet mode → Enforce quotas** and wait for confirmation. Reconnect the phone to Wi-Fi. If no sign-in window appears, try `http://192.0.2.1/` in a browser that permits plain HTTP. This documentation address tests the redirect without DNS. Expect an empty redirect to the configured HTTPS address. The HTTPS portal also works directly. Some systems suppress prompts or require a working DNS answer for their connectivity check.
4. Sign in, satisfy any agreement and approval requirements, and visit **My usage**. Wait a few seconds for the LAN match and grant. Verify internet access and the absence of further redirects. A prompt cannot approve an account, replenish an allowance or bypass a hardware address check.
5. Return to **Monitor only** to restore unrestricted forwarding. Choosing **Off** under Captive portal stops discovery while leaving the current internet policy intact.

### Adding a VLAN

Every single VLAN tag on the downstream trunk follows the same prompt and enforcement policy. Keep the VLAN on the path through the bridge. Use nonoverlapping private IPv4 subnets, provide local DNS and allow the new VLAN to reach the portal on TCP 443. No LibertyBridge VLAN list or management IP per VLAN is needed. Add the subnet to **Unmetered networks** when other routed clients should have pre-login access to services hosted on it. The router and switches still enforce VLAN isolation.

### Optional DHCP discovery

The bridge handles HTTP checks locally without changing the router configuration. For clients that trust the private issuer and support [captive portal discovery](https://www.rfc-editor.org/rfc/rfc8910.html#section-2.1), a DHCP server can also advertise the local [HTTPS API](https://www.rfc-editor.org/rfc/rfc8908.html). Some clients require a hostname or a publicly trusted certificate and will ignore a private IP endpoint.

On the DHCP server for the crew network, add option **114** as a string. Copy the exact HTTPS API URL from **Administration → Network → Captive portal**. Apply it only to the intended network, then renew the test device’s lease. The option advertises the API to all clients on that network. Leave it unset during Monitor only or remove it when ending the test.

For example, in **UniFi Network → Settings → Networks**, select the crew network and add the [custom DHCP option](https://help.ui.com/hc/en-us/articles/360012097513-UniFi-DHCP-Server) under DHCP service management. Keep UniFi's [external portal](https://help.ui.com/hc/en-us/articles/45781275306519-Authorize-Hotspot-Guests-from-an-External-Portal) off to avoid a separate sign-in and authorization step.

## Crew data guides

Share the **Data tips** link (`/tips`) on the LAN portal before crew members sign in. The guide loads entirely from the appliance. Only the optional **Sources** links need internet access. The page also preserves the provider reset time and your configured onboard services.

To link directly to a guide, append `#iphone`, `#android`, `#windows`, `#mac`, `#games`, `#consoles` or `#media` to the Data tips URL. Select **Expand all** to review a guide in full. Without scripting the links move to the corresponding article in a continuous page.

The iPhone checklist covers Low Data Mode and the separate device-wide iCloud Backup switch. Remind crew that disabling backups puts new changes at risk and that removing cloud files can cause data loss. Review **Back ashore** to restore backups, sync and automatic updates. The guide does not change settings on anyone’s device.

For maintainers, edit the guide records in `libertybridge/guides/`. Use the shared `Guide` and `Topic` fields, keep fragment identifiers stable and check vendor references when operating systems or launchers change. Only paired double asterisks mark emphasized labels. The template escapes the rest as plain text.

## Form feedback

Routine checks and correctable errors appear next to the relevant control. Dismiss a message with **×** or correct the entry. Successful saves briefly confirm the change. Signing in, applying network settings and closing a patrol still take you to the resulting page. Without JavaScript, the portal uses ordinary form submissions.

## Overview and billing pace

**Overview** uses recorded uploads and downloads from all crew, infrastructure and unassigned traffic. An empty ledger shows zero. Review the pending banner for account requests. If active capped allowances exceed the planned crew allocation, follow the warning to **Data plan**.

Expand **Crew usage ranking** to see active and suspended crew on the current patrol, highest usage first. **Unlimited only** narrows the list and subtotal to unlimited accounts, including administrators with unlimited personal access. Select a name to manage that account. The bars compare usage with the largest amount in the selected list. Refresh for new readings.

The ranking and Accounts page use the same billing-cycle totals. They include all devices and earlier patrols linked to the same person. Unassigned traffic, infrastructure, simulated accounts and people without a current account can contribute to the whole-network figure without appearing in the ranking. Filtering leaves the vessel chart unchanged. Unlimited accounts can consume the planned reserve. Keep an eye on [rapid use warnings](#usage-warning-settings) as well as overall usage.

The dashed line is the elapsed fraction of the whole ISP plan. The reserve reduces the crew allocation and remains available for infrastructure and unlimited traffic. The solid line stops at the current time. Each point is a cumulative reading through that provider-local reset hour, with a final partial day. The projection scales the average since reset to the full cycle. It is sensitive to bursts early in a cycle. Exceeding the plan triggers no global cutoff. Refresh the page to get a new reading.

Tap or hover on the graph, use the arrow keys, or expand **Daily figures** for the vessel table. Personal dashboards show only the billing cycle graph and one [ranked breakdown](monitoring.md#how-service-and-site-estimates-work). **Unclassified** covers the remaining usage. Estimates never add bytes to a bill.

## System status

Open **System → Status** for **Software updates**, **Appliance health** and **Logs**. Logs list the ten most recent audit entries with the actor and time. Appliance health opens automatically for backup, clock or disk warnings.

On a commissioned bridge, select the connection status next to the vessel name or open **System → Status → Upstream connectivity**. On narrow screens the status appears beside **LibertyBridge**. The **24 h** chart shows crew traffic and marks recent incidents. Select **3 min** to [compare individual checks with traffic](monitoring.md#comparing-failed-checks-with-usage).

Expand the percentage online to see how much of the last 24 hours the observer measured. Saved observations survive restarts and exclude time while the observer was stopped. Open **Projected credits** to review [estimates by crew account](monitoring.md#reviewing-uploads-by-crew-account). Select an event under **Incident history** to see its failed checks and traffic. The report identifies intervals excluded by infrastructure downloads and labels estimates from before that check. Only administrators see these comparisons.

**Credit settings** starts in **Observation only**. Leave it there to test without changing anyone's balance. To restore allowance for future qualifying uploads, select [Automatic outage credits](monitoring.md#choosing-an-outage-credit-mode) and confirm with your current administrator password. Use the CSV link to audit applied credits for this cycle. **Disabled** stops new comparisons and credits. The connectivity observer runs independently of the credit setting and internet mode. At the console, `libertybridge status` shows the saved outage credit mode separately from the connection status.

**Appliance health** shows the provider clock and the operating system’s clock synchronization status, cached for up to a minute. Unknown means the local check was unavailable. Review missing or stale snapshots, future timestamps and low free space before starting a patrol. Archive sizes are part of the database. Snapshots consume additional disk space. The status command performs the same checks.

## Server and container bypasses

Under **Network → Infrastructure bypass list**, enter a descriptive name and the unicast MAC that will be visible on the crew side of the bridge. Select **Add bypass**.

Search saved bypasses by name or MAC address. Select **Name** or **MAC address** to sort, then select the same heading again to reverse the order. **Unmetered networks** has its own search and sort controls for names and CIDR ranges. Choose **Edit** in either table to change or remove an entry. Saving keeps the current search and sort order. If a changed entry no longer matches, select **Show all**. Without JavaScript, the edit and removal forms appear below each entry.

Changing a bypass changes which devices get infrastructure access. Changing an unmetered range changes which traffic the bridge excludes from billing and quota checks. Both rules take effect on the running bridge. A replacement bridge adapter needs neither change. Keep the existing rules if the onboard networks and server MACs stay the same.

A trusted server skips personal approval and quota checks. Both directions of its internet traffic count toward the provider total. Local services use the separate **Unmetered networks** list. A container that shares the host MAC shares its bypass. Give separately visible addresses their own entries. Do not add a shared gateway, access point, or proxy that forwards arbitrary crew traffic. A MAC alone cannot establish trust. Verify the physical attachment and addressing before going inline. External IPv6 remains blocked in the lab. A failed accounting lease stops external access, including infrastructure, while configured local networks remain available.

## Management network

Under **Network → Appliance IP and DNS**, review the stored Debian address and resolver. Choose **Review changes** to save entries for comparison. This step leaves the host untouched. Use **Edit settings**, **Discard changes**, or confirm **Apply IP and DNS** with your current password. IP, DHCP and gateway changes take effect at the next boot. Explicit static DNS servers take effect immediately. Blank DNS leaves the existing system resolver in place. DHCP requires blank DNS fields. Client DNS is configured separately on the devices or through DHCP. Service links retain their DNS names for TLS verification.

This helper supports a single ifupdown management stanza with ordinary resolver files, including the [bridge profile](inline.md) with its port hook. Other layouts show **Copy only** for manual configuration. The socket-activated helper validates the fields and revision independently of the web service. It keeps root-only original files under `/var/lib/libertybridge-network` before changes. It cannot detect all addressing mistakes or fix a broken network remotely. Keep local console access for address changes. After an address change, update the SSH target and verify the new [IP-specific trust anchor](tls.md). Apply any IP changes before scheduling a port change.

### Changing network interfaces

Replacing a physical adapter preserves the ledger, account balances, device links and quota settings. Plan a brief interruption and keep a verified backup and local console available. If the new hardware requires a different driver, make sure Debian recognizes it before relying on it.

1. Label the router and crew cables. Install the new NIC with the appliance powered off. If possible, leave the old adapter installed and connected for the first startup. For example, leave a USB adapter connected while you select its replacement in the portal.
2. Open **Administration → Network → [Network interfaces](interfaces-preview.png)**. Match each wired port by name and MAC address. **Down** can mean that Debian has not brought the adapter up yet. The page excludes virtual and wireless adapters and disables ports already in use elsewhere.
3. On a portal-only appliance, choose **Management**. The existing address settings and any HTTPS binding move together. LAN sign-in permissions stay the same. On a configured bridge choose **Router (upstream)** and **Crew LAN (downstream)**. Management stays on `br-lb`. The bridge uses the router port’s MAC. Check any DHCP reservation before changing it.
4. Confirm cabling and console access, enter the current administrator password and select **Save for next restart**. Review the pending pair. **Cancel interface change** requires the current password. Saving leaves the running services and ports in place.
5. Shut down cleanly with the old pair still connected so the controller can save the [final counter reading](monitoring.md#reading-the-dashboard). Move the labeled cables and remove the old adapter while powered off. Never attach both ports to the same LAN.
6. Start the appliance. Check management, certificate trust and both port assignments. Run `sudo /usr/local/sbin/libertybridge status` to verify the confirmed internet mode and both worker heartbeats. Check for new counter warnings and confirm a small upload and download from a linked device appear under the correct account.

The boot service checks the reviewed files and allows up to 15 seconds for the exact port names and MACs to appear before Debian brings up the interfaces. It backs up the originals under `/var/lib/libertybridge-network/before-*`. Changes preserve the existing arming state. Initial [bridge commissioning](inline.md#commissioning-the-bridge) and arming a disconnected crew port remain separate console operations.

**If the GUI is unreachable**, for example because the original adapter had to come out first, run `sudo /usr/local/sbin/libertybridge repair-interfaces` at the local console. Match the printed port names and MACs to the cables. Enter the names for the router and crew ports, or just Management on a portal-only installation. Review the proposed pair and type `SAVE` to schedule it. Press Enter to leave everything unchanged. To replace an existing pending assignment, type `CANCEL` and run the command again. Follow steps 5 and 6. The console uses the same checks and next-boot activation as the GUI.

If the change fails, check `sudo journalctl -b -u libertybridge-interfaces.service` at the console. A failed or unapplied profile leaves the downstream port detached. Restore management through the installed upstream port or console. Recheck the hardware and confirm the intended assignments in **Network interfaces**, even when keeping the previous pair. Then restart. Check the backup files before repairing a partially written configuration. Customized network layouts require local review.

## Portal updates and the test lab

For a published release, use **System → Status → Software updates**. Review the version and expected interruption before confirming. Keep independent management access and a verified backup. For an existing installation without the updater, follow the [verified release installation guide](release-install.md).

Leave **Software updates** open while the portal restarts. The page reconnects automatically and checks the result without submitting another installation. Without JavaScript, use **Refresh status** after the restart. Wait for confirmation of the installed version and internet mode. If maintenance was interrupted or verification could not finish, check the version, [appliance health](#routine-checks) and internet mode before retrying. **Update failed** indicates that the updater reported a failure during installation.

### Manual maintenance from source

Use the following tools only from a trusted, authenticated checkout. These developer commands run code from the local checkout and bypass the release download and signature checks.

Schema 12 adds worker status, management protection and the shared inbox. Use the portal and monitor update together. Existing agreements and signatures remain in place. To include the monitoring notice, open **Administration → Agreement**, preview the combined draft, edit it and publish after review. Publishing requires fresh signatures. Complete this before inviting crew where possible.

Schema 13 keeps existing **On for all devices** and **Off** settings. An older single-device selection becomes **Off** and the old device address is discarded. Review the setting before enabling prompts across the network. Existing browser links, manual registrations, allowances and signatures remain in place. Backups omit discovery observations and reset prompts to Off on the copy. Use the **portal and monitor update** below on a commissioned appliance.

Schema 14 adds shared [usage warnings](#usage-warning-settings) and the time of the latest new unsupported frame report. Use the portal and worker update together. During a Monitor only update from schemas 11 through 13, an old cumulative frame warning can cause degraded health. The uploader proceeds only if the appliance confirms that exact warning, live workers and the expected network mode. Other failures still require investigation. The updated portal must report healthy status over HTTPS.

Schema 15 released usernames after denial and retained earlier signatures until schema 17.

Schema 16 preserves verified links, existing usage, signatures, and settings. Install the portal and workers together. Older browser registrations without a verified link can only be grouped once the bridge sees the connection. Check **Your devices** for obsolete entries after upgrading. The bridge retains the last verified owner per network and MAC until patrol closure to detect handoffs and reject delayed requests. Backups omit released ownership records and pending sign-outs.

**Schema 17 (0.20)** applies [permanent removal](#denying-suspending-and-deleting-accounts) to previously denied requests and deleted crew accounts in the open patrol. It drops pending ownership claims and related stale warnings, preserves current accounts and their signatures, and adds an index for looking up device usage. Update the portal and workers together.

**Schema 18 (0.21)** adds shared policy reviews, crew reset requests and signing names for corrected profiles. Existing retained policy events enter the Inbox for review. Existing administrator privileges, signatures, allowances and usage carry over. A previously disabled administrator appears as suspended. An earlier personal-only suspension is labeled separately so an operator can still recover management access.

**Schema 19 (0.22)** creates the editable alert policies and preserves existing pending and reviewed alerts. Earlier reviews have no individual note, reviewer or timestamp on the alert. Existing agreements and signatures stay unchanged. Install the portal, monitor and catalog worker together. The installer adds a list request directory and a systemd path unit so the web portal can request downloads without accessing external sites.

**Schema 20 (0.23)** moves each selected blocklist into the policy’s URL field and keeps existing URLs and manual entries. Each existing policy starts at the former 64 KiB threshold. Earlier alerts and review notes stay unchanged. Reload editors that were open during the upgrade. Update the portal, monitor and list updater together.

**Schema 21** adds usage alert history and an index for per-person billing totals. Allow disk space and startup time for the index. Install the portal and workers together. Existing domain alerts, reviews, warning settings and signatures carry over. Usage alerts start with current and new conditions. Older reviews did not store the original readings and cannot be reconstructed.

**Schema 22** adds [automatic device matching after approval](#signing-and-approval). Update the portal and workers together. Existing links stay in place. For an account approved before the update with no verified link, open **My usage** once on the device or sign in again. The upgrade cannot infer ownership from earlier traffic.

**Schema 23** adds Piracy (enabled) and VPN / Proxy (disabled) once to installations that still have exactly the original Adult and Gambling settings. Customized or empty policy sets stay unchanged. Use **+ Policy** and the [starter list addresses](domain-sources.md#starter-policies) to add either policy to a customized installation. Published agreements, signatures and previous alerts stay unchanged. Review the monitoring notice under **Settings → Agreement**.

**Schema 24** builds a per-person daily summary of existing usage for the Inbox, warnings and directory. Allow time and disk space for the first build during the upgrade. Each ledger change updates its summary in the same transaction. Partial UTC days use the original time range. Reviews, limits and expiring alerts are evaluated when requested. The original readings remain authoritative for billing and enforcement. Upgrade the portal and workers together. Use the application's database connection for maintenance so replacements also update the summary.

**Schema 25** adds a temporary record of meter intervals for the administrator outage report. Upgrade the portal, controller and observer together. Existing billing and incident history are preserved. Per-account comparisons start after the upgrade. No earlier meter intervals are inferred. Usage resets and patrol changes clear these diagnostic records.

**Schema 26** adds [daily budgets](#daily-budgeting) shared across a crew account's devices. Existing accounts keep their current allowance with no daily cap until they opt in.

**Schema 27** adds [outage credit settings](monitoring.md#choosing-an-outage-credit-mode) and a separate record of applied credits. An upgrade starts in **Observation only**. Earlier comparisons lack the unassigned download check and cannot change balances. Upgrade the portal, controller and observer together. Check the confirmed internet mode and the credit setting after the update.

**Schema 28** restores the most recent unreviewed rapid-use alert per active account when it matches the current patrol, billing cycle, threshold, window and history retention limits. Earlier history contains only the trigger total and time. The upgrade preserves earlier reviews and allowance settings. Upgrade the portal and workers together.

**Schema 29** records a verified final counter reading for one boot. Existing checkpoints keep their original totals. Upgrading cannot certify an earlier shutdown or erase existing counter warnings. Update the portal and workers together.

**Schema 30** adds an infrastructure download check to each meter interval. No infrastructure registration is required. The update preserves credit settings, earlier estimates and applied credits. Older probes and readings cannot authorize new credits. Update the portal and workers together. When upgrading from a version before 0.30.2 the percentage online starts fresh once. Subsequent upgrades restore measured time from the previous day.

For a portal-only update on a configured workstation, run `bash tools/upload-portal.sh` from a tested checkout. It uses the configured SSH target, pinned host key and local HTTPS issuer. Enter SSH and sudo passwords only in the terminal. The tool checks for a compatible schema and worker files, makes a verified local backup on the appliance, runs the app-only installer and checks the HTTPS health, internet mode and stylesheet. The web listeners restart briefly. The tool leaves network settings and worker services alone.

For a **portal and monitor update** on an already commissioned bridge, coordinate a maintenance window in **Monitor only**. Keep a separate backup before a schema change. Leave the internet mode unchanged until the command finishes. From the workstation, run

```sh
bash tools/upload-portal.sh --monitor-update
```

This Monitor only update requires healthy HTTPS, active workers, matching service definitions, confirmed and requested Monitor only, configured local networks and no restrictive LibertyBridge gate. The passive [accounting table](monitoring.md#how-the-bridge-counts-bytes) can stay active. Version 0.15 upgrades the stock bridge pre-up hook and arms startup protection without reconfiguring the running bridge. It makes a verified appliance snapshot, drains and pauses the meter for the application install and database migration, then resumes collection. Traffic can continue during the update. Upgrading from the packet-only meter leaves a brief gap until the first Linux counter baseline. Later restarts can recover increments from intact counters. After a fresh meter heartbeat, it upgrades the stock 0.13 HTTP redirect service to the new launcher if needed. It refuses customized units. The updater restarts the controller, checks both heartbeats and verifies the mode and HTTPS again. It leaves timers, interfaces and TLS settings in place.

For updates during **Enforce quotas**, keep that mode selected and use `bash tools/upload-portal.sh --quota-update`. The bridge first saves and verifies **Block all internet** across all VLANs, including infrastructure. Onboard management remains available. Only then can workers stop. The installer verifies both workers, the portal services and the kernel block before restoring quota enforcement. A failed upgrade can leave the bridge in Block all internet. Resolve the fault, verify worker health and explicitly restore enforcement from Administration.

The [verified release installer](release-install.md) uses the same mode checks and maintenance lock as the worker update commands. Both leave the router configuration alone.

If interrupted, check both workers and the portal using [Routine checks](#routine-checks). A failed update can leave the new release installed. Verify the release and schema before any rollback. Use the [full maintenance procedure](#updates-and-stopping-services) when service definitions change and the [commissioning procedure](monitoring.md#installation-and-recovery) for an inactive or new bridge.

To test the update workflow offline, install `bubblewrap` on the Debian development machine and run `bash tools/test-monitor-update.sh` as an ordinary user. It uses a disposable SQLite database and simulated SSH, HTTPS, service manager and installer in an isolated namespace.

For a tested application-only upgrade on an existing installation with unchanged service files, use `sudo bash deploy/install.sh --app-only` from the trusted release directory. Take a verified backup first. This updates the application files, runs normal database migrations at startup and restarts the portal. It installs the boot-time interface service and updates the stock network helper unit for read-only port discovery. It leaves TLS scripts and physical port assignments in place. Use the full worker update on a commissioned bridge. Release 0.8 upgrades the application database to version 5. It adds optional service totals and patrol attribution for infrastructure. Existing signatures and terms are preserved. Release 0.11 upgrades schema 5 to 6 by indexing the time and both byte counts together. Allow space and startup time to build the replacement index before the old index is removed. The migration leaves existing readings intact. Schema 9 adds separate metered site counters for [internet traffic estimates](monitoring.md#how-service-and-site-estimates-work). It preserves earlier counters and signatures.

Run the [virtual lab](lab.md) separately as an ordinary user. Its account and usage records live only in temporary storage. Release 0.12 adds schema 7. Release 0.13 adds schema 8 for device address policy, earlier usage matching, site estimates and policy events. Existing aggregate traffic remains intact. Use the [separate commissioning step](monitoring.md#installation-and-recovery) to enable or update both live workers and the catalog timer in Monitor only.

## Routine checks

```sh
sudo /usr/local/sbin/libertybridge status
systemctl is-active libertybridge.service libertybridge-backup.timer libertybridge-network.socket libertybridge-update.socket libertybridge-crew.service libertybridge-redirect.service libertybridge-tls.timer
systemctl list-timers libertybridge-backup.timer libertybridge-tls.timer libertybridge-catalog.timer --no-pager
timedatectl show -p Timezone -p NTPSynchronized
sudo journalctl -u libertybridge.service -u libertybridge-backup.service -n 40 --no-pager
```

The status command checks SQLite and shows the next reset in UTC. The portal displays it in provider time. The health URL through the tunnel is `/health`, with `mode` set to `preview` on a new portal or `monitor` for nonblocking measurement. Check the monitoring and enforcement fields separately.

## Backups

The database is `/var/lib/libertybridge/libertybridge.sqlite3`. The daily job runs at 03:15 UTC. It keeps the seven most recent UTC dates in `/var/lib/libertybridge/snapshots/`. A manual snapshot replaces that day's file. The job uses SQLite's backup API, removes session and setup credentials from the copy, vacuums it and verifies integrity and foreign keys before renaming it into place.

```sh
sudo /usr/local/sbin/libertybridge backup
sudo ls -lh /var/lib/libertybridge/snapshots
```

A snapshot includes names, password hashes, agreement signatures, settings, device history and usage. Older snapshots can retain credentials from before a patrol ended. Keep snapshots private. A second copy on the same SSD cannot protect against drive loss. Set the retention and external backup policy before real enrollment.

Snapshots retain device links, including VLAN, MAC and IP. Version 0.15 preserves a healthy **Monitor only** state in the copy. For restrictive, changing or faulted modes the copy starts in **Block all internet**. The backup clears pending connection requests, pending device matches, counter checkpoints and short-lived classifier data. Check older snapshots carefully, as they can default to Monitor only. Snapshots include policy definitions, manual lists, exceptions and public feed addresses. Both snapshots and patrol ZIPs exclude personal domain totals, detailed domain and usage alerts and their reviews and the temporary index used to match earlier unassigned usage. Both can retain per-device service estimates, including adult and gambling categories, completed assignments and audit records. A copy of the live database can contain all of these details.

For recovery, first verify a candidate separately with the same software version. Keep the original database and any journal files together. First verify Monitor only and bypass physically. Stop both traffic workers, the web service and backup timer, wait for any running backup to finish and set aside the entire state directory. Create a new directory owned by `libertybridge:libertybridge` with mode 0700, copy the selected snapshot into it as `libertybridge.sqlite3` with the same owner and mode 0600, then start the service. Check integrity, patrol, terms and plan before restarting the timer. A restore can re-enable old accounts and change balances. Reconcile access and usage before admitting anyone.

## Signing and approval

For crew and administrator accounts, enter a first and last name. The middle name is optional. The portal trims extra spaces and preserves capitalization. Each name field you fill in needs at least one letter. Accents, apostrophes, hyphens and initials such as J.-P. are fine. If the form flags emoji, unsupported symbols or repeated punctuation, correct the indicated name and try again. Without JavaScript, re-enter any passwords and confirm the agreement or ID check again.

A typed signature must match the applicant's name including any middle name. On first signing and renewal, the panel under the signature shows the expected name and returns focus to the field. For a drawn signature, drag to leave a line. A blank pad or taps alone show a prompt under the pad. Dismissing the prompt preserves the form, including consent, and leaves validation in place. If browser scripting is off, the server restores the form and requires password re-entry during signup. After signing, a pending applicant sees the request number, instructions to bring ID and the names of enabled administrators. Disabled administrators and their login details are omitted.

When a crew member registers on the onboard HTTPS portal, the bridge can remember the device’s apparent hardware MAC and VLAN while approval is pending. Private and locally assigned MACs are excluded from automatic linking, even if the network permits them. A pending request grants no internet permission and adds no usage to the account. After approval, the bridge can link the device automatically when it sees the same MAC on that VLAN again. The device can reconnect with a different IP without another portal visit.

If **Used** stays at zero, have the applicant reconnect the signup device and open an online app. Onboard services alone do not count toward usage. For a private MAC, shared device or [uncertain match](monitoring.md#matching-and-limitations), ask them to select **Check status**, open **My usage** or sign in again on that device. Allow a few seconds for matching, try the app again and refresh **Accounts**.

After **End patrol**, administrator credentials and console access continue. The administrator must sign the agreement for the new patrol to qualify for personal internet access, including when their allowance is unlimited.

## Reviewing accounts

**Administration** displays personal names in uppercase, including in the crew usage ranking, account reviews, policy alerts and signed agreement list. Usernames stay as shown at sign-in. **My usage** and signed PDFs keep the capitalization the person entered. Search by name in either case.

The banner above the **Accounts** table shows the number waiting for approval. Select the banner or **Review requests** on Overview or in the Inbox to see only pending requests, oldest first. Choose **Review** to check the request number, signed PDF and possible matches. Verify the ID in person before approving. Approving or denying a request in this view keeps the queue open. **Show all** returns to the full list. Reviewing or clearing a filter leaves the keyboard closed until you tap a text field. The banner disappears when the queue is empty.

With JavaScript enabled, other pending reviews pause while a change saves and the queue refreshes. If the connection drops during approval, the portal can check the same request number once without submitting it again. **Account is active** means the check confirmed approval. If the portal cannot confirm the result, reload **Accounts** and check the request number before trying again.

Leave **Status → Pending** selected during enrollment. While visible, the page checks for changes about every 5 seconds and keeps your filters, search, sort order and scroll position. An empty queue fills automatically. An unchanged queue skips rebuilding the directory. When approved accounts are visible, balances are checked about every 10 seconds. Close an open review or editor to resume roster updates. Save any hidden edits or select **Discard hidden edits**. Without JavaScript, use **Review requests** and reload for new arrivals.

**Possible duplicate** marks a pending request whose first and last names match an active account, a suspended account or another pending request this patrol. Both requests in a pending pair are flagged. The count is the number of flagged requests. Select it to [review just those requests](duplicate-review.png). The warning names the matching username and status. **Review** compares the full names and account numbers, including any additional matches. Check the ID before deciding which request to keep. Under **Choose an identity**, previously used names and their status appear in full. You cannot select an identity that already has an account this patrol. Use **Different person with the same name** only for verified namesakes.

On large rosters the directory loads controls when you open a row. With more than 12 current matches or more than 12 previous identities, use **Compare all matches and review** to open the full comparison for that request. Without JavaScript, the **Review request** and **Manage account** links load the selected row.

Middle names can be omitted or different. Matching also ignores accents, capitalization and word order. A match alone cannot establish identity. Test accounts only match test accounts. Returning crew without a current account remain available for relinking and do not count as duplicates.

Search by name, username or account number. Enter `#32` for just that number, or `32` to include names and usernames containing those digits. You can combine the status, role and allowance filters, or select a column heading to sort. Select it again to reverse the order. Usage combines uploads and downloads for the current billing cycle. **Manage** opens the selected account's allowance, status and recovery options. Signed copies are available in the expanded row. Approvals and allowance changes preserve your filters, search and sort order. When issuing a password setup code, give the code to the verified user before closing the dialog.

New crew accounts start on **Standard**. Administrators start each patrol on **Unlimited**. Under **Manage → Allowance**, only **Custom** shows the **Custom GB** field. Choose the allowance and select **Save allowance**. Upgrades keep each account’s saved allowance.

### Managing accounts and administrator access

Choose **+ Account** next to **Accounts**. For crew, check ID and issue a setup code. Approval still requires a signed agreement and in-person verification. For a new administrator, check **Administrator**, set the initial password and enter your current administrator password. Direct creation grants management access immediately. The administrator signs the agreement before personal internet use.

Expand **Manage** to correct the first, middle or last name, choose an allowance or change the **Administrator** checkbox. Select **Save changes** once. The username stays fixed. Corrections update the profile and future signatures. Previously signed copies and their index entries keep the original signing name. A red **Review the new terms** panel appears above the balance when another signature is needed.

Only approved accounts can change roles. Enter your own administrator password to confirm. Changing roles signs the person out and keeps their login, current allowance, usage and signed agreements. Removing the role returns the person to ordinary crew membership. Suspended accounts stay suspended. To change your own administrator password, expand your row and select **Change my password**. Replacing your password ends your sessions on every device.

### Denying, suspending and deleting accounts

- **Deny request** removes a pending application. Someone who reapplies gets a new request number and signs again.
- **Manage → Delete account** removes an active or suspended account. Enter the exact username and your current administrator password. For an administrator, this also removes management access across patrols.
- **Suspend account** prevents sign-in while keeping the account, its allowance, usage and signed agreements. Choose **Restore account** to allow sign-in again.

Suspending or restoring another administrator requires your current password and affects both personal and management access. You cannot demote, suspend or delete yourself.

All three actions end sessions, cancel setup codes and release device registrations. In **Enforce quotas** the controller withdraws the account’s access on its next pass. **Monitor only** still lets devices use the internet.

**Deny and Delete are permanent.** Both free the username and remove the login, application, all its signatures and PDFs, device ownership and associated handoff warnings. An audit entry records the administrator's action without naming the removed member. Monitoring and billing history stay intact. Eligible unassigned traffic can still match a hardware MAC under the usual rules. Previously assigned usage stays counted once. Reusing a username does not transfer another account’s bill.

Upgrading to version 0.20 applies this cleanup to all previously denied requests and previously deleted crew accounts in the open patrol, including accounts that once had approval. A replacement account keeps its own signed agreements. Closed patrol archives, downloaded copies and existing backups are unchanged.

## Assigning earlier usage

The bridge automatically assigns eligible earlier usage, including in **Monitor only**. The account must be approved and active with the current agreement signed. The device can [link automatically after approval](#signing-and-approval), through **My usage** or by [manual registration](#devices-without-a-browser). The bridge checks that the same account and active device match at two consecutive counter readings.

Earlier usage must come from the same VLAN and the same globally administered unicast MAC during the current patrol and billing cycle. This address looks like a hardware MAC but cannot prove ownership. The IP can change.

Earlier usage stays **Unassigned** if the MAC was private or locally assigned, or if the bridge detected conflicting owners. This holds even when the IP matches or the network allows private addresses. Administrators cannot assign these bytes manually. Live accounting for linked devices continues as usual.

Allow a few seconds for a match. The bridge groups continuous traffic on another IP into batches of about a minute. After an upgrade, it also checks matches still in the temporary index. Previous assignments stay in place.

Each transfer moves bytes from **Unassigned** to **Crew** and counts toward the person’s allowance without changing the vessel total. Check **System → Status → Logs** for the account number, device number and byte counts.

## Administrator access and previous test records

The web portal no longer creates, switches to or clears test accounts. It also omits the policy simulator and sample charts. Upgrading preserves existing records. Simulated accounts are marked in the directory and any saved readings still contribute to the billing graph. Before live enrollment, review those records and take a backup. If you intend to remove all marked test accounts from the current patrol, use `sudo /usr/local/sbin/libertybridge remove-test-crew` at the console. Keep synthetic trials in an isolated lab.

All accounts sign in through the main portal. The dashboard is the landing page. **Administration** in the top bar opens the console for enabled administrators. **My usage** returns to the dashboard without a new sign-in. Ordinary accounts receive an access-denied message from the server if they try to enter the console. Public registration can only create ordinary accounts. Accounts lists administrators even before their first sign-in each patrol. Each administrator starts a new patrol with an unlimited allowance. The agreement is required for personal internet use. Change the allowance under Accounts. Administrator password changes end all their sessions. Disabling an administrator revokes personal devices too. After upgrading, sign in again if you previously used a crew-only session with an administrator username.

## Patrol archives

In **Settings → Agreement → Current signed agreements**, search by name, username or account number and download individual signed PDF versions for the current patrol. Open **System → Patrol → Review and close patrol**, check the start date, enter an optional name and type `END PATROL`. Unnamed archives use the closing date and provider time. Empty patrols cannot be closed. The internal patrol key isolates each enrollment period and protects against duplicate submissions.

The appliance builds the ZIP, re-reads its contents and verifies the stored bytes before committing the closure. If verification fails, the active records remain available. On success, previous PDF URLs stop working. Sample data is included if present at closing and removed from active totals. Crew accounts and devices are retired. Closure clears personal site totals, domain and usage alerts and temporary earlier usage matches. The system retains real identity and billing history so re-enrollment does not grant another allowance. Only whole archives can be downloaded afterward.

Each ZIP contains the following files.

- `patrol.sqlite3` contains the patrol's crew, approvals, devices, usage, signatures, terms, audit events and settings for offline queries. Archive schema 3 includes per-device service estimates, patrol-scoped infrastructure usage and hourly aggregate traffic. Live device bindings and temporary connection records stay out of the ZIP. Older infrastructure rows without a provable patrol still count on the billing graph. They are omitted from exports. Existing ZIPs keep their original schema. It excludes password hashes, session credentials, device secrets, setup codes, administrator logins and other archives. Use the separate backup process to restore the appliance.
- `agreements/` holds signed PDFs. Match the account and version to `index.csv`.
- `manifest.json` describes the format, dates, row counts and SHA-256 hashes. Reconstructed legacy archives identify missing historical information.

Open **Patrol archives** and download the ZIP to a protected location. Compare its SHA-256 against **Verify or delete archive**. Archives contain sensitive data and are unencrypted at rest. To remove one, type `DELETE` and enter your administrator password. This deletes that ZIP from the live catalog. The SQLite file can reuse freed space. Copies already downloaded or included in earlier daily snapshots persist. Archive deletion does not clear the billing ledger, audit trail or identity history.

## Export current signed agreements

The console export contains one PDF per current signed version and an `index.csv` with acceptance and approval data and SHA-256 hashes. It includes the open patrol’s pending, active and suspended accounts with signed agreements. Use a private directory on the appliance for a manual export. The archive is **unencrypted**. This example uses a unique output directory and only publishes the ZIP after success.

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

## Updates and stopping services

For manual maintenance, run the tests, make a private snapshot and retain a separate copy before any schema change. Use the [verified release installer](release-install.md) for existing appliances. It preserves the database and retains the previous release via `/opt/libertybridge/previous`. The checkout command `sudo bash deploy/install.sh` is for new hosts only. A code rollback may also require restoring a matching database.

On a commissioned bridge, first follow [the maintenance procedure](monitoring.md#installation-and-recovery). Stop both traffic workers and the catalog timer. Check for an active catalog update and let it finish. Wait for any active software update to finish. Stop the portal with `sudo systemctl disable --now libertybridge-tls.timer libertybridge-crew.service libertybridge.service libertybridge-backup.timer libertybridge-network.socket libertybridge-update.socket`. To resume this configured installation run `sudo systemctl enable --now libertybridge-tls.timer libertybridge-network.socket libertybridge-update.socket libertybridge.service libertybridge-crew.service libertybridge-backup.timer`. Data stays in place. Use the [LAN setup command](tls.md) on a new installation. On an inline bridge, run the commissioning step again to restore the workers and timer.

The portal uses twelve-hour crew web sessions and four-hour administrator sessions. Each portal process has 35 shared slots per rolling minute for failed or in-progress sign-ins, registrations and protected actions. Successful sign-ins, registrations and setup-code redemptions release their slots after commit. Most password-confirmed administrative changes still count for the full minute. New registrations also have a separate ceiling of 180 submissions per minute, including successes. This accommodates an initial 140-person enrollment with room for retries. A burst of errors can delay other users for up to a minute. Review [the load tests](performance.md) when sizing another installation. Administrator accounts survive crew patrol changes. Use **Accounts** to suspend former operators. The public reset request form has a separate limit of 35 attempts per minute per portal process.
