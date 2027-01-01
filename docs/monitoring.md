# Internet controls and traffic monitoring

Open **Administration** on the [verified portal](tls.md). The **Internet mode** menu in the administrator’s top bar shows the last confirmed mode. Expand it, select a different mode and confirm with **your current administrator password**, including when returning to Monitor only. A request is distinct from a confirmed change. Wait for the updated status. If the worker is offline, verify at the console.

| Mode | Effect on forwarded internet traffic |
| --- | --- |
| **Monitor only** | Linux counts forwarded bytes. Internet access stays open, including for paused, exhausted and unsigned devices. |
| **Enforce quotas** | Permit configured infrastructure and matched, active devices with current signed terms and a positive shared balance or an unlimited allowance. Count both upload and download. |
| **Block all internet** | Stop external IP traffic on both bridge ports, including administrator devices, unlimited accounts and infrastructure. |

The local network list determines what remains local. The router and switches enforce existing isolation. Keep every routed local prefix in **Network → Unmetered networks**, including management and local IPv6 ranges. Check native and tagged access after any topology change. Never create a second path around the bridge. The [one-cable recovery procedure](inline.md#emergency-bypass-with-one-cable) can restore connectivity even if the appliance loses power.

## Upstream connectivity

Select the connection status, such as **Online**, beside the vessel name in the administrator header to open **System → Status → Upstream connectivity**. On narrow screens it appears beside **LibertyBridge**. The header and open report refresh about every ten seconds. Reload the page if JavaScript is off. The local `libertybridge status` command shows the latest result and the saved outage credit mode on separate lines.

The observer checks the appliance’s own connection through the configured bridge. It needs no router login, API, address or model information. The appliance can have different routing, DNS or access rights from crew devices. It may reach the internet even in **Block all internet**. A failed check cannot distinguish an ISP shutdown from congestion, local filtering or an unreachable test service.

| Reading | Interpretation |
| --- | --- |
| Checking | Waiting for two consecutive successes after startup, an interruption or repeated failures. |
| Online | Two successive targets returned the expected HTTPS response. One or two isolated failures leave the previous reading in place. |
| DNS issue | Lookups failed but HTTPS still worked at a previously verified address. This appeared on three consecutive checks or three times on one host while another kept passing. Check the onboard resolver. |
| Partial | One destination failed its last three checks while another answered all three. Check whether one service is unavailable or filtered. |
| Possible outage (Unstable in the header) | At least three consecutive connection failures without a reply, covering every configured host. |
| Unreachable (No reply in the header) | Six consecutive connection failures or timeouts. Verify service from a crew device and check the provider. |
| Unknown | Missing or stale observations, or inconclusive checks such as DNS errors, rejected destinations, certificate problems or unexpected responses. |

Outage credits start in **Observation only**, independent of the internet mode. The bridge continues to record forwarded traffic even if the provider drops it. A failed check never switches internet mode, stops the meter or changes traffic ownership. Only [automatic credits](#choosing-an-outage-credit-mode) can adjust allowances.

### Comparing failed checks with usage

The **% online · 24 h** reading estimates internet availability over the last day. Expand the status row for the observed time, estimated downtime, latest result, interval and last full success. The percentage divides online seconds by total observed seconds. It uses elapsed time so a long timeout and a quick response can have different weights.

A verified HTTPS reply counts the time since the previous continuous check as online, including a reply at a saved address when DNS failed. A qualifying run of connection failures counts as downtime from the first timed attempt through the last failure. The estimate excludes isolated failures, uncertain results and gaps longer than the check interval plus four seconds. Changing chart ranges leaves the percentage unchanged.

The observer saves the measured time spans locally every five minutes and on a normal stop. A restart or software update restores the unexpired portion without counting the gap. The new session starts fresh checks. Saved spans cannot authorize credits. A power loss may cost up to one checkpoint interval. A backward clock step or damaged checkpoint starts a new measurement. Versions before 0.30.2 only kept these spans in memory, so the first upgrade from those versions starts a fresh percentage.

The **24 h** chart shows up to a day of assigned crew traffic in MB/s. Times are in UTC. Bars show downloads and the line shows uploads. Early in a billing cycle the chart fits the available history and shows when readings began. Each rate averages one to five consecutive, complete minutes with readings from the current patrol and billing cycle. Gaps mean readings are unavailable. Thin vertical markers flag recorded incidents, including brief runs of failed checks. A marker alone cannot confirm an outage.

Select **3 min** to compare recent meter intervals with individual checks. Dots show passes and crosses show failures. Tap or hover over the chart, or use the arrow keys, to read the rates at a particular time.

Fresh connections use the boat’s configured DNS resolver. After a verified HTTPS 204, the observer remembers the successful public address in memory for up to 30 minutes. It renews long-lived connections after ten minutes. A temporary lookup failure can trigger one HTTPS attempt at that address within the original four-second check. The same bridge interface, hostname and TLS checks apply. No public DNS exception is needed. A negative name response, a private address or an invalid certificate does not authorize a retry.

The report separates a successful saved-address check from a failed connection. A failed lookup without a usable saved address remains inconclusive. **Previous DNS lookup still pending** means the prior lookup had not finished. Multiple entries can come from one stalled request. An open HTTPS connection can keep working between lookups, so the observer can miss brief DNS problems.

The observer keeps the 20 most recent runs of at least three consecutive failures. Times are the first and last failed checks in UTC. The report counts each type of failure separately. Older records show only the last error, labeled **Last failure**. A success ends the run. A restart or gap in checks breaks continuity. The independent service saves this history locally on transitions and about once per minute during a prolonged failure. An abrupt stop can lose the most recent observations. The history contains no crew identities, device addresses or packet contents.

### Reviewing uploads by crew account

Open **Projected credits** for estimates by crew account. In automatic mode the summary shows **Applied credits** instead. Both views show projected and applied amounts side by side. Open **Incident history** and select an event for its checks and, where available, a three-minute view of crew traffic. Expand **By crew account** for the breakdown across each account's devices.

1. A comparison requires at least three consecutive attempts without a connection reply, covering every configured host. With four hosts the minimum is four. A silent timeout at a saved address counts. A connection refusal, a fresh TCP connection followed by a stall, or a partial HTTPS reply breaks the run. A silent request on a reused connection can still time out. DNS errors alone, filtering responses and certificate failures never qualify.
2. Only complete meter intervals, normally about three seconds, can qualify. The window starts at the first failed connection attempt after DNS, rounded up to a whole second. It ends at the last failed check, rounded down. Shading includes the measured connection time before the first failure was reported. A recovery check never extends the window. Exclude counter gaps, overflows, clock changes, missing samples and intervals exceeding six seconds including database delays.
3. **Uploads** and **Downloads** show directly assigned crew bytes. Any metered download to a crew account, an unassigned device or bypassed infrastructure rules out the entire interval. With no infrastructure configured, the bridge uses crew and unassigned traffic alone. Only directly assigned crew uploads can receive credit. Infrastructure uploads and later reassignments never earn credits. A covered idle interval can show zero. Missing evidence gives no estimate.

An upload can reach its destination without a reply. Retries may count against the provider plan. Projections can overstate or understate losses. Compare them with independent provider records before drawing billing conclusions.

The comparison covers up to 24 hours in the current patrol and billing cycle, limited to the 20 most recent incidents. The meter retains interval times, account numbers, byte counts and separate indicators for unassigned and infrastructure downloads. It stores no device or destination identifiers in this history. A 64 MiB budget can shorten coverage. Snapshots omit these diagnostics. Estimates from before the infrastructure check stay visible as earlier amounts within the projection and cannot trigger new credits. Older intervals without even the unassigned download check remain available for traffic graphs only. Where no estimate exists, the report may show complete UTC minutes of recent activity for context.

### Choosing an outage credit mode

Open **System → Status → Upstream connectivity → Credit settings**, select a mode and confirm with your current administrator password. The setting applies across internet modes. Changing it does not reverse earlier credits.

| Mode | Behavior |
| --- | --- |
| Observation only | Projects credits for review without changing allowances. This is the default. |
| Automatic outage credits | Applies eligible uploads from new incidents after activation. Projections from before activation never post. |
| Disabled | Stops new meter comparisons and credits. Earlier diagnostics expire normally. Connectivity checks continue. |

The controller can apply each account's uploads once per interval. It requires fresh, continuous checks from the current observer, timed connection evidence and complete meter data. Older incidents with a complete transport breakdown but no timing can support conservative estimates starting a second after the first failed check. They cannot authorize automatic credits.

Applied credits reduce usage against personal allowances and daily budgets. **My usage** shows them separately. Device totals, upload and download readings, service estimates and vessel traffic retain the original byte counts. **Download applied credits this cycle (CSV)** lists credited upload bytes by incident, patrol and account number. These entries survive diagnostic expiry, patrol changes and backups. A usage reset clears them with the original usage.

### Configuring checks on a metered connection

Initial commissioning and the first worker upgrade from an older release start `libertybridge-upstream.service` after the mode check. Preview installations leave it off. By default one HTTPS GET runs every five seconds, alternating between `https://connectivitycheck.gstatic.com/generate_204` and `https://cp.cloudflare.com/generate_204`. The worker reuses connections where possible and expects an empty HTTP 204 response. It verifies TLS and rejects redirects and nonpublic destinations. Check traffic originates on the appliance and consumes provider data even though the crew meter excludes it. The external services see the vessel’s public source address.

On a low-bandwidth plan, set `LB_UPSTREAM_INTERVAL=30` in the root-owned file `/etc/default/libertybridge-upstream`. The range is 5–300 seconds. Longer intervals delay detection and recovery. To change destinations, set `LB_UPSTREAM_TARGETS` to a quoted, space-separated list of two to four HTTPS URLs on distinct public DNS names. Choose independent services that return HTTP 204 on port 443. Omit credentials, queries and fragments. Keep the bridge interface in the existing LAN configuration.

Apply changes and check the service locally.

```sh
sudo systemctl restart libertybridge-upstream.service
sudo systemctl status libertybridge-upstream.service
sudo /usr/local/sbin/libertybridge status
```

Use `sudo systemctl disable --now libertybridge-upstream.service` to stop these requests. The header will show **Unknown**. Use `sudo systemctl enable --now libertybridge-upstream.service` to resume. A routine worker upgrade preserves an existing stopped observer and leaves customized units untouched.

## Reading the dashboard

**Overview → Live traffic this cycle** refreshes about every ten seconds. Expand **Service estimates** to see ranked upload and download estimates. The CSV is administrator-only. It contains hourly groups for the current cycle with a UTC first sample time, category, service key, upload bytes and download bytes. Time buckets can split at provider cutoffs, patrol boundaries and local midnight. Refresh Overview for a new pace chart.

- **Crew** counts current and previous approved matches in the cycle. Personal dashboards show only that person's devices, shared allowance, billing graph and ranked estimates.
- **Infrastructure** tracks the configured server MACs separately. It still contributes to the provider total.
- **Unassigned** includes guests and traffic without an eligible device match. The bridge [automatically moves earlier usage](operations.md#assigning-earlier-usage) to **Crew** when it matches the same VLAN and apparent hardware MAC to one eligible account. Earlier usage from private MACs stays here. All three categories contribute to **Observed**. Remove simulated accounts before interpreting the billing chart as real usage.
- **Capture drops** count missed packet copies. A missed copy can leave a service unidentified, delay a device match or hide a policy alert. It does not subtract bytes from a working forwarding counter.
- **Unsupported frames** counts packet copies the monitor could not decode. The dashboard and console status show the cumulative count and the latest report time in UTC when known. Each new report triggers a five-minute warning about service estimates and device matches. The warning expires without clearing the count. Worker health and forwarding counters are checked separately.
- **Counter warnings** mean the controller saw a full or unexpectedly replaced counter table. Check the event log and compare vessel totals with the provider. The warning count persists across worker restarts.

### Investigating unsupported frames

Use the dashboard’s **Last reported** time in UTC to find the next monitor report. Allow around five minutes for the report to appear. To see the most recent intervals with rejections, run

```sh
sudo journalctl --utc -u libertybridge-monitor.service -g 'Unsupported frame details' -n 6
```

Each entry groups the first 16 rejected copies in that interval. For example, `sampled=16/24` means the details cover 16 of 24 rejections. Each group’s `copies` count applies only to that sample. A normal stop or interface change also writes any pending sample. The separate `Classified packet copies` entries still count **all** rejections by reason since the worker started or reopened its ports. Compare consecutive totals from the same worker. Earlier versions may have only reason counts or a single total.

For example, a group might read

```text
short_ipv4 port=lan direction=ingress vlan=yes declared_ip=1500 available_ip=1496 protocol=TCP copies=2
```

- This group contains two tagged copies entering the LAN port. Each declared 1,500 IP bytes with 1,496 available. Both lengths exclude Ethernet and VLAN headers. A tag reported separately by the adapter still counts as present.
- For `short_ipv4` and `short_ipv6`, compare the declared and available IP lengths. The protocol comes from the IPv4 Protocol or IPv6 base Next Header field. A number can indicate an extension header. The monitor does not inspect transport data to confirm it. An incomplete IPv6 header can leave fields unknown. Other failures may show only the captured Ethernet frame size. Check VLAN configuration for `stacked_vlan` or `reserved_vlan`.
- Compare LAN ingress with router egress. Similar details can suggest the same upload crossed both ports. Counts alone cannot prove a match or identify the source of a length mismatch. The report omits device addresses, VLAN IDs, transport ports and payloads.

The monitor can see copies on both sides of the bridge, including attempts blocked before forwarding. A count alone cannot identify a device, determine a cause or establish missing bytes. Older databases have no report time for historical counts. On releases that used packet copies for billing, a missed billable copy could have reduced recorded usage. Upgrading preserves those totals.

## How the bridge counts bytes

The controller maintains a passive Linux bridge table called `libertybridge_accounting` in all three modes. The access gate runs first. Linux counts forwarded unicast IP traffic once, toward the router for uploads and toward the LAN for downloads. Denied traffic never reaches the counters. It skips a remote endpoint in any configured onboard prefix, private IPv4 space (10/8, 172.16/12 and 192.168/16), IPv6 unique-local space or a link-local range. It also skips traffic originating on the appliance. This applies to native and tagged traffic, including infrastructure. A server’s external downloads still count. Traffic that stays on the switch never crosses the bridge.

Keep all routed LANs in **Network → Unmetered networks**, particularly public IPv4 or IPv6 prefixes used locally. Private addresses alone do not grant access through the firewall. A private service reached upstream is also excluded from passive totals. Changing these settings affects future samples. Historical counters lack remote addresses and cannot be filtered again.

Every three seconds, the controller reads cumulative counts by VLAN, device MAC, client IP and direction. It commits the differences and their checkpoints in one database transaction before reviewing permissions. For live traffic, the same eligible account and device must match at both ends of the interval. The controller also checks for earlier unassigned usage from that device in the current patrol and billing cycle, even on an idle interval.

The controller sets up the next cycle in advance. At the configured reset instant, Linux switches to a separate set of counters even if the database writer is busy. The controller retains the previous set for five minutes after switching so it can collect the last increments. Check the system clock before testing.

The observer continuously reads packet copies and normally reports twice per three-second counter interval. Readers keep scanning while the monitor writes the last report. Only time-stamped summaries cross the process boundary. It aims to commit the second batch just before the controller checks usage. If the controller falls behind, the observer keeps running. It stages recent estimates for up to eight seconds while both workers run. The controller limits each estimate to the counted bytes for that device and direction. Missing labels become Unclassified. A late label may miss the interval. The system does not delay or drop crew traffic to wait for a service match.

Each counter set holds up to 4,096 attachments per direction, IP family and native or tagged group. If an update fails, separate counters retain those bytes as Unassigned. The controller rotates a full set, reports a warning and withholds grants for the affected update. A failed read or invalid checkpoint also stops grant renewal in quota mode. Monitor only remains open. A stopped observer still affects sign-in, device matching and permission renewal.

During a clean [adapter replacement](operations.md#changing-network-interfaces), the shutdown guard detaches a bridge port. The controller reads the remaining counters without changing the rules and saves the last increments with the ledger. Only a verified final reading on an isolated bridge allows a new boot to start fresh counters without a gap warning. A replacement within the same boot still triggers a warning if the old counters disappeared. The first reading after a reboot cannot qualify as a continuous outage interval.

A controller restart can recover unsaved increments from intact counters. A new or restored database takes the first reading as a baseline. Power loss or a cleared kernel table can erase traffic since the last successful commit. A physical bypass is invisible to the bridge. Provider framing, padding, hardware offloads and packets lost after the forwarding decision can cause differences. Compare uploads and downloads with the provider before enforcing quotas.

### Tuning packet inspection

The signed bundle includes a compiled packet reader for Linux amd64 and arm64. The installer selects the matching build. It reads retired packet blocks through temporary, read-only views. Within each block it reuses matching, validated IPv4 headers without options and fixed IPv6 headers followed directly by TCP or UDP. The reader passes every captured egress frame to Python for classification without sampling. Other architectures and source installs without the module use the Python reader. Neither path changes Linux usage counters. See the [isolated comparison](performance.md#architecture-review) and [lab build instructions](lab.md#classifier-load-tests).

On two-port bridges the native reader can limit the extra IPv4 copy for device identification to its first 160 bytes. Forwarded packet inspection still receives the full frame. See the [reader design](architecture-review.md#bound-the-packet-reader) for eligibility and fallback behavior.

After an overload, check that the dropped-copy count stops rising when demand falls. Readers check for queued blocks even when a socket stops waking them. Already missed copies cannot be recovered. Verify forwarding counters and byte totals independently.

Start with the default single reader. Test on isolated ports using the [classifier and worker labs](lab.md#classifier-load-tests). If the packet reader is CPU bound and other cores are available, additional readers can divide the work across clients. Linux directs both directions for a client IP to the same reader, keeping DNS and connection evidence together. A single busy client still uses one reader. The selector divides packet copies among readers without sampling. The forwarding path and usage counters are independent.

The monitor accepts the following settings at startup.

| Setting | Default | Effect |
| --- | --- | --- |
| `LB_INSPECTION_WORKERS` | `1` | Use 1–16 readers. Multiple readers require Linux packet socket fanout with a classic BPF selector. |
| `LB_INSPECTION_RING_MIB` | `16` | Allocate 2–32 MiB per reader on **each** port. Smaller rings reduce memory use and tolerate shorter stalls. |
| `LB_INSPECTION_PLACEMENT` | `scheduler` | Let Linux schedule readers. With `spread`, multiple readers can use disjoint groups of allowed cores. |

The optional spread mode keeps sibling threads together, checks visible cgroup v2 CPU limits and uses relative core capacity when available. A single reader stays unrestricted. The planner falls back to normal scheduling if placement is unavailable or there are too few eligible cores. It does not inspect cgroup v1 quotas. Measure delivery and inspection with both settings before selecting a mode. A reader assigned a busy group can perform worse.

The service's 192 MiB memory limit covers **all** its processes. Budget twice the ring size per reader (32 MiB by default), plus connection tables, indexes, reports and the supervisor. Measure peak use with the intended catalogs and traffic. For example, on a lab appliance with enough free RAM, use `sudo systemctl edit libertybridge-monitor.service` to add a drop-in for two readers and a higher shared memory budget.

```ini
[Service]
Environment=LB_INSPECTION_WORKERS=2
MemoryMax=384M
```

Apply changes during maintenance with independent management access. Restarting the monitor interrupts matching and can interrupt internet access in quota mode. Leave the installed unit file intact.

```sh
sudo systemctl restart libertybridge-monitor
systemctl show libertybridge-monitor -p NRestarts -p MemoryCurrent -p MemoryPeak
sudo journalctl -u libertybridge-monitor -n 30 --no-pager
```

Check both worker heartbeats, the reader count, journal totals, capture drops, unsupported frames and counter warnings. The `inspected` figure counts billable packet copies processed since startup, including unclassified copies. An estimate capacity warning means some details exceeded the bounded staging tables. If estimates disagree with the byte counters or fail to save, the controller retries those bytes as Unclassified. A stalled or missing reader stops the capture heartbeat. Check the journal, remove just the new drop-in settings and restart the monitor to return to the previous configuration.

## How service and site estimates work

**My usage → Usage stats** and **Overview → Live traffic this cycle → Service estimates** each divide their internet total into four groups. See the [administrator view with sample data](internet-traffic-preview.png). Use the app or site share to judge how much has a specific destination. A falling unclassified share alone can also mean more network or protocol matches.

| Group | What it tells you |
| --- | --- |
| App or site | A named service, a confirmed site transfer or a policy category. The personal list can name up to 50 main domains. The vessel view, CSV and archives group ordinary site transfers under **Other identified sites** (`site`). |
| Network only | A delivery network or network owner with no specific app or site. A row such as **Google video delivery · TLS** also shows the best protocol or transport evidence. Its bytes count once under network. |
| Protocol only | A recognized protocol such as TLS, HTTP, QUIC, SSH, DNS, NTP, STUN or ICMP with no known network or service. A port number alone is insufficient. |
| Unclassified | The meter can sometimes show **Unclassified · TCP** or **Unclassified · UDP**. Transport alone gives no credit toward identification. Older or opaque bytes can have no further detail. |

Each ranked row shows uploads, downloads and its share of the cycle. A background sync, embedded video or relay can account for traffic. Usage totals and allowances come from IP byte counts, independent of the estimate. **Unassigned** means the meter could not match an account, even when it recognized the service.

The monitor checks the beginning of external TCP streams on any port. It reads a complete HTTP Host header or a visible TLS server name. A split TLS handshake can span segments and records within a five-second, 8 KiB limit. Matching retransmissions are accepted. Gaps, conflicting bytes and encrypted outer names cannot identify an app. An early packet without a label can follow its own connection's match within the current observation interval.

The observer reuses address checks within each batch, with room for 4,096 client attachments and 4,096 client and remote address pairs. It still checks protocol and service evidence on each packet. When both port queues have a block ready, the observer processes those two blocks in capture order. A socket filter keeps duplicate inbound copies out of the router queue. If the filter is unavailable the observer checks direction in software. LAN observations still support device matching, sign-in and conflict warnings.

Paired DNS questions and answers can supply short-lived hints, scoped to the device, VLAN and IP. Hints expire within five minutes or sooner when the DNS lifetime ends. Routed onboard DNS can identify a later external transfer without adding local bytes to any usage total. A DNS alias can identify a delivery network when the chain has one clear match. A specific service takes priority. The monitor recognizes public QUIC v1 and v2 header fields without decrypting traffic. Ordinary site estimates for QUIC or TLS with no visible name require a unique, current DNS match at the handshake and a subsequent two-way transfer. Shared addresses, same-switch or encrypted DNS, hidden names, VPNs and already-open connections can all limit coverage. The [service catalog and network table](service-catalog.md) work offline.

The monitor can recognize WireGuard, IPsec and some OpenVPN traffic from the outer headers. **Datacamp network · WireGuard** means the remote address belongs to that network and the traffic matches WireGuard. The VPN provider and the apps inside the tunnel remain unknown. **RTP/SRTP** indicates a real-time media stream. RTCP and SRTCP carry media control information. These estimates cannot distinguish voice from video or identify the participants.

**Likely TLS** and **likely QUIC** indicate connections observed without a matching opening handshake. The meter looks for consecutive record headers or a repeating pattern of short headers in both directions. These estimates alone never identify a site or trigger a policy alert. Short exchanges can end before enough evidence arrives. For a continuing stream, early bytes can follow a confirmed match within the same polling interval.

Schema 9 keeps new site measurements separate from older overlapping estimates. Each qualifying datagram goes into one bucket. The personal view replaces only the corresponding site bytes with domain details. Missing or capped details stay grouped. Legacy records use the more informative of the older estimates until metered site bytes arrive. The update does not reconstruct old traffic. Detailed sites stay in the live database for the current patrol and cycle only.

## Checking live identification

Run `sudo /usr/local/sbin/libertybridge coverage` on the appliance for a two-minute sample. The command compares two readings of the same internet totals used by the dashboard. It reports the elapsed capture time, byte counts and percentages for all four groups, capture losses and the ten largest rows. It skips personal details. If the billing cycle or patrol changes during the sample, start another one.

**Recorded protocol evidence** combines each protocol across networks, including rows outside the top ten. These subtotals already count toward network and protocol usage. Adding them to the four groups would count those bytes twice. App and site rows retain only the more specific label, so the subtotals can understate total use of a protocol.

On a configured workstation, `bash tools/upload-portal.sh --monitor-update --coverage` runs this check after an authorized [monitor update](operations.md#portal-updates-and-the-test-lab). It keeps the terminal open during the sample. Judge coverage over several periods of normal use. Connections already open at restart may have missed their original handshake.

## Policy alerts

Open **Administration → Inbox** to review policy alerts, including in **Monitor only**. Select **Review**, optionally add a note, then select **Mark reviewed for all admins**. Only the displayed activity clears. New observations reopen the alert. **View alert history** opens the [combined list of domain and usage alerts](operations.md#alert-history). Use **Alerts → Domain alerts** to [manage policies](operations.md#policy-alerts). Each enabled policy has a **Download threshold (KiB)**. Adult and Gambling start at 64 KiB. Piracy and the disabled VPN / Proxy policy start at 256 KiB. A single connection to a matching domain must reach that threshold. When policies overlap, each joins the alert evidence as its own threshold is reached. Later groups record only additional bytes so the transfer is counted once. A DNS lookup, blocked DNS response or handshake alone creates no entry. HTTP needs a successful 200 or 206 response. TLS needs a visible server name and subsequent data exchange. UDP relies on a recent matching DNS answer and two-way traffic resembling QUIC, which is less certain.

The Inbox shows up to 25 unreviewed groups at a time. **Alert history** shows up to 250 alerts across all types. Domain matches are grouped in 15-minute windows and show the domain, evidence type, download volume, VLAN and matched account and device or unmatched local IP. Review notes, timestamps and reviewer usernames expire with their group. Groups expire after 30 days or at patrol closure, whichever comes first. The oldest can expire sooner at the 20,000-group limit. An embedded resource, background process or shared address can produce a misleading result. A transfer does not establish intent or what anyone viewed. Review the notice and crew agreement before enrollment.

The monitor never decrypts traffic or saves packets, URL paths or DNS query logs. Detailed site totals and alert records stay in the live database. [Backups and patrol ZIPs](operations.md#backups) can still contain broad service categories. A catalog match never blocks traffic or changes an allowance.

The separate **libertybridge-catalog.timer** schedules **libertybridge-catalog.service** to refresh the [policy lists](domain-sources.md) weekly. After a failed update it retries daily, keeping the previous working copy. Matching works offline. The updater fetches public lists without sending crew activity.

## Matching and limitations

Use the direct HTTPS portal, or a redirect to it, from a device downstream of the bridge. A signed-in device's real HTTPS source address and port are matched to a recent observation on the LAN port. Personal accounting requires approval, a current signed agreement, an active device and an observed VLAN, MAC and IP. Sample accounts never receive live traffic.

While approval is pending, the bridge can remember the observed VLAN and globally administered unicast MAC. This gives the applicant no device ownership, internet permission or personal usage charges. After approval, the bridge can link the device automatically when it sees an unambiguous IPv4 connection from the same MAC on that VLAN. The IP can change. This also works in **Monitor only**. If the device is offline, matching waits until it sends traffic again.

Automatic linking always skips private and locally assigned MACs, even for immediate approvals. A new sign-in or status check after approval follows the configured device policy. Shared devices, conflicting observations or a change of MAC or VLAN may also prevent a match. If needed, select **Check status** or open **My usage** on the device after approval. This also works for sessions created before monitoring. Allow a few seconds, then reload the page or sign in again.

For each VLAN and MAC, the latest verified sign-in by an approved account determines ownership. Browsers for the same account share a registration. [Signing out or changing owners](operations.md#shared-devices-and-signing-out) ends the previous sessions on that device and preserves earlier usage. An interval spanning an ownership change stays unassigned. IP reuse alone cannot transfer ownership. Review [device conflicts](operations.md#device-conflicts) to see current registrations and earlier owners. Shared NAT, upstream clients and proxies can obscure identities. Do not use a shared proxy to authenticate devices. Use access-layer controls against spoofing.

Under **Network → Device addresses**, **Require hardware address** is the default. Change it with the current administrator password. The check reads the locally administered bit of the observed MAC. It catches many fixed and rotating private addresses and can flag virtual or wired adapters. A globally administered address cannot prove factory origin or identity. With this requirement enabled, **Monitor only** warns about private addresses on **My usage**, keeps access open and meters new traffic from linked devices. Expand the device instructions to change the address setting for this network. **Enforce quotas** denies personal internet on flagged devices, including unlimited accounts. Local services and configured infrastructure bypasses remain available. The dashboard explains how to select the device MAC for this network, reconnect and sign in again.

[Manual registrations](operations.md#devices-without-a-browser) inherit the signed-in browser’s VLAN. The meter must observe the requested MAC sending IPv4 from a private IPv4 address or configured onboard prefix on the LAN port. It sees attempts even when forwarding is blocked. Only forwarded internet traffic counts. One matching IP at a time can follow DHCP changes on that VLAN. Conflicting registrations, ambiguous observations and infrastructure bypasses cannot supply a new manual link. The default hardware policy rejects manual entries with the locally administered bit set.

A MAC cannot prove ownership. Only register personal devices. Their bytes and service estimates count as usual, but a manual registration alone does not reveal individual domain names on a personal dashboard. Revoking a registration releases its MAC without removing usage.

The current HTTPS listener matches personal registrations over IPv4. Unmatched IPv6 still contributes to overall totals. In quota mode personal IPv4 registration alone cannot authorize IPv6. The controller supports native and single-tag networks. Stacked tags are unsupported.

[Captive portal prompts](operations.md#captive-portal) are either off or enabled across all downstream networks. When enabled in **Enforce quotas**, the controller directs an ungranted private IPv4 device’s external TCP port 80 connections to the local HTTP redirect service. It checks the same grant set and lease as the quota gate. Local prefixes, private services, infrastructure and admitted devices keep their normal paths. Captive prompts never intercept HTTPS or rewrite DNS. [Onboard DNS names](tls.md#optional-onboard-dns-names) that point directly to the appliance can redirect browser visits to its HTTPS IP address. The bridge sends HTTP replies back on the original client VLAN. New private VLANs work without a separate rule. The controller permits DHCP and DNS through private gateways. Local routing must allow each client to reach the HTTPS portal. The private IPv4 client check is separate from the configured destination exemptions. Some devices skip HTTP connectivity checks. The meter excludes the bridge's own redirect replies.

The HTTPS discovery API matches the actual client address and source port against short-lived LAN observations. While active the meter replaces a bounded cache of up to 512 recent endpoints at each flush. A missing or ambiguous observation cannot supply a device grant. The API returns only the captive flag and the configured portal address. It creates no session and exposes no balances.

Treat restrictive modes as experimental until tested during a supervised maintenance window. Policy updates run about every three seconds, so quota overshoot is possible.

On a clean shutdown, the shutdown service detaches the crew port before the traffic workers and firewall stop. This leaves the saved assignments intact. At startup, the commissioned bridge blocks every forwarded frame before joining the LAN. This includes local traffic and VLANs. Management traffic addressed to the appliance can still reach it. Even in **Monitor only**, forwarding waits for the controller to validate the local networks, read working counters and see a fresh meter sample. An empty database cannot release the startup block. An unverified gate or [failed port change](operations.md#changing-network-interfaces) leaves the LAN detached.

After each controller start or adapter change, grants wait for a new committed meter sequence number. Wall-clock time still determines the billing window and heartbeat ages. Check clock synchronization after boot. If the kernel issues a new interface index for the same validated adapter, the worker reopens both packet queues after bridge membership is restored. Verify that both worker heartbeats and the forwarding counters resume.

The controller verifies installed permissions and both port leases after applying quota rules. A mismatch triggers the same protective block attempt as a failed installation. The [operator view](operations.md#worker-health-and-recovery) distinguishes stale or missing evidence from verified zero permissions. The public health endpoint omits personal and infrastructure counts. A regular controller stop installs a block. With a hard crash, previously issued grants, including infrastructure, expire after seven seconds without controller renewal. The controller stops issuing grants once the last meter reading reaches eight seconds old. HTTP redirects also require an active lease. A failed rule installation triggers a block attempt and a controller warning. Physical bypass or a privileged external firewall reset can defeat these protections. The billing plan total never triggers a vessel-wide cutoff.

## Installation and recovery

The portal installer alone does not enable these workers. On a commissioned two-port Debian host, install `nftables`, `iproute2`, `publicsuffix` and `ca-certificates`, verify the [bridge and its two role files](inline.md), enable direct HTTPS, review local prefixes and back up the database. Run the tests below as an ordinary operator from a trusted checkout. The commissioning command needs root and requires Monitor only with no existing restrictive LibertyBridge gate. On initial commissioning it waits for both workers to report and enables them before arming startup blocking. It also enables the catalog timer.

```sh
python3 -B -m unittest discover -s tests -q
bash tools/test-traffic-rules.sh
bash tools/test-kernel-counters.sh
bash tools/test-traffic-workers.sh
sudo bash deploy/enable-monitor.sh
systemctl is-active libertybridge-monitor libertybridge-controller libertybridge-shutdown libertybridge-catalog.timer
sudo journalctl -u libertybridge-monitor -u libertybridge-controller -n 30 --no-pager
sudo nft list tables
```

The packet tests run only in disposable namespaces. The monitor requires CAP_NET_RAW and two private 16 MiB packet queues per reader. The controller has CAP_NET_ADMIN and manages the passive accounting table separately from the restrictive gate `libertybridge_access`. Active discovery adds the IPv4 NAT table `libertybridge_captive` and the netdev table `libertybridge_return`. The latter holds bounded, ten-second return mappings for tagged HTTP checks. Two marked `tc` filters on the bridge restore the tag protocol, using preferences 57123 and 57124. The controller checks ownership and removes the gate, redirect tables and return filters in Monitor only. The accounting table stays active. Both workers run separately from the portal. No host-wide receive settings or forwarding sysctls are required.

For an already commissioned system, follow the [mode-specific update procedure](operations.md#portal-updates-and-the-test-lab). Do not clear filtering rules manually during an update. The status URL is /health. Mode monitor, monitoring true and enforcement false indicate active nonblocking collection. The administrator activity list records requests and changes. The system journal receives coarse totals and service events. The SQLite backup includes confidential device mappings. Patrol ZIPs include hourly summaries and personal usage but omit live attachment mappings and temporary matching requests.
