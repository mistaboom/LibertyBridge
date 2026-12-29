# Internet controls and traffic monitoring

Open [Administration](https://172.16.0.4/admin). The **Internet mode** menu in the administrator’s top bar shows the last confirmed mode. Expand it, select a different mode and confirm with **your current administrator password**, including when returning to Monitor only. A request is distinct from a confirmed change. Wait for the updated status. If the worker is offline, verify at the console.

| Mode | Effect on forwarded internet traffic |
| --- | --- |
| **Monitor only** | No LibertyBridge firewall hooks. Everyone continues to have the same network access, including paused, exhausted and unsigned devices. Usage is recorded. |
| **Enforce quotas** | Permit configured infrastructure and matched, active devices with current signed terms and a positive shared balance or an unlimited allowance. Count both upload and download. |
| **Block all internet** | Stop external IP traffic on both bridge ports, including administrator devices, unlimited accounts and infrastructure. |

The local network list determines what remains local. The router and switches enforce existing isolation. Keep every routed local prefix in **Network → Unmetered networks**, including management and local IPv6 ranges. Check native and tagged access after any topology change. Never create a second path around the bridge. The [one-cable recovery procedure](inline.md#emergency-bypass-with-one-cable) can restore connectivity independently of the Dell.

## Reading the dashboard

**Overview → Live traffic this cycle** refreshes about every ten seconds. Expand **Service estimates** to see ranked upload and download estimates. The CSV is administrator-only. It contains hourly groups for the current cycle with a UTC first sample time, category, service key, upload bytes and download bytes. Time buckets can split at provider cutoffs, patrol boundaries and local midnight. Refresh Overview for a new pace chart.

- **Crew** counts current and previous approved matches in the cycle. Personal dashboards show only that person's devices, shared allowance, billing graph and ranked estimates.
- **Infrastructure** tracks the configured server MACs separately. It still contributes to the provider total.
- **Unassigned** includes guests and traffic without an eligible device match. Signing in leaves earlier bytes here. An administrator can [assign verified earlier usage](operations.md#assigning-earlier-usage) manually. All three categories contribute to **Observed**. Remove simulated accounts before interpreting the billing chart as real usage.
- The **capture drops** warning counts missed copies since commissioning, across collector restarts. It cannot tell you that forwarding failed. Increases, unsupported frames, restarts and collection outages mean measured usage may be low. Counters cannot reconstruct missed bytes. Reconcile with the provider before setting limits.

**Only internet traffic belongs in usage.** The meter counts unicast IPv4 and IPv6 datagram lengths on egress, once on the router port for uploads and once on the LAN port for downloads. It skips a remote endpoint in any configured onboard prefix, private IPv4 space (10/8, 172.16/12 and 192.168/16), IPv6 unique-local space or a link-local range. It also skips traffic originating on the appliance. This applies to native and tagged traffic, including infrastructure. A server’s external downloads still count. Traffic that stays on the switch never crosses the bridge.

Keep all routed LANs in **Network → Unmetered networks**, particularly public IPv4 or IPv6 prefixes used locally. Private addresses alone do not grant access through the firewall. A private service reached upstream is also excluded from passive totals. Changing these settings affects future samples. Historical counters lack remote addresses and cannot be filtered again.

Provider framing, network offloads and routing can cause differences. Billing uses roughly two-second observations. The current cycle starts with the data available since collection began.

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

Paired DNS questions and answers can supply short-lived hints, scoped to the device, VLAN and IP. Hints expire within five minutes or sooner when the DNS lifetime ends. Routed onboard DNS can identify a later external transfer without adding local bytes to any usage total. A DNS alias can identify a delivery network when the chain has one clear match. A specific service takes priority. The monitor recognizes public QUIC v1 and v2 header fields without decrypting traffic. Ordinary site estimates for QUIC or TLS with no visible name require a unique, current DNS match at the handshake and a subsequent two-way transfer. Shared addresses, same-switch or encrypted DNS, hidden names, VPNs and already-open connections can all limit coverage. The [service catalog and network table](service-catalog.md) work offline.

The monitor can recognize WireGuard, IPsec and some OpenVPN traffic from the outer headers. **Datacamp network · WireGuard** means the remote address belongs to that network and the traffic matches WireGuard. The VPN provider and the apps inside the tunnel remain unknown. **RTP/SRTP** indicates a real-time media stream. RTCP and SRTCP carry media control information. These estimates cannot distinguish voice from video or identify the participants.

**Likely TLS** and **likely QUIC** indicate connections observed without a matching opening handshake. The meter looks for consecutive record headers or a repeating pattern of short headers in both directions. These estimates alone never identify a site or trigger a policy alert. Short exchanges can end before enough evidence arrives. For a continuing stream, early bytes can follow a confirmed match within the same polling interval.

Schema 9 keeps new site measurements separate from older overlapping estimates. Each qualifying datagram goes into one bucket. The personal view replaces only the corresponding site bytes with domain details. Missing or capped details stay grouped. Legacy records use the more informative of the older estimates until metered site bytes arrive. The update does not reconstruct old traffic. Detailed sites stay in the live database for the current patrol and cycle only.

## Checking live identification

Run `sudo /usr/local/sbin/libertybridge coverage` on the appliance for a two-minute sample. The command compares two readings of the same internet totals used by the dashboard. It reports the elapsed capture time, byte counts and percentages for all four groups, capture losses and the ten largest rows. It skips personal details. If the billing cycle or patrol changes during the sample, start another one.

**Recorded protocol evidence** combines each protocol across networks, including rows outside the top ten. These subtotals already count toward network and protocol usage. Adding them to the four groups would count those bytes twice. App and site rows retain only the more specific label, so the subtotals can understate total use of a protocol.

On the prepared laptop, `bash tools/upload-portal.sh --monitor-update --coverage` runs this check after an authorized [monitor update](operations.md#portal-updates-and-the-test-lab). It keeps the terminal open during the sample. Judge coverage over several periods of normal use. Connections already open at restart may have missed their original handshake.

## Policy alerts

Open [Policy alerts](https://172.16.0.4/admin/alerts) as an administrator. A listed adult or gambling domain requires at least **64 KiB downloaded on one connection** before an alert appears. A DNS lookup, blocked DNS response or handshake alone creates no entry. HTTP needs a successful 200 or 206 response. TLS needs a visible server name and subsequent data exchange. UDP relies on a recent matching DNS answer and two-way traffic resembling QUIC, which is less certain.

The page shows the latest 250 groups in 15-minute windows, including the domain, evidence type, download volume, VLAN and matched account and device or unmatched local IP. Groups expire after 30 days or at patrol closure, whichever comes first. The oldest can expire sooner at the 20,000-group limit. An embedded resource, background process or shared address can produce a misleading result. A transfer does not establish intent or what anyone viewed. Review the notice and crew agreement before enrollment.

The monitor never decrypts traffic or saves packets, URL paths or DNS query logs. Detailed site totals and alert records stay in the live database. [Backups and patrol ZIPs](operations.md#backups) can still contain broad service categories. A catalog match never blocks traffic or changes an allowance.

The separate **libertybridge-catalog.timer** schedules **libertybridge-catalog.service** to refresh the [adult and gambling catalog](domain-sources.md) weekly. After a failed update it retries daily, keeping the previous working copy. Matching works offline. The updater fetches public lists without sending crew activity.

## Matching and limitations

Use the direct HTTPS portal, or a redirect to it, from a device downstream of the bridge. A signed-in device's real HTTPS source address and port are matched to a recent observation on the LAN port. A session created before monitoring can match on a visit to **My usage**. Allow a few seconds, then reload that page. Approval, current agreement, active device and an observed VLAN, MAC and IP are required for personal accounting. Sample accounts never receive live traffic. Changed addresses may require another visit or sign-in. A conflicting attachment supersedes earlier ownership for future intervals. Shared NAT, upstream clients and proxies can obscure identities. Do not use a shared proxy to authenticate devices. Use access-layer controls against spoofing.

Under **Network → Device addresses**, **Require hardware address** is the default. Change it with the current administrator password. The check reads the locally administered bit of the observed MAC. It catches many fixed and rotating private addresses and can flag virtual or wired adapters. A globally administered address cannot prove factory origin or identity. **Monitor only** warns on **My usage** and keeps access open. **Enforce quotas** denies personal internet on flagged devices, including unlimited accounts. Local services and configured infrastructure bypasses remain available. The dashboard explains how to select the device MAC for this network, reconnect and sign in again.

[Manual registrations](operations.md#devices-without-a-browser) inherit the signed-in browser’s VLAN. The meter must observe the requested MAC sending IPv4 from a private IPv4 address or configured onboard prefix on the LAN port. It sees attempts even when forwarding is blocked. Only forwarded internet traffic counts. One matching IP at a time can follow DHCP changes on that VLAN. Conflicting registrations, ambiguous observations and infrastructure bypasses cannot supply a new manual link. The default hardware policy rejects manual entries with the locally administered bit set.

A MAC cannot prove ownership. Only register personal devices. Their bytes and service estimates count as usual, but a manual registration alone does not reveal individual domain names on a personal dashboard. Revoking a registration releases its MAC without removing usage.

The current HTTPS listener matches personal registrations over IPv4. Unmatched IPv6 still contributes to overall totals. In quota mode personal IPv4 registration alone cannot authorize IPv6. The controller supports native and single-tag networks. Stacked tags are unsupported.

[Captive portal prompts](operations.md#captive-portal) are optional. For an ungranted private IPv4 device on the native network or any single-tag VLAN in scope, the controller directs external TCP port 80 connections to the local HTTP redirect service. It checks the same grant set and lease as the quota gate. Local prefixes, private services, infrastructure and admitted devices keep their normal paths. The bridge never redirects HTTPS or rewrites DNS. The bridge sends HTTP replies back on the original client VLAN. New private VLANs work without a separate rule. The controller permits DHCP and DNS through private gateways. Local routing must allow each client to reach the HTTPS portal. The private IPv4 client check is separate from the configured destination exemptions. Some devices skip HTTP connectivity checks. The meter excludes the bridge's own redirect replies.

The HTTPS discovery API matches the actual client address and source port against short-lived LAN observations. While active the meter replaces a bounded cache of up to 512 recent endpoints at each flush. A missing or ambiguous observation cannot supply a device grant. The API returns only the captive flag and the configured portal address. It creates no session and exposes no balances.

Treat restrictive modes as experimental until tested during a supervised maintenance window. Policy updates run about every three seconds, so quota overshoot is possible. The commissioned bridge verifies a blocking gate before attaching the LAN at startup. Even in Monitor only, internet access waits for the controller to verify the saved mode. An unknown gate leaves the LAN port detached. An empty database cannot release the startup block.

After each controller start, grants wait for a new meter sample. A regular controller stop installs a block. With a hard crash, previously issued grants, including infrastructure, expire after seven seconds without controller renewal. The controller stops issuing grants once the last meter reading reaches eight seconds old. HTTP redirects also require an active lease. A failed rule installation triggers a block attempt and a controller warning. Physical bypass or a privileged external firewall reset can defeat these protections. The billing plan total never triggers a vessel-wide cutoff.

## Installation and recovery

The portal installer alone does not enable these workers. On a commissioned two-port Debian host, install `nftables`, `iproute2`, `publicsuffix` and `ca-certificates`, verify the [bridge and its two role files](inline.md), enable direct HTTPS, review local prefixes and back up the database. Run the first two commands below as an ordinary operator from a trusted checkout. The third command needs root and requires Monitor only with no existing LibertyBridge firewall table. It also enables the catalog timer.

```sh
python3 -B -m unittest discover -s tests -q
bash tools/test-traffic-rules.sh
sudo bash deploy/enable-monitor.sh
systemctl is-active libertybridge-monitor libertybridge-controller libertybridge-catalog.timer
sudo journalctl -u libertybridge-monitor -u libertybridge-controller -n 30 --no-pager
sudo nft list tables
```

The packet tests run only in disposable namespaces. The monitor requires CAP_NET_RAW and two private 8 MiB packet queues. The controller has CAP_NET_ADMIN and uses a dedicated bridge table named `libertybridge_access` only for restrictive modes. Active discovery adds the IPv4 NAT table `libertybridge_captive` and the netdev table `libertybridge_return`. The latter holds bounded, ten-second return mappings for tagged HTTP checks. Two marked `tc` filters on the bridge restore the tag protocol, using preferences 57123 and 57124. The controller checks ownership and removes the tables and its filters in Monitor only. Both workers run separately from the portal. No host-wide receive settings or forwarding sysctls are required.

For an already commissioned system, follow the [mode-specific update procedure](operations.md#portal-updates-and-the-test-lab). Do not clear filtering rules manually during an update. The status URL is /health. Mode monitor, monitoring true and enforcement false indicate active nonblocking collection. The administrator activity list records requests and changes. The system journal receives coarse totals and service events. The SQLite backup includes confidential device mappings. Patrol ZIPs include hourly summaries and personal usage but omit live attachment mappings and temporary matching requests.
