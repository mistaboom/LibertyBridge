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

The meter counts observed unicast IPv4 and IPv6 datagram lengths on egress, once on the router port for uploads and once on the LAN port for downloads. It excludes configured remote LAN endpoints, link-local control traffic and traffic originating on the Dell. Traffic between devices that stays on the switch never crosses the bridge. Provider framing, network offloads and routing can cause differences. Billing uses roughly two-second observations. The current cycle starts with the data available since collection began.

## How service and site estimates work

The monitor checks the start of new external TCP connections for a visible HTTP host or TLS server name. It can also match a device's recent DNS question and answer to a later transfer. It keeps these hints in memory for at most five minutes, respecting shorter DNS lifetimes. Routed local DNS can supply hints without adding local bytes to usage. Same-switch DNS, encrypted DNS, VPNs, shared addresses, hidden names and connections already open when monitoring starts can leave gaps. A bundled IP range table supplies some network-owner labels when no service is known.

**My usage → Usage stats** ranks one person’s traffic across devices for the current billing cycle. The meter has two overlapping estimates, one by service and one by main domain. Site records cover only the current patrol and cycle. The portal groups recognized sites from the top 50 domains under app names and selects whichever breakdown identifies more bytes by app or site. Metered service estimates win ties. A network owner alone does not identify an app. The list counts each byte once and shows the remainder as **Unclassified**. An app can contact sites in the background. Missing domain names cannot be recovered from older usage.

## Policy alerts

Open [Policy alerts](https://172.16.0.4/admin/alerts) as an administrator. A listed adult or gambling domain requires at least **64 KiB downloaded on one connection** before an alert appears. A DNS lookup, blocked DNS response or handshake alone creates no entry. HTTP needs a successful 200 or 206 response. TLS needs a visible server name and subsequent data exchange. UDP relies on a recent matching DNS answer and two-way traffic resembling QUIC, which is less certain.

The page shows the latest 250 groups in 15-minute windows, including the domain, evidence type, download volume, VLAN and matched account and device or unmatched local IP. Groups expire after 30 days or at patrol closure, whichever comes first. The oldest can expire sooner at the 20,000-group limit. An embedded resource, background process or shared address can produce a misleading result. A transfer does not establish intent or what anyone viewed. Review the notice and crew agreement before enrollment.

The monitor never decrypts traffic or saves packets, URL paths or DNS query logs. Detailed site totals and alert records stay in the live database. [Backups and patrol ZIPs](operations.md#backups) can still contain broad service categories. A catalog match never blocks traffic or changes an allowance.

The separate **libertybridge-catalog.timer** schedules **libertybridge-catalog.service** to refresh the [adult and gambling catalog](domain-sources.md) weekly. After a failed update it retries daily, keeping the previous working copy. Matching works offline. The updater fetches public lists without sending crew activity.

## Matching and limitations

Use the direct HTTPS portal, or a redirect to it, from a device downstream of the bridge. A signed-in device's real HTTPS source address and port are matched to a recent observation on the LAN port. A session created before monitoring can match on a visit to **My usage**. Allow a few seconds, then reload that page. Approval, current agreement, active device and an observed VLAN, MAC and IP are required for personal accounting. Sample accounts never receive live traffic. Changed addresses may require another visit or sign-in. A conflicting attachment supersedes earlier ownership for future intervals. Shared NAT, upstream clients and proxies can obscure identities. Do not use a shared proxy to authenticate devices. Use access-layer controls against spoofing.

Under **Network → Device addresses**, **Require hardware address** is the default. Change it with the current administrator password. The check reads the locally administered bit of the observed MAC. It catches many fixed and rotating private addresses and can flag virtual or wired adapters. A globally administered address cannot prove factory origin or identity. **Monitor only** warns on **My usage** and keeps access open. **Enforce quotas** denies personal internet on flagged devices, including unlimited accounts. Local services and configured infrastructure bypasses remain available. The dashboard explains how to select the device MAC for this network, reconnect and sign in again.

The current HTTPS listener matches personal registrations over IPv4. Unmatched IPv6 still contributes to overall totals. In quota mode personal IPv4 registration alone cannot authorize IPv6. The controller supports native and single-tag networks. Stacked tags are unsupported. Automatic captive-portal discovery is not deployed.

Treat restrictive modes as experimental until tested during a supervised maintenance window. Policy updates run about every three seconds, so quota overshoot is possible. Quota grants expire after 20 seconds without controller renewal. An unavailable meter stops grants in quota mode. Block mode stays in the kernel until removed or rebooted. At boot the bridge can forward before the controller starts. Power loss or a missing controller can leave gaps. The billing plan total never triggers a vessel-wide cutoff.

## Installation and recovery

The portal installer alone does not enable these workers. On a commissioned two-port Debian host, install `nftables`, `publicsuffix` and `ca-certificates`, verify the [bridge and its two role files](inline.md), enable direct HTTPS, review local prefixes and back up the database. Run the first two commands below as an ordinary operator from a trusted checkout. The third command needs root and requires Monitor only with no existing LibertyBridge firewall table. It also enables the catalog timer.

```sh
python3 -B -m unittest discover -s tests -q
bash tools/test-traffic-rules.sh
sudo bash deploy/enable-monitor.sh
systemctl is-active libertybridge-monitor libertybridge-controller libertybridge-catalog.timer
sudo journalctl -u libertybridge-monitor -u libertybridge-controller -n 30 --no-pager
sudo nft list tables
```

The packet tests run only in disposable namespaces. The monitor requires CAP_NET_RAW and two private 8 MiB packet queues. The controller has CAP_NET_ADMIN and uses a dedicated bridge table named libertybridge_access only for restrictive modes. Both run separately from the portal. No host-wide receive settings or forwarding sysctls are required.

Before maintenance, select Monitor only and verify the confirmed state and absence of the LibertyBridge table. Stopping a service does not remove previously installed rules. For an upgrade in Monitor only, back up the database, install the new application release, run the enable script again and verify both heartbeats. The status URL is /health. Mode monitor, monitoring true and enforcement false indicate active nonblocking collection. The administrator activity list records requests and changes. The system journal receives coarse totals and service events. The SQLite backup includes confidential device mappings. Patrol ZIPs include hourly summaries and personal usage but omit live attachment mappings and temporary matching requests.
