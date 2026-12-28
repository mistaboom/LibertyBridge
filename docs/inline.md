# Moving from preview to an inline test

Keep the current Dell out of the forwarding path. It has one Ethernet interface. The default gateway, DNS server, onboard Wi-Fi, nginx and switches remain under existing administration.

## Intended topology

```text
ISP — existing router — [ upstream | LibertyBridge | crew ] — switch — APs and clients
                                     |
                          management if needed
```

Two independent Ethernet ports are needed for the physical bridge. A separate management port is useful for recovery if it connects to an isolated management network. A third port on the same shared crew segment would not by itself restrict access. During the first lab test keep the current management connection separate, or arrange local console access before moving it.

Clients on the same subnet can communicate through their switch without reaching the router or this box. Inter-subnet traffic may cross the bridge on the way to the router. Place all crew internet exit paths on the far side of the bridge from the crew network, including wireless access points. Verify whether the router's built-in switches, alternate gateways or other links would provide a parallel route. No vendor-specific API is required.

## Before connecting real clients

1. Label physical ports by permanent hardware address. Verify link speed, MTU, VLAN tags, management access and a physical rollback path that restores the original cabling. Keep the isolated bridge lab separate from the live LAN.
2. Confirm all IPv4 and IPv6 local prefixes from the actual addressing plan. Do not infer them from the management IP. The Dell currently has a /24 on its management interface. Other local services can be routed. The preview intentionally starts with no exemptions.
3. In the bench setup, pass necessary link and address configuration traffic. For uploads classify the destination, for downloads classify the source. Permit explicitly local endpoints in either direction independent of login and quota. Preserve existing service permissions and segmentation. Test DNS, DHCP, ARP, IPv6 neighbor discovery and local media access with no portal support on the client.
4. Build a small privileged enforcement process with a narrow interface to the portal. The current web service cannot manipulate the network. Keep external IPv6 closed in the lab until equivalent attribution and accounting work. Cover routed VLANs, unrecognized frames and fragmentation. The lab's small demonstration rules cannot be installed as a production firewall.
5. Bind device grants to the observed client-side network identity, VLAN and current addresses. Validate those observations at the access layer. A portal cookie alone does not identify every packet. Private MACs can remain enabled. A changed address should trigger sign-in and return to the existing person's allowance. Never grant privileges based on a MAC entered by a crew member. Restrict infrastructure exceptions to known attachments, and test how the server and containers actually appear on the wire.
6. Forbid external crew forwarding until identity, current terms and counters are ready. Keep one account-wide byte limit and separate admitted upload/download counters by device. Reconcile durable deltas before changing registrations, expiring a cycle or replacing a ruleset. Test sudden power loss, restart, stale clocks and account suspension. Check delivered bytes against the provider over time. Link overhead and other traffic can produce differences. An exhausted provider allowance should not trigger a global stop.
7. Host the crew portal at the chosen internal name, provision trusted TLS and isolate the administrative paths. Test portal discovery through DHCP or router advertisements and the captive portal API where supported. Keep the direct portal link available. Never redirect arbitrary HTTPS traffic. A client that doesn't show a captive portal can still use local service links. Test private address changes, parallel devices, exhausted usage, pause, forgotten passwords and reapproval.
8. Validate provider reset time, usable reserve, agreement wording, signature retention, local ZIP downloads and operator recovery before enrolling real crew. Test production load at the required line rate and with simultaneous sign-ins. The storage fixture measures neither link throughput nor concurrent authentication.

## Accounting boundary

The simulator exercises a single decision without changing traffic. The integrated lab installs portal-derived kernel rules inside a private namespace and passes accepted byte counters to a durable collector in disposable storage. Its endpoint assignments and changes are scripted. The older smoke test still uses independent rules. No live collector runs on the appliance.

A collector must supply byte deltas, with one stable timestamp per person and device for each batch. Use timezone-aware timestamps, split samples at reset boundaries, and retry with the same key and bytes. Conflicts abort the batch. Persist the last sampled counters with a generation ID so a counter reset cannot be confused with a new increment. Drain pending measurements before a device is paused or removed. Keep infrastructure totals separate. Roll up old samples to bound storage once retention rules are set.

The crew dashboard shows quantities by day, device and estimated service. The [lab](lab.md) checks attribution for synthetic flows. The appliance has no live service collector. Real traffic would need independent binding of admitted flows to current registrations, explicit retention controls, reviewed notice to users and testing of the fraction that can be classified. Never let an estimate change a quota or an access decision.
