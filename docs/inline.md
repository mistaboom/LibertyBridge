# Transparent forwarding and management

First install LibertyBridge on an isolated Debian 13 host. Use DHCP for initial management and reserve the address if possible. The portal installer leaves network settings alone. Enabling the bridge and [live monitoring](monitoring.md#installation-and-recovery) takes separate commissioning steps. Keep console access and a tested physical bypass throughout the change.

## Wiring and recovery

Record the interface name, permanent MAC and connected port for each adapter in a private installation record. Label both cables and verify each end.

| Role | Connection | Check |
| --- | --- | --- |
| Router | Router LAN port facing the internet gateway | Native network and all required VLANs are present |
| LAN | Downstream switch’s single uplink | Native network and VLAN tags agree with the router port |

Never connect both bridge members back to the same network or leave a second switch uplink to the router. There is no spanning-tree protection on this bridge. With VLAN filtering off, the router and switches decide which VLANs belong on the link. The bridge needs no per-VLAN subinterfaces. Linux bridge forwarding still has limits for link-local Ethernet control frames. The slower adapter limits aggregate throughput in each direction. Traffic between clients on the same downstream switch can stay on that switch.

### Emergency bypass with one cable

Keep a known-good Ethernet cable long enough to connect the labeled router port and switch uplink directly.

1. Disconnect the appliance from both ports. Leave router and switch settings alone.
2. Connect **the same router LAN port directly to the same switch uplink**. You can reuse the switch cable if it reaches.
3. Wait for link and forwarding to resume. Check internet access from the crew network and management access from an authorized client.

The router and onboard services must continue handling routing, DHCP and DNS independently of LibertyBridge. Using the same two ports preserves the native network and VLAN tags. This manual bypass works even when the appliance has no power. It takes the portal, metering and quota checks out of the path. A power failure alone does not join the two Ethernet ports. Always remove the direct cable before reconnecting the bridge to avoid a loop.

## Commissioning the bridge

Keep a private backup of the original Debian interface, resolver and HTTPS configuration before changing management access. Confirm which subnet and cables restore that access. The optional `tools.bridge_config` staging tool requires an existing **static** management profile. On DHCP, complete and verify a planned static configuration first if using that tool. Avoid switching a live remote connection without console recovery.

Capture `interfaces`, `resolv.conf` and `lan.env` in a private directory. Use `python3 -B -m tools.bridge_config --help` to stage and inspect the new static profile. The generator never applies changes. In this profile the management address belongs to `br-lb` alone. The [port hook](../deploy/bridge/ports) belongs at `/etc/network/if-pre-up.d/libertybridge` with root ownership and mode 0755. Each root-only role file (`router` and `lan` under `/etc/libertybridge-ports`) contains the interface name followed by its lowercase MAC on one line. Verify address availability before switching over, then check SSH and [TLS](tls.md) at the new management IP.

Run `sudo /etc/network/if-pre-up.d/libertybridge status` to inspect roles and bridge membership. Only the previously armed pair is restored at boot. If an adapter was unplugged, verify the cabling at the console before running `sudo env IFACE=br-lb /etc/network/if-pre-up.d/libertybridge` to reattach the same devices. When the same adapter returns with a different kernel interface index, the workers detect it after reattachment and reopen capture. Verify fresh heartbeats and a measured upload and download. To replace an adapter or swap roles, use [Network → Network interfaces](operations.md#changing-network-interfaces).

Save the new pair, shut down cleanly and move cables while the appliance is off. At startup, management can reach the host while the bridge holds all forwarded traffic, including local and tagged frames. Check [worker readiness](monitoring.md#installation-and-recovery) and test both sides after startup. A failed change keeps the downstream port detached until you confirm the correct assignments and restart.

For maintenance, first bypass the appliance physically. The hook’s `disarm-lan` operation removes the LAN member and its boot marker. To arm, the LAN port must be administratively up, have established link previously, be free of addresses and have no cable attached. Run `sudo /etc/network/if-pre-up.d/libertybridge arm-lan` only with the upstream cable verified. Recheck `status` before connecting the switch.

## Validation

Check `cat /sys/class/net/br-lb/bridge/vlan_filtering` for `0`. The default PVID in `bridge vlan show` does not describe which tags pass when filtering is off. Check `bridge link` for both ports in forwarding state. Verify management, DNS and working clients on both native and tagged networks. The [rootless port test](../tools/test-ports.sh) exercises pre-up, link checks, arming, bridge recreation, native traffic and VLANs 1, 2, 77 and 4094. It also verifies that two different tags stay separate. Run it as an ordinary Debian user with `bash tools/test-ports.sh`.

## Intended topology

```text
ISP — existing router — [ upstream | LibertyBridge | crew ] — switch — APs and clients
                                     |
                          management if needed
```

Two independent Ethernet ports are needed for the physical bridge. A separate management port is useful for recovery if it connects to an isolated management network. A third port on the same shared crew segment would not by itself restrict access. During the first lab test keep the current management connection separate, or arrange local console access before moving it.

Clients on the same subnet can communicate through their switch without reaching the router or this box. Inter-subnet traffic may cross the bridge on the way to the router. Place all crew internet exit paths on the far side of the bridge from the crew network, including wireless access points. Verify whether the router's built-in switches, alternate gateways or other links would provide a parallel route. No vendor-specific API is required.

## Before enforcing quotas for real clients

1. Confirm all local IPv4 and IPv6 prefixes, including routed services. VLAN numbers alone do not identify local traffic. Verify DHCP, DNS, router reachability, management and media services with no login.
2. Review [live metering and its limits](monitoring.md). Compare the aggregate counters with the provider over a representative interval. Check unassigned bytes, capture drops, device matching, unlimited accounts and server addresses. Test a private address change, pause, revocation, patrol reset and concurrent devices. Sample accounts never get live grants.
3. Exercise all modes with `bash tools/test-traffic-rules.sh` as an ordinary operator. It places its own controller, clients and virtual links inside isolated namespaces. The [older accounting lab](lab.md) remains a separate test harness. Do not copy its rules onto a working bridge.
4. Review terms, retention, backups, clock, provider reset, reserve and authentication. Confirm trust of the local TLS issuer. Plan supervised recovery tests before relying on blocking, including collector failure, expired leases, reboot, power loss and the physical bypass. The commissioned pre-up hook verifies a blocking gate before enabling forwarding. If the check fails, only upstream management remains connected.
5. Confirm how personal IPv6 will be registered before imposing quotas on dual-stack networks. Test address and MAC spoofing protections at the access layer. Verify the portal and direct recovery link on all client networks. Test [optional sign-in prompts](operations.md#captive-portal) on the native network and each intended VLAN. Verify each network can reach onboard DNS and the HTTPS portal.
