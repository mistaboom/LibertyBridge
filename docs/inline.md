# Transparent forwarding and management

The Dell now uses a two-port Debian bridge profile. The USB ASIX AX88772A faces a router LAN port and the built-in Intel I219-LM faces the downstream switch. Management uses `br-lb` at [172.16.0.4/23](https://172.16.0.4/), gateway `172.16.0.1` and DNS `172.16.0.2`. Management uses untagged Default. Tagged networks, including Admin on VLAN 2 here, cross both ports with their tags intact. The router, Wi-Fi, DNS and switch configuration remain under separate administration. **The Dell runs [Monitor only](monitoring.md). Live accounting is enabled. LibertyBridge imposes no cutoffs.**

## Current wiring and recovery

| Port | Device | Permanent MAC | Connection |
| --- | --- | --- | --- |
| Router | USB ASIX, `enx000ec6a3a89c` | `00:0e:c6:a3:a8:9c` | UDM Pro LAN port with native Default and all required tags |
| LAN | Built-in Intel, `enp0s31f6` | `20:88:10:e7:5f:7a` | Downstream switch's single uplink |

Keep the Admin cable out of the Intel port. Never connect both bridge members back to the same network or leave another switch uplink to the router. There is no spanning-tree protection on this bridge. The two ends of the link must agree on the native network and allowed tags. VLAN filtering on the Dell is off. The router and switches decide which VLANs belong on the link. The Dell has no per-VLAN subinterfaces or VLAN allowlist. Linux bridge forwarding still has limits for link-local Ethernet control frames. Count on the 100 Mb/s USB link as the limit for all traffic crossing the appliance. Test transfers through the router's switch and a separate virtual endpoint behind the ASIX adapter verified 32 MiB in each direction at about 93 Mb/s. Traffic between clients on the same downstream switch can stay on that switch.

### Emergency bypass with one cable

Label the UDM Pro port feeding the USB adapter and the switch uplink feeding the Intel jack. Keep a known-good Ethernet cable long enough to connect those two ports directly.

1. Disconnect the Dell from both ports. Leave the router and switch port settings alone.
2. Connect **that same UDM Pro LAN port directly to that same switch uplink** with one cable. You can reuse the switch cable if it reaches.
3. Wait for link and forwarding to resume. Check internet access from Default and reachability of the Admin gateway from Admin.

The router and onboard services must continue handling routing, DHCP and DNS independently of LibertyBridge. Using the same two ports preserves the native network and VLAN tags. This manual bypass works even when the Dell has no power. It takes the portal, metering and quota checks out of the path. A power failure alone does not join the two Ethernet ports. Always remove the direct cable before reconnecting the bridge to avoid a loop.

Run `sudo /etc/network/if-pre-up.d/libertybridge status` on the Dell to inspect roles and bridge membership. The static address lives only on `br-lb`. The [optional hook](../deploy/bridge/ports) matches port names and addresses against the root-only `router` and `lan` files in `/etc/libertybridge-ports`. Only the previously armed pair is restored at boot. Keep the USB adapter installed. If unplugged, verify the cabling at the console before running `sudo env IFACE=br-lb /etc/network/if-pre-up.d/libertybridge` to reattach the same devices. Changing the upstream adapter requires a profile update at the console.

For maintenance, first bypass the appliance physically. The hook's `disarm-lan` operation removes the LAN member and its boot marker. To arm, the LAN port must be administratively up, have established link previously, be free of addresses and have no cable attached. Run `sudo /etc/network/if-pre-up.d/libertybridge arm-lan` only with the upstream cable verified. Recheck `status` before connecting the switch. The original deployment files are backed up on this Dell under `/var/lib/libertybridge-network/prior-to-bridge`. Restoring the former management address would also require reconnecting to the Admin subnet.

## Validation

Check `cat /sys/class/net/br-lb/bridge/vlan_filtering` for `0`. The default PVID in `bridge vlan show` does not describe which tags pass when filtering is off. Check `bridge link` for both ports in forwarding state. Verify management, DNS and working clients on both native and tagged networks. The [rootless port test](../tools/test-ports.sh) exercises pre-up, link checks, arming, bridge recreation, native traffic and VLANs 1, 2, 77 and 4094. It also verifies that two different tags stay separate. Run it as an ordinary Debian user with `bash tools/test-ports.sh`.

To prepare another installation, capture `interfaces`, `resolv.conf` and `lan.env` in a private directory. Use `python3 -B -m tools.bridge_config --help` to stage and inspect a new static profile. The generator never applies changes. The hook belongs at `/etc/network/if-pre-up.d/libertybridge` with root ownership and mode 0755. Each root-owned port file in `/etc/libertybridge-ports` contains an interface name followed by its lowercase MAC on one line. The installer leaves the hardware-specific profile to the operator. Check known-good cabling, independent recovery and address availability before switching over. Verify SSH and TLS at the new management IP.

## Intended topology

```text
ISP — existing router — [ upstream | LibertyBridge | crew ] — switch — APs and clients
                                     |
                          management if needed
```

Two independent Ethernet ports are needed for the physical bridge. A separate management port is useful for recovery if it connects to an isolated management network. A third port on the same shared crew segment would not by itself restrict access. During the first lab test keep the current management connection separate, or arrange local console access before moving it.

Clients on the same subnet can communicate through their switch without reaching the router or this box. Inter-subnet traffic may cross the bridge on the way to the router. Place all crew internet exit paths on the far side of the bridge from the crew network, including wireless access points. Verify whether the router's built-in switches, alternate gateways or other links would provide a parallel route. No vendor-specific API is required.

## Before enforcing quotas for real clients

1. Confirm all local IPv4 and IPv6 prefixes, including routed services. The Dell currently has Default at `172.16.0.0/23` and Admin at `172.16.4.0/24`. VLAN numbers alone do not identify local traffic. Verify DHCP, DNS, router reachability, Admin and media services with no login.
2. Review [live metering and its limits](monitoring.md). Compare the aggregate counters with the provider over a representative interval. Check unassigned bytes, capture drops, device matching, unlimited accounts and server addresses. Test a private address change, pause, revocation, patrol reset and concurrent devices. Sample accounts never get live grants.
3. Exercise all modes with `bash tools/test-traffic-rules.sh` as an ordinary operator. It places its own controller, clients and virtual links inside isolated namespaces. The [older accounting lab](lab.md) remains a separate test harness. Do not copy its rules onto a working bridge.
4. Review terms, retention, backups, clock, provider reset, reserve and authentication. Confirm trust of the local TLS issuer. Plan supervised recovery tests before relying on blocking, including collector failure, expired leases, reboot, power loss and the physical bypass. The commissioned pre-up hook verifies a blocking gate before enabling forwarding. If the check fails, only upstream management remains connected.
5. Confirm how personal IPv6 will be registered before imposing quotas on dual-stack networks. Test address and MAC spoofing protections at the access layer. Verify the portal and direct recovery link on all client networks. Test [optional sign-in prompts](operations.md#captive-portal) on Default, Admin and a newly provisioned VLAN. Verify each network can reach onboard DNS and the HTTPS portal.
