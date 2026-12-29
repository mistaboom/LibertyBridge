# Direct LAN HTTPS

The appliance serves the [crew portal](https://172.16.0.4/) and [admin console](https://172.16.0.4/admin) on the current Dell. Another installation uses the IPv4 address of its chosen LAN interface. No public name, external proxy, DNS rewrite or internet connection is needed.

## Setup

Install the application and bootstrap the administrator as described in the [README](../README.md). Use a stable management address. Confirm the correct adapter and check that TCP ports 80 and 443 are free. Substitute the LAN interface name on this appliance.

```sh
ip -br -4 address
ss -lnt
sudo /usr/local/sbin/libertybridge-lan enp1s0 --admin
```

For a two-port installation select the bridge device, `br-lb`. The command selects a single active private IPv4 address on that interface, provisions TLS and prints the issuer fingerprint. Omit `--admin` to expose only the crew portal over the LAN. The SSH recovery path remains available in both modes. The LAN services bind to this address and accept RFC 1918 sources only. Limit reachability to authorized networks at the router. Do not expose the appliance through port forwarding.

HTTP only redirects GET and HEAD requests to the HTTPS home page or admin entry point. It rejects form submissions and drops URL parameters. Bookmark the full HTTPS address. An attacker can tamper with the first plain HTTP request. The redirect alone provides no authentication. Only the TLS service serves login pages and sets secure session cookies. Forwarded headers are disabled. The loopback recovery service uses a different session namespace.

## Device trust

The appliance issues its own private certificate with the selected IP as the subject alternative name. Publicly trusted issuers cannot issue a certificate for a [reserved IP address](https://cabforum.org/working-groups/server/baseline-requirements/requirements/). Personal devices need the verified issuer installed and trusted in the client that loads the page. Some devices restrict private trust. Never enter passwords through a certificate warning. Inline operation cannot change a browser's trust decisions.

Get the public certificate and its fingerprint through a verified SSH session or the appliance console. Only distribute the public `root.crt` through an authenticated channel. Compare the SHA-256 fingerprint independently before installing it. A trusted root can grant broad authority on platforms that ignore root constraints. Protect signing keys accordingly. Remove obsolete trust entries when retiring a deployment.

```sh
sudo openssl x509 -in /etc/libertybridge-crew/current/root.crt -noout -dates -fingerprint -sha256
sudo cat /etc/libertybridge-crew/current/root.crt
```

The prepared laptop has the public certificate in `local/libertybridge-root.crt` and the DER equivalent in `local/libertybridge-root.cer`. From the project folder, `bash tools/open-onboard.sh` launches the admin page with a disposable Firefox ESR profile seeded with this public issuer. This leaves system and everyday browser trust settings alone. The laptop-specific profile, URL and SSH target stay outside the source archive.

## Renewal and recovery

The root-only TLS unit checks the selected interface at service startup and daily. The signing key stays under `/etc/libertybridge-crew/<ip>/`. The ten-year issuer is unique to the appliance and address. Plan a replacement and device enrollment before its final year. A 365-day server certificate rotates with less than 60 days left. A replacement is checked for key correspondence, chain and IP before publication. The web service receives only its own key and certificate through systemd credentials. Renewal restarts the listeners. The SQLite backup excludes TLS material.

A changed IP has a different issuer. After a management IP change, verify the new address and fingerprint using the console and renew device trust. If a DHCP lease changes between checks, restart the crew service at the console. Use a static address or a reservation to avoid repeat enrollment. If the interface has no usable address or multiple IPv4 addresses, resolve the ambiguity before starting the service.

```sh
systemctl status libertybridge-crew libertybridge-redirect libertybridge-tls.timer
sudo systemctl start libertybridge-tls.service
sudo journalctl -u libertybridge-tls.service -n 20 --no-pager
sudo openssl x509 -in /etc/libertybridge-crew/current/tls.crt -noout -dates -ext subjectAltName
```
