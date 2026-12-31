# Direct LAN HTTPS

Use `https://<LAN-IP>/` for the crew portal. When LAN administration is enabled, use `https://<LAN-IP>/admin`. Replace `<LAN-IP>` with the address of the selected interface. No public name, external proxy, DNS rewrite or internet connection is needed.

## Setup

Install the application and bootstrap the administrator as described in the [README](../README.md). Use a DHCP reservation for a stable address on a new Debian installation, or keep an existing static configuration. Confirm the correct adapter and check that TCP ports 80 and 443 are free. Substitute the LAN interface name on this appliance.

```sh
ip -br -4 address
ss -lnt
sudo /usr/local/sbin/libertybridge-lan enp1s0 --admin
```

For a two-port installation select the bridge device, `br-lb`. The command selects a single active private IPv4 address on that interface, provisions TLS and prints the issuer fingerprint. Omit `--admin` to expose only the crew portal over the LAN. The SSH recovery path remains available in both modes. The LAN services bind to this address and accept RFC 1918 sources only. Limit reachability to authorized networks at the router. Do not expose the appliance through port forwarding.

HTTP only redirects GET and HEAD requests to the HTTPS home page or admin entry point. It rejects form submissions and drops URL parameters. Bookmark the full HTTPS address. An attacker can tamper with the first plain HTTP request. The redirect alone provides no authentication. Only the TLS service serves login pages and sets secure session cookies. Forwarded headers are disabled. The loopback recovery service uses a different session namespace.

## Optional onboard DNS names

On the onboard DNS server, point one or more names directly to the appliance’s private IPv4 address. No hostname list or restart is needed in LibertyBridge. Keep the DNS records current if the address changes. Direct IP access works without DNS.

For example, a visit to `http://crew.example/` redirects to `https://<LAN-IP>/`. The browser shows the IP address, and sign-in and session cookies stay on that address. With LAN administration enabled, `/admin`, admin subpages and `/operator` lead to `https://<LAN-IP>/admin`. Other page visits go to the home page. The redirect drops query parameters and accepts only GET and HEAD requests without a body. Use the HTTPS IP address for health checks and the captive portal API.

The certificate covers the IP address only. If a browser starts with HTTPS or upgrades HTTP to HTTPS, it checks the name **before** LibertyBridge can redirect. Even a device that trusts the onboard issuer can see a name mismatch. If a warning appears, open the verified HTTPS IP address directly.

## Device trust

The appliance issues its own private certificate with the selected IP as the subject alternative name. Publicly trusted issuers cannot issue a certificate for a [reserved IP address](https://cabforum.org/working-groups/server/baseline-requirements/requirements/). Personal devices need the verified issuer installed and trusted in the client that loads the page. Some devices restrict private trust. Never enter passwords through a certificate warning. Inline operation cannot change a browser's trust decisions.

Get the public certificate and its fingerprint through a verified SSH session or the appliance console. Only distribute the public `root.crt` through an authenticated channel. Compare the SHA-256 fingerprint independently before installing it. A trusted root can grant broad authority on platforms that ignore root constraints. Protect signing keys accordingly. Remove obsolete trust entries when retiring a deployment.

```sh
sudo openssl x509 -in /etc/libertybridge-crew/current/root.crt -noout -dates -fingerprint -sha256
sudo cat /etc/libertybridge-crew/current/root.crt
```

For an optional Firefox ESR launcher, place a copy of a dedicated NSS certificate database (`cert9.db`) trusting the verified public issuer in `local/onboard-nss.db`. Put the appliance’s HTTPS URL in `local/admin-url`. From the project folder, `bash tools/open-onboard.sh` opens it with a disposable profile. The launcher leaves system and everyday browser trust settings alone. Keep all installation-specific files outside version control.

## Renewal and recovery

The root-only TLS unit checks the selected interface at service startup and daily. The signing key stays under `/etc/libertybridge-crew/<ip>/`. The ten-year issuer is unique to the appliance and address. Plan a replacement and device enrollment before its final year. A 365-day server certificate rotates with less than 60 days left. A replacement is checked for key correspondence, chain and IP before publication. The web service receives only its own key and certificate through systemd credentials. Renewal restarts the listeners. The SQLite backup excludes TLS material.

A changed IP has a different issuer. After a management IP change, verify the new address and fingerprint using the console and renew device trust. If a DHCP lease changes between checks, restart the crew service at the console. Use a static address or a reservation to avoid repeat enrollment. If the interface has no usable address or multiple IPv4 addresses, resolve the ambiguity before starting the service.

```sh
systemctl status libertybridge-crew libertybridge-redirect libertybridge-tls.timer
sudo systemctl start libertybridge-tls.service
sudo journalctl -u libertybridge-tls.service -n 20 --no-pager
sudo openssl x509 -in /etc/libertybridge-crew/current/tls.crt -noout -dates -ext subjectAltName
```
