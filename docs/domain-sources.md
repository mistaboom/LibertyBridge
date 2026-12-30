# Policy catalog and automatic updates

LibertyBridge tests a visible hostname against local copies of the lists in each [enabled policy](operations.md#policy-alerts). It returns the listed registrable name, matching policy names and list labels. A lookup or handshake can be caused by an ad, prefetch, redirect or background process. It does not establish what anyone viewed or intended. Treat every result as a lead for human review. This classifier has no access to forwarding rules, account status or usage limits.

## Automatic updates

On a commissioned appliance, `deploy/enable-monitor.sh` starts `libertybridge-catalog.timer` and requests an initial refresh. The daily check runs between 10:25 and 10:55 UTC. Each URL refreshes about once a week. A failed download keeps the last working copy and retries at the next daily check. A missed check runs after boot.

In **Settings → Policy alerts**, open **Manage** to see the URLs and the most recent successful updates. A warning appears above the directory when an enabled policy has a failed list, an update older than eight days or a first download still missing after a full daily check. When an issue clears, the warning disappears on the next page refresh.

**Save policy** and **Check lists** queue public list addresses through `libertybridge-catalog.path`. The portal writes the saved addresses and any temporary preview requests to `/var/lib/libertybridge-policy-requests/feeds.json`. Previews expire after one day. The worker refreshes only requested addresses. A local portal without the worker can save URLs and test manual domains or available offline data.

Use direct public HTTPS addresses on port 443. Credentials, query strings, fragments, IP literals and redirects are rejected. The downloader verifies all resolved addresses and the TLS certificate. It accepts plain domains, hosts entries and simple rules such as `||domain^`. It skips URL paths, browser-specific filters and exceptions in downloaded lists. Enter exceptions in the policy editor.

The restricted `libertybridge-catalog` account needs DNS and outbound HTTPS access to the selected providers. It sends no crew activity or test domains. It has no access to the application database or signing material. It uses the installed public suffix data and limits each download to 32 MiB compressed and decompressed.

Each list supports up to 1,250,000 eligible domains. The combined cache allows 9,000,000 entries including previews. Empty lists, a drop below 70% of the prior count or an increase above both twice the prior size and 100 additional domains cause the worker to retain the previous copy. The worker publishes each verified index separately under `/var/lib/libertybridge-catalog`. The monitor checks for replacements every minute. Missing sources never lower the required number of votes.

The [starter settings and upgrade data](../libertybridge/policy_defaults.json) map earlier checkbox selections to editable URLs from [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists) and [HaGeZi](https://github.com/hagezi/dns-blocklists). The worker downloads a source only when requested. An older combined index can stand in for two lists only when the saved URLs match its actual sources and the policy requires both votes. It cannot provide counts for the individual lists or for **Any list**.

If the status stays overdue, check upstream access and the timer. Feed format or availability changes may eventually require an application update. To check service state and trigger an immediate retry when due, run the following on the appliance.

```sh
systemctl list-timers libertybridge-catalog.timer
sudo systemctl start libertybridge-catalog.service
sudo journalctl -u libertybridge-catalog.service -n 10 --no-pager
```

[HaGeZi's license](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) is GPL-3.0. The live index is generated for local use. It stays outside the source tree, database backups and patrol exports. The repository packages only the separate fallback below.

## How names qualify

- Each list votes once per eligible name. **Any list** needs one vote, **All lists** requires every vote, and **At least** requires the selected number. An exception overrides all votes for that policy. The Adult and Gambling defaults require both sources. The initial URL pairs use ShadowWhisperer and HaGeZi. The packaged fallback uses ShadowWhisperer and [The Block List Project](https://github.com/blocklistproject/Lists). That fallback does not cover the initial URL pairs. These compilations can share upstream sources. Agreement reduces noise but cannot establish independent corroboration.
- Separate policies can overlap. The older combined fallback omits conflicting classifications. All lists reject malformed names, IP literals, wildcard rules, public suffixes, private hosting suffixes and selected shared services. Use the [Public Suffix List](https://publicsuffix.org/list/) during generation only. Unsupported suffixes and exceptions can cause missed matches.
- Match the listed name or a child at a complete DNS label boundary. There are no keyword, substring, address-range or URL-path rules. The classifier does not resolve the supplied name, visit sites, parse content or keep a history.
- The packaged index contains sorted 96-bit SHA-256 prefixes and a category byte. Build-time collisions abort generation. Digests reduce size, and anyone with the source lists can reproduce them. They do not provide confidentiality or eliminate the possibility of a false match.

## Packaged fallback and notices

The December 29, 2026 UTC build includes 199,620 adult and 9,548 gambling entries. ShadowWhisperer's source dates were December 21 and 18. The Block List Project's source dates were July 18 and 6. The latter project was archived in October 2026. Scheduled builds do not rely on this archived source. The public suffix data was dated December 23. Source checksums, counts and the build date are in [policy_data.py](../libertybridge/policy_data.py).

[ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists/blob/master/LICENSE) and [The Block List Project](https://github.com/blocklistproject/Lists/blob/main/LICENSE) publish repository-level Unlicense notices. The Block List Project's individual files also specify MIT. The generated module includes the MIT permission and warranty notice. The [Mozilla Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) is used under [MPL 2.0](https://www.mozilla.org/en-US/MPL/2.0/). Its source is not bundled.

## Rebuild the packaged fallback on a development machine

Run `python3 -B -m tools.update_policy_domains` and review the changes, then run `python3 -B -m unittest discover -s tests -p test_policy_domains.py`. The [offline build tool](../tools/update_policy_domains.py) reads the four packaged data sources and the Public Suffix List. It never requests any listed site. For a reproducible offline build, supply `--sources PATH --date YYYY-MM-DD` with original feed files named `sw_a`, `sw_g`, `bl_a`, `bl_g` and `psl`. Check their SHA-256 values against the packaged metadata.
