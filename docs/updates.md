# Publishing LibertyBridge

The public [release page](https://github.com/mistaboom/LibertyBridge/releases) holds installation files. See [installation and maintenance](release-install.md) for onboard use.

## Keep local data local

Run `bash tools/enable-public-checks.sh` in each new development checkout before committing. Git does not install hooks from a clone. On filesystems without executable bits the script installs executable launchers under the user's local data directory. It configures only this checkout. The checks run on the staged files and on the new commits about to be pushed, including files removed in later commits. To inspect the staged snapshot at any time, run `python3 -IB tools/check_public.py --staged`.

Keep setup files in the ignored `local/` directory. Put vessel names, service links, accounts, agreement changes and network settings in the appliance configuration. Use synthetic identities, documentation networks and example domains in the repository. Review screenshots and free text manually. The checks catch known file types and patterns, and cannot recognize every private value. If blocked, find the blob locally with `git ls-files -s` or `git ls-tree -r HEAD`. Remove any private data from all unpublished commits before trying again. A push from an unchecked clone or a web edit can expose content before Actions runs.

## Publish a stable version

1. Update `__version__` in `libertybridge/__init__.py` to a higher three-part number. Add optional release notes in `docs/releases/vVERSION.md`. Use the version number in place of VERSION.
2. Review, commit and push to `main`. Confirm the [Actions tests](https://github.com/mistaboom/LibertyBridge/actions) pass. Ordinary pushes do not publish releases.
3. From a clean, current main checkout, push the matching version tag as the repository owner.

```sh
version=$(python3 -B -c 'from libertybridge import __version__; print(__version__)')
git tag "v$version"
git push origin "refs/tags/v$version"
```

The tag run repeats the tests on Debian 13. The publishing job checks the main commit, version and tag, builds a package from selected tracked product files, signs its manifest and verifies it locally. It uploads all three assets to a draft, then publishes the immutable release. GitHub does not need access to any appliance. Check the published installer and the version shown by **Check for updates**. If a release is faulty, publish a higher version.

## Verify the release build

One signed archive serves both amd64 and arm64. The build reads `native/packet_reader.c` directly from the reviewed Git commit. An isolated Debian 13 container uses GCC for amd64 and the GNU cross compiler for arm64. Both CPython modules must import and process a synthetic pair of packet queues. The arm64 check runs under QEMU, which verifies functionality without measuring processor speed. The archive excludes local developer builds and the C source.

To test the same build without signing, run these commands from a clean checkout on an amd64 Linux development host with Docker. The first command prepares the toolchain. Compilation and package verification run offline as the calling user.

```sh
docker build -t libertybridge-release - < tools/release.Dockerfile
output=$(mktemp -d)
docker run --rm --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD:/src:ro" -v "$output:/out" libertybridge-release
```

The preview appears in `$output/product`. For a quick local preview, `python3 -B -m tools.build_release "$output/local"` builds just the host module when the compiler and Python headers are available. A signed build requires both modules.

## Verification and recovery

The release signing key is an Ed25519 private key in the Actions secret `RELEASE_SIGNING_KEY`. It has no scheduled expiration. Only its public verification key belongs in Git. GitHub supplies the workflow token automatically. Restrict changes to the workflow and tags to the repository owner. Review external changes before merging.

The initial installer is a trust anchor. Obtain it from the official release and verify its published SHA-256 digest independently before executing it. Installed appliances pin the public key under `/etc/libertybridge-updates/`. The updater verifies the signed repository, version, source commit, size and archive digest before extracting any file. It rejects unsigned packages, link entries, unexpected download origins, downgrades and changed signing keys. An operator must explicitly reprovision trust if the key is lost or compromised. Preserve a trusted installer for recovery.

The portal sends only a check or a confirmed version and maintenance mode over a local socket. The separate systemd job downloads over HTTPS, installs under a maintenance lock and verifies the portal and traffic mode. Its progress survives a portal restart. An interrupted installation requires a health check before retrying. See [operations](operations.md#updates-and-stopping-services).
