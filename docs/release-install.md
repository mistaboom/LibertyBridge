# Install a verified release on the appliance

Use this local entry point on an already commissioned bridge. The caller must authenticate the release before running any of its code. Stage the complete `deploy/` and `libertybridge/` trees in a trusted directory owned by root. Use only regular files and directories owned by root, with no group or public write access. The wrapper runs entirely on the appliance without a laptop, SSH or a download step.

During a maintenance window, keep separate management access and a [verified backup](operations.md#backups). Run as root from any working directory, replacing the example staging path with the verified one.

```sh
/bin/bash /opt/libertybridge/staging/release/deploy/apply-release.sh
```

The wrapper reads the installed database as the service user in read-only mode. The worker updater checks the selected mode again under its maintenance lock.

| Requested and confirmed mode | Update behavior |
| --- | --- |
| Monitor only | `--update` keeps forwarding open. Collection pauses briefly and traffic during that gap goes uncounted. |
| Enforce quotas | `--quota-update` temporarily blocks internet access while replacing the workers. It verifies the block before stopping collection and restores quotas after both workers recover. |
| Block all internet, unknown, missing or changing | The wrapper stops before installation. |

Wait for exit status zero. On failure, check the [portal and workers](operations.md#routine-checks) and the confirmed internet mode before retrying. An interrupted quota update can leave internet access blocked. Verify the installed version and database before attempting recovery.
