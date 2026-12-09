# Operations runbook

Manual procedures for the single `us-east-1` sensor, Supabase storage, public
Vercel dashboard, Remote MCP server, and operator-only Admin Console. No
automated responder service and no Lambda are part of this runbook. AWS Budgets
email does not stop the instance. Do not create resources from this document.

## Abuse and security mail

Sweeetpot does not operate a dedicated abuse ticketing system or mailbox in
MVP (ADR-023). AWS security and abuse notifications arrive at the email address
registered on the existing AWS account, and public security inquiries are
directed to the GitHub repository Security page.

Before or during live sensor operation:

1. Confirm the registered AWS account email can receive mail from AWS.
2. Check it promptly whenever AWS sends a security or abuse notice.
3. If the notice names the sensor instance, start the emergency stop below.

## Emergency stop

Stop preserves the volume for investigation. Terminate deletes the instance and
its attached store. During an incident, **stop**. Do not terminate until the
investigation is finished and the owner chooses to destroy the host.

1. **Block traffic.** On the sensor security group, remove inbound decoy rules
   and outbound rules except what is required to keep the management path
   available for the stop itself. The host firewall remains in place.
2. **Stop the EC2 instance.** Use the existing account console or CLI. Do not
   terminate it. Stopping ends capture and keeps the EBS volume.
3. **Revoke secrets if the host or the ingest key may be exposed.** Rotate the
   sensor HMAC secret and, if needed, `IP_HASH_SALT`. Revoking the salt makes
   older `src_ip_hash` values unlinkable to new events. It does not restore
   discarded source addresses.
4. **Read what remains.** Check the AWS Budget mail, the instance stop state,
   CloudTrail or account notifications already in the account, and any
   Supabase ingest errors. EC2 raw logs older than 24 hours are already gone
   by design. The stopped volume can still hold the SQLite spool and logs
   newer than that.
5. **Decide recovery after the cause is known.** Starting the same instance
   resumes the same disk. A new instance is a later, separate decision. Do not
   treat a start as permission to widen the security group.

## Sensor host access & code deployment (ADR-025)

Operator SSH goes through the EC2 Instance Connect Endpoint (EICE) on port 3389
(EICE tunnels only to 22 or 3389; 22 is the decoy). No public admin port and no
instance IAM role are used. Hosts bootstrapped with the current user data disable
cloud-init after first boot (`/etc/cloud/cloud-init.disabled`), because `nftables`
blocks the instance metadata service and cloud-init would otherwise stall every
reboot for about 8 minutes. Terraform ignores `user_data` changes, so a host
created before this change must get the marker manually over an operator
session (`sudo touch /etc/cloud/cloud-init.disabled`) or be replaced. The current
production sensor already has it (2026-11-23).

Changing the management port on an existing sensor (host config is not
re-rendered from user data), in this order:

Keep the existing session open throughout.

1. Over the current path, add the new port to
   `/etc/ssh/sshd_config.d/99-attackarium-hardening.conf` and to the host
   `nftables` admin rule, **keeping the old port** in both. Check with
   `sshd -t` and `nft -c -f /etc/nftables.conf`, then apply with
   `nft -f /etc/nftables.conf` and `systemctl reload ssh`.
2. Host-local check only: the Security Group still allows the old port, so
   EICE cannot reach the new one yet. Confirm `ss -ltn` shows sshd on both
   ports, and `nft list chain inet attackarium input` allows both.
3. Apply the Terraform Security Group change (`admin_ssh_port`).
4. Open a **new** EICE SSH session on the new port and confirm it works.
5. Only then remove the old port from sshd and `nftables` (validate and
   reload as in step 1), and confirm a fresh EICE session still connects.

If access is lost at any point, use the offline root-volume procedure below. You need the operator private key
and an AWS identity allowed to call `ec2-instance-connect:OpenTunnel`
(protect it with MFA).

```bash
cd infra/aws-sensor
terraform output -raw admin_ssh_command   # replace <operator-private-key>
```

Deploying collector/shipper code that needs no new packages (no Terraform
change and no egress opening):

1. Back up the deployed files on the host
   (`/opt/attackarium/http-collector/*.py`, `/opt/attackarium/shipper/*.py`).
2. Copy `sensors/http-collector/collector.py`, `sensors/http-collector/signatures.py`,
   `sensors/shipper/shipper.py`, and `sensors/shipper/geoip.py` (imported by the
   shipper since #113; both go in `/opt/attackarium/shipper/`) over an EICE tunnel. `open-tunnel` targets
   port 22 unless told otherwise, so pass the admin port:

   ```bash
   cd infra/aws-sensor
   ADMIN_PORT=$(terraform console <<< 'var.admin_ssh_port')
   command -v nc >/dev/null || { echo "nc is required" >&2; exit 1; }
   # The local port must be free, so a ready listener is this tunnel's own.
   ! nc -z 127.0.0.1 12222 || { echo "port 12222 already in use" >&2; exit 1; }
   aws ec2-instance-connect open-tunnel --region us-east-1 \
     --instance-id "$(terraform output -raw instance_id)" \
     --remote-port "$ADMIN_PORT" --local-port 12222 &
   TUNNEL_PID=$!
   # Always stop the tunnel, including on Ctrl-C or an early failure.
   trap 'kill "$TUNNEL_PID" 2>/dev/null || true' EXIT
   for _ in $(seq 1 30); do   # bounded wait (about 30 s)
     kill -0 "$TUNNEL_PID" 2>/dev/null || { echo "tunnel exited" >&2; exit 1; }
     nc -z 127.0.0.1 12222 && break
     sleep 1
   done
   nc -z 127.0.0.1 12222 || { echo "tunnel not ready" >&2; exit 1; }
   scp -P 12222 -i <operator-private-key> <files> ubuntu@127.0.0.1:/tmp/ \
     || { echo "scp failed" >&2; exit 1; }
   ```

   Install them with the same owner and mode as the files they replace, and
   restart the collector and shipper systemd units.
3. Verify `systemctl is-active`, the journal (no tracebacks), a fresh heartbeat on
   `/sensors`, and that the local spool drains.
4. If the change adds a data-minimization rule, re-run the matching idempotent
   cleanup migration SQL once the spool is empty, so events queued before the
   update are cleaned too.
5. Roll back by restoring the backed-up files and restarting the services.

Changing host firewall rules (`/etc/nftables.conf`):

- cloud-init writes the file only at first boot, and `aws_instance.sensor`
  ignores `user_data` changes. A `terraform apply` therefore never updates the
  running host's firewall, and it does not stop or restart the instance.
- **With access:** edit the file on the host, check it with `nft -c -f`, and
  apply it with `nft -f /etc/nftables.conf`.
- **Ordering:** a Terraform change that removes a public admin SG rule must be
  applied only after the host firewall already allows the EICE subnet on the
  admin port. Otherwise the operator is locked out.
- **Without access (recovery):** do **not** relaunch from an AMI of the current
  root volume. Its `nftables` output policy drops traffic to the instance
  metadata service, and `nftables.service` and `cloud-init-local.service` have
  no boot ordering. cloud-init may fail to fetch the new user data, and the
  replacement would be unreachable too. Edit the volume offline instead:
  1. Snapshot the root volume (rollback point).
  2. Launch a temporary rescue instance (stock Ubuntu 24.04 LTS) in the same AZ,
     with no public IP and a temporary SG that allows SSH only from the EICE SG.
     Add a matching temporary EICE SG egress rule.
  3. Stop the sensor, detach its root volume, and attach it to the rescue
     instance. Over EICE, mount it and make the host match `admin_ssh_port`
     (3389): set `Port 3389` in `etc/ssh/sshd_config.d/99-attackarium-hardening.conf`,
     allow 3389 from the sensor subnet in `etc/nftables.conf` (validate with
     `nft -c -f <mounted>/etc/nftables.conf`), create
     `etc/cloud/cloud-init.disabled`, and deploy any sensor code at the same time.
     If the Security Group still uses another port, apply Terraform with
     `admin_ssh_port = 3389` before starting the sensor again.
  4. On the rescue instance, `umount` the volume. Detach it and wait until it is
     `available`. Reattach it to the sensor as its original root device
     (`/dev/sda1`).
  5. Set `DeleteOnTermination=true` on the reattached root volume and verify it,
     because a reattached volume defaults to `false`:
     `aws ec2 modify-instance-attribute --instance-id <id> --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"DeleteOnTermination":true}}]'`.
     Then start the sensor. The Elastic IP keeps the public address unchanged;
     expect a recorded coverage gap if the stop lasts more than 15 minutes.
  6. Terminate the rescue instance and remove the temporary SG and rules.
  7. After verification and the rollback window, delete the step 1 root-volume
     snapshot, and deregister any AMI **and delete its EBS snapshots**. They
     contain the shipper HMAC secret.

## Automatic OS security updates (ADR-027)

The sensor installs security updates by itself: `unattended-upgrades` runs
daily over permanent TCP/80 egress to the Canonical-owned archive ranges
(`os_update_egress_cidrs`), and reboots at 04:00 UTC when an update requires
it. Each `apt-daily-upgrade` run first refreshes the package lists itself
(`record_os_update_status.sh refresh`, `apt-get update` with
`APT::Update::Error-Mode "any"`) and stores that attempt's outcome from the
exit status; apt's success hooks and stamps are not trusted because they run
even after a partial failure. Afterwards (`record`), success is written only if
that refresh succeeded, the unattended-upgrades run that followed finished
cleanly, and it is newer than the last recorded success. The shipper reports
it to `/admin` (Current within
3 days, Due after 3, Overdue after 7). The `sensor-patch-freshness-weekly`
GitHub Actions workflow fails (and GitHub emails the maintainer) when an
active sensor is not current. Its public logs print counts only.

If it reports a problem:
1. Over EICE, read `/var/log/unattended-upgrades/unattended-upgrades.log` and
   `journalctl -u apt-daily.service -u apt-daily-upgrade.service`.
2. If apt cannot connect, compare `getent ahostsv4 archive.ubuntu.com
   security.ubuntu.com` with `os_update_egress_cidrs`. If Canonical moved the
   archive, confirm the new range in the RIPE database (owner Canonical,
   AS41231) before changing the variable, then update both the Terraform
   variable and the host `nftables` rule. Never widen it to unowned ranges.
3. Patch manually in the meantime with `scripts/patch_sensor.sh` (below).

Enabling it on a host created before ADR-027 (user data is not re-rendered),
over an EICE session, keeping the existing session open. This is a production
change: get explicit owner approval first (`docs/SECURITY.md`, gate 1).
1. **On the operator machine** (not over EICE: the sensor has no AWS
   credentials), from `infra/aws-sensor` after `aws login`, save a plan with
   `terraform plan -out=os-update.tfplan`, then review that
   saved plan with `terraform show os-update.tfplan`. It must contain **only**
   the `aws_vpc_security_group_egress_rule.os_update_http` additions (one per
   CIDR); stop and investigate if anything else changes. Apply exactly that
   file: `terraform apply os-update.tfplan`.
2. Still locally, print the configured ranges with
   `terraform console <<< 'var.os_update_egress_cidrs'`. Then, in the EICE
   session on the host, add exactly those to
   the `output` chain in `/etc/nftables.conf`, for example with the defaults:
   `ip daddr { 91.189.88.0/21, 185.125.188.0/22 } tcp dport 80 accept`.
   Check with `nft -c -f /etc/nftables.conf` and apply with
   `nft -f /etc/nftables.conf`. The Security Group and host rule must list the
   same CIDRs.
3. Install `sensors/host/record_os_update_status.sh` as
   `/usr/local/sbin/record_os_update_status.sh` (`root:root 0755`),
   `sensors/host/52attackarium-unattended-upgrades` in `/etc/apt/apt.conf.d/`
   (`0644`), and `sensors/host/apt-daily-upgrade-attackarium.conf` as
   `/etc/systemd/system/apt-daily-upgrade.service.d/attackarium-status.conf`
   (`0644`); then `systemctl daemon-reload`.
4. Verify: `sudo /usr/local/sbin/verify_egress.sh` still passes (arbitrary
   egress blocked). Then run `sudo systemctl start apt-daily-upgrade.service`
   (its pre-step refreshes the lists). Expected:
   `/var/lib/attackarium-patch/refresh-result` shows `result=ok`, the latest
   run in `/var/log/unattended-upgrades/unattended-upgrades.log` ends with
   "All upgrades installed" or "No packages found ...", and `last-success`
   has a newer `finished_at` (that run's completion time). If not, read
   `journalctl -u apt-daily-upgrade.service` for the
   `record_os_update_status` lines: `refresh failed` means apt could not
   reach the archive (check `nftables`, the Security Group, and
   `getent ahostsv4 archive.ubuntu.com`); `does not follow the latest
   refresh` means unattended-upgrade did not run (check
   `APT::Periodic::Unattended-Upgrade`).

   **If unattended-upgrades already ran in the last 24 hours** (for example
   from the daily timer), `apt.systemd.daily` skips the upgrade on a manual
   start. The pre-step still refreshes the lists, and the recorder correctly
   logs `does not follow the latest refresh` and writes nothing. To verify the
   whole path anyway, run the same three phases by hand, in order:

   ```bash
   sudo /usr/local/sbin/record_os_update_status.sh refresh
   sudo unattended-upgrade -v
   sudo /usr/local/sbin/record_os_update_status.sh record
   ```

   `refresh-result` must show `result=ok`, and `last-success` must then show
   `detail=unattended-upgrades` with that run's completion time. Within a few
   minutes the shipper reports it and `/admin` shows Current.

   **Transient mirror errors:** if unattended-upgrades logs
   `404  Not Found` for a `.deb` (the archive nodes are briefly out of sync)
   or any other download error, the recorder logs `reported errors` and writes
   nothing. Re-run the three phases after a few minutes; on the daily timer it
   recovers on the next day without action. `/admin` thresholds are measured
   from the age of the last recorded success, not from the first failure: the
   sensor shows Due once that success is more than 3 days old (Overdue after
   7), and the weekly check fails whenever it is not Current. With daily
   updates that means about three consecutive days without a verified run.

## OS security patch window (ADR-026, #94)

Since ADR-027 this is the **manual fallback**: for an urgent fix before the
next daily run, a rollback (`install PKG=VERSION`), or while automatic updates
are broken (for example the archive moved outside `os_update_egress_cidrs`).
Every window needs explicit operator approval.

`infra/aws-sensor/scripts/patch_window.sh` opens TCP/80 only to the IPv4
addresses that the configured apt mirrors resolve to, runs `apt-get update`
and `unattended-upgrade` (security origins, existing conffiles kept), and then
reloads `/etc/nftables.conf`, which never contains the temporary rule. The run
is a transient systemd unit, so an EICE tunnel drop cannot interrupt `dpkg`. A
separate timer restores the firewall if the unit is killed or hangs, and a
reboot also discards the in-memory rule.

**Recommended: one command from the operator machine** (Terraform state, AWS
credentials, and the operator key; after `aws login`):

```bash
eval "$(aws configure export-credentials --format env)"
infra/aws-sensor/scripts/patch_sensor.sh --key ~/.ssh/<operator-key>
```

`patch_sensor.sh` performs the manual steps below in order: preflight (no
Terraform drift, `patch_egress_cidrs` empty), pre-patch snapshot (tagged
`DeleteAfter` = today + 7 days), script install, mirror resolution, a
Terraform apply **targeted at the `patch_http` rules only** (it prompts unless
`--yes`), the patch run, and the close. **The close always runs** once the open
has started, including on errors and Ctrl-C, and is verified with a full
`terraform plan`. It then verifies the host, reboots if the host requires it
(`--reboot never` to skip), and lists expired pre-patch snapshots
(`--delete-expired-snapshots` deletes them). If it prints `CLOSE FAILED`, run
the printed Terraform command immediately.

Patch freshness is visible on `/admin` ("Sensor OS patch freshness"): the
sensor reports its last successful window with every signed batch and
heartbeat. Patch when it shows **Due** (30 days); **Overdue** (35 days) is the
alert threshold.

Manual procedure (what the script does, and the fallback):

1. Copy `infra/aws-sensor/scripts/patch_window.sh` and
   `infra/aws-sensor/scripts/verify_egress.sh` to the host (see the code
   deployment procedure above) and install both as `root:root 0755` in
   `/usr/local/sbin/`.
   Then take a **pre-patch snapshot** of the sensor root volume and record its
   ID: `aws ec2 create-snapshot --region us-east-1 --volume-id <root-volume-id>
   --description "attackarium pre-patch <date>"`. It is the rollback path for a
   package that cannot be downgraded. It contains the shipper HMAC secret, so
   delete it after the rollback window (7 days), with any AMI made from it.
2. On the host, print the mirror addresses:
   `sudo /usr/local/sbin/patch_window.sh resolve`.
3. Locally, set `patch_egress_cidrs` in `terraform.tfvars` to exactly those
   `/32` entries. Review `terraform plan` (only `patch_http` rules are added),
   then apply. The variable rejects anything other than up to 32 `/32` entries.
4. On the host: `sudo /usr/local/sbin/patch_window.sh run`. It prints the apt
   output and the result (`/var/lib/attackarium-patch/last-result`).
   - If the result is `failure` with `apt-get update failed`, mirrors probably
     rotated. Repeat from step 2 once; do not widen the CIDRs.
   - The Ubuntu mirrors currently sit behind shared Cloudflare addresses, so the
     window allows plain HTTP to anything on those IPs, not only Ubuntu (ADR-026).
     Keep the window short.
5. Immediately set `patch_egress_cidrs = []` and apply again. Confirm with
   `terraform plan` (no changes).
6. On the host: `sudo /usr/local/sbin/patch_window.sh status` must show
   `temporary_rule=absent` and no `window_flows` line. Run
   `sudo /usr/local/sbin/verify_egress.sh` (all checks pass),
   then check `systemctl is-active opencanary http-collector attackarium-shipper`
   and a fresh heartbeat on `/sensors`.
7. If `reboot_required=yes`, reboot over EICE (`sudo systemctl reboot`), and
   repeat the step 6 checks after it comes back. A normal reboot takes under a
   minute; a stop longer than 15 minutes is recorded as a coverage gap.
8. Record the date, result, and whether a reboot happened in the drills record
   below.

Rollback: if a service fails after the upgrade, check its journal first.
Package downgrades need the mirrors again, so repeat steps 2–6 with
`sudo /usr/local/sbin/patch_window.sh install <package>=<previous-version> ...`
instead of `run`. It opens the same mirror-only host rule, installs only the
pinned versions (`--allow-downgrades`), and cleans up the same way. If a
package cannot be downgraded, restore from the step 1 pre-patch snapshot
(create a volume from it and swap it in as the root device with the steps of
the offline procedure above). The offline procedure by itself only restores
access; it does not restore packages.

Cleanup also ends any TCP/80 connection to the window addresses, because the
persisted ruleset accepts established flows. `status` reports
`window_flows=UNVERIFIED` if that step did not complete; run
`sudo /usr/local/sbin/patch_window.sh cleanup` until it succeeds. Only one
window can run at a time.

## HTTP collector overload protection (#95)

The collector cuts every connection at an absolute 10 s deadline
(`HTTP_COLLECTOR_MAX_CONNECTION_SECONDS`), so slow clients cannot hold slots,
and writes cumulative counters to
`/var/log/attackarium/http-collector-metrics.json`. The shipper reports their
increase; refused connections (`rejected_overload`) become a closed
`degraded` interval in public coverage. Host `nftables` limits each source to
`decoy_max_conns_per_source` (default 8) concurrent decoy connections.

Enabling it on a host created before #95 (user data is not re-rendered), over
EICE, with explicit owner approval:
1. Deploy `collector.py` and `shipper.py` (code deployment procedure above;
   the migration and ingest Edge Function must be deployed first) and restart
   `http-collector` and `attackarium-shipper`. Confirm the metrics file exists.
2. On the operator machine, print the configured limit with
   `terraform -chdir=infra/aws-sensor console <<< 'var.decoy_max_conns_per_source'`
   (default `8`). In `/etc/nftables.conf` on the host, add the `decoy_conns`
   set (`type ipv4_addr`, `size 65535`, `flags dynamic`) and, after the
   `decoy_flood` rule,
   `tcp dport { <decoy ports> } ct state new add @decoy_conns { ip saddr ct count over <limit> } counter drop`
   (with the default: `over 8`). The counter shows how many connections the
   cap dropped; those never reach the collector or coverage.
   Check with `nft -c -f /etc/nftables.conf`, then apply with
   `nft -f /etc/nftables.conf`, keeping the EICE session open.
3. Verify: `verify_egress.sh` passes, the decoy ports still answer, and
   `journalctl -u http-collector` shows no tracebacks.

## Sensor Python dependencies (OpenCanary venv)

OpenCanary and its network stack (Twisted, pyasn1, ...) parse attacker input,
but they live in `/opt/attackarium/venv` and are **not** updated by the OS
automatic updates (ADR-027). `sensors/opencanary/requirements.txt` pins every
package with hashes and is the source of truth. The "Dependency vulnerability
audit" workflow checks it on every PR and weekly; a failed weekly run (email)
means a new advisory: bump the pin in a PR, then update the host as below.

OpenCanary pins exact versions of some dependencies. Install it with
`--no-deps` and let `requirements.txt` override those pins, after a loopback
smoke test of every enabled decoy (connect to FTP, SSH, Telnet, MySQL, and
Redis and check that `opencanary.jsonl` records the expected `logtype`s).

Updating the host (EICE, explicit operator approval). The sensor has no egress
to PyPI, so download on the operator machine and install offline:
1. Put only the changed pins (with their `--hash` lines) from
   `requirements.txt` into `update.txt`, then download them with hash checks:
   `pip download --no-deps --require-hashes --only-binary=:all: --platform manylinux_2_17_x86_64 --python-version 3.12 --implementation cp -d wheels -r update.txt`.
   Pure-Python wheels (`py3-none-any`) work as is; a package that only has an
   sdist or a compiled wheel needs a rebuild plan before the window.
2. Copy `wheels/` and `update.txt` to the host `/tmp/` over the EICE tunnel
   (code deployment procedure above).
3. On the host: `TS=$(date -u +%Y%m%dT%H%M%SZ)`,
   `sudo cp -a /opt/attackarium/venv /opt/attackarium/backup-$TS-venv`, then
   `sudo /opt/attackarium/venv/bin/pip install --no-index --find-links /tmp/wheels --no-deps --require-hashes -r /tmp/update.txt`
   and `sudo systemctl restart opencanary`.
4. Verify: `systemctl is-active opencanary`, `ss -ltn` shows 21, 22, 23,
   3306, and 6379, `journalctl -u opencanary` shows no new tracebacks, and
   `/opt/attackarium/venv/bin/python -m pip list` shows the new versions
   (`pip check` may list only OpenCanary's own overridden pins). Delete `/tmp/wheels` and `/tmp/update.txt`.

Rollback: `sudo systemctl stop opencanary`, move the backup venv back to
`/opt/attackarium/venv`, start the service. Keep the backup until the next
update.

## HTTPS collector on 443 (#93, ADR-028)

A second collector process serves 443 with a per-sensor self-signed
certificate. It writes `/var/log/attackarium/https-collector.jsonl` and
`https-collector-metrics.json`; the shipper reads both by default (missing
files are skipped), so the shipper environment needs no change. The
`metrics.tls_handshake_failed` counter in that file counts scanners that send
non-TLS bytes or abort the handshake; it is a counter only (no bytes logged)
and does not count as degraded coverage.

**Timing:** enabling 443 changes coverage. During the #32 baseline, either
wait until it ends or record the enable date in the dashboard methodology so
period comparisons account for it. **Every step below needs explicit operator
approval**, and the sensor must be current on OS updates (`/admin` shows
"Current").

Enabling it on the existing host (user data is not re-rendered), over EICE:
1. Deploy `collector.py`, `signatures.py`, and `shipper.py` with the code
   deployment procedure above, and copy
   `sensors/http-collector/generate_tls_cert.sh` and
   `sensors/http-collector/https-collector.service` to `/tmp/`. Restart
   `http-collector` and `attackarium-shipper` and check they are active.
2. Generate the certificate **on the host** (the key never leaves it):
   `sudo bash /tmp/generate_tls_cert.sh` (defaults: `/etc/attackarium/tls`,
   owner `attackarium`, key `0600`). It prints only the subject, expiry, and
   SHA-256 fingerprint. Never copy the key off the host or into Git.
3. Install the unit:
   `sudo install -o root -g root -m 0644 /tmp/https-collector.service /etc/systemd/system/`,
   `sudo systemctl daemon-reload`, `sudo systemctl enable --now https-collector`,
   then `systemctl is-active https-collector` and `ss -ltn` shows `:443`.
4. Host `nftables`: add `443` to the port set of **all three** decoy rules in
   the input chain (`decoy_flood`, `decoy_conns`, and the `accept` rule). Check with
   `nft -c -f /etc/nftables.conf`, then apply with `nft -f /etc/nftables.conf`,
   keeping the EICE session open.
5. Security Group: set `enable_https_decoy = true` in `terraform.tfvars`, review
   `terraform plan` (it must only add the TCP/443 ingress rule and must not
   replace the instance), then apply.
6. Verify: `verify_egress.sh` passes; `journalctl -u https-collector` shows no
   tracebacks; within a day `https` events appear in Supabase
   (`select count(*) from attack_events where protocol = 'https'`); the
   dashboard and MCP show the `https` protocol.

Rollback: `sudo systemctl disable --now https-collector`, remove `443` from the
`nftables` rules (validate, apply), and set `enable_https_decoy = false`
(Terraform apply). Leave the certificate in place or delete
`/etc/attackarium/tls`. Rotation: `sudo bash generate_tls_cert.sh --force` and
`sudo systemctl restart https-collector`.

## Sensor IP rotation (identification response, #88)

If the link between the sensor's public IP and Sweeetpot is suspected (for
example many distinct sources repeatedly sending the same unique path, or
signs of targeted probing), rotate the Elastic IP. Operator approval required.

1. Announce nothing publicly; never publish the old or new address.
2. `cd infra/aws-sensor && terraform plan -replace=aws_eip.sensor` and review:
   only the Elastic IP and its association are replaced; the instance and
   Security Groups are unchanged. Then apply that plan.
3. Verify: admin access over EICE still works (it does not use the public IP),
   services are active, `verify_egress.sh` passes, and events resume. The new
   address receives little traffic until scanners find it; expect a quiet
   period, which `/sensors` shows as healthy (not a coverage gap).
4. Record the rotation date in the drills table (it changes observation
   continuity).

## Retention policy & storage pressure (ADR-022 / ADR-023)

Active retention boundaries (no raw source IPs or raw payloads in Supabase):

- **EC2 raw logs:** Deleted within 24 hours on the sensor host.
- **Sanitized events (`attack_events`):** Retained at least **30 days**
  (configurable via `public.run_scheduled_observation_maintenance(p_event_retention_days)`,
  default `30`, minimum enforced at `30`).
- **Daily aggregates (`event_aggregates`, `daily_stats`, `observed_patterns`,
  `pattern_daily_counts`):** Retained at least **1 year** (not deleted by
  scheduled maintenance).
- **Transient replay/rate-limit tables (`ingest_receipts`,
  `mcp_rate_limit_windows`):** Expired rows pruned automatically on every
  15-minute `pg_cron` run.
- **Publication-bound rollups (`observed_patterns`, `public_pattern_eligibility`,
  source context, `source_window_snapshot`):** Rebuilt by the first scheduled
  run after each UTC hour (when the publication cutoff advances); the other
  15-minute runs only refresh event counts and signature daily counts from
  the start of the previous UTC day (older late deliveries are counted by
  the next full run). To
  rebuild everything now, call
  `public.run_observation_maintenance(now(), <retention days>)` directly, with
  the same event retention the scheduled job uses (`30` unless it was raised),
  because the call also prunes events older than that. After a source-label
  rollback this call alone is not enough: it refreshes only the recent
  per-day source set, so first follow the source-set refresh in the label
  rollback procedure under "Scheduled observation jobs (pg_cron)", which ends
  with this call.

Storage pressure checks (no extra monitoring service; sensor has no DB password):

1. **Local spool (> 70% alert):** The shipper writes
   `/var/lib/attackarium/shipper-metrics.json`. `spool_alert` becomes `true` at
   70% of the local cap, and the same warning is logged to
   `journalctl -u attackarium-shipper` at most every five minutes. The ratio
   is also reported over ingest and alerts in Slack ("Sensor spool filling up").
2. **Database budget (> 70% / 350 MB alert):** From an operator machine with
   Supabase CLI access, check database size:

   ```sql
   select pg_size_pretty(pg_database_size(current_database())) as database_size;
   ```

   The MVP budget is the Supabase Free 500 MB quota. Above 70% (350 MB), verify
   that `observation-maintenance` is running, confirm `attack_events` retention
   is set to 30 days, and prune `attack_events` before ever touching daily
   aggregates. Never reduce sanitized event retention below 30 days without a
   new ADR.

## Operational alerts checklist (`docs/SECURITY.md`)

### Slack alerts (#32)

Every 15 minutes, **pg_cron** calls the `ops-alerts` Edge Function through
pg_net (`public.ops_alerts_dispatch()`, job `ops-alerts`, at :05/:20/:35/:50).
It posts to Slack when an alert starts, when it resolves, and once a day while
it stays active (state in the operator-only `public.ops_alert_state` table):

| Alert | Condition |
|---|---|
| Sensor heartbeat missing | An active sensor sent no heartbeat for more than 20 min |
| Database storage high | Database size >= 70% of `OPS_DB_QUOTA_MB` (default 500 MB) |
| Sensor OS updates not current | No successful automatic update in the last 3 days (ADR-027) |
| No active sensors | No sensor is marked active |
| Sensor host health not reported | A sensor sends heartbeats but no host health for more than 60 min (shipper predates #32, or ingest rejects `sensor_status`) |
| Sensor spool filling up | Local spool >= 70% of its cap (same threshold as the shipper's journal warning) |
| OpenCanary restarted | OpenCanary logged a start in the last 60 min (resolves on its own; expected after a patch window or reboot) |
| Decoy service down | An expected TCP port has no listener, or an OpenCanary module failed at the last start |

The last four come from the shipper's host health report (#32), sent with
every signed batch and heartbeat and stored in operator-only `sensors`
columns. Spool usage is the shipper's own ratio. OpenCanary starts come from
its own `Canary running!!!` log line (logtype 1001), and "Failed to ..." lines
before it count as failed modules. Listeners are read from `/proc/net/tcp` and
`/proc/net/tcp6`, which need no extra privilege; the expected ports are
`SHIPPER_EXPECTED_LISTEN_PORTS` (default `21,22,23,80,3306,6379`, add `443`
when the HTTPS collector is enabled, empty disables the check). Spool and
listener alerts are judged only on a report less than 60 min old from a
sensor with a fresh heartbeat: a silent sensor is "Sensor heartbeat missing"
instead. A spool that fills while ingest is unreachable is reported with the
first batch that gets through.

Rollout order for a change to the host health report: migration, then the
`ingest` function, then the `ops-alerts` function, then the shipper. A shipper
that sends `host_health` to an older ingest gets a 400, resends the batch
without `sensor_status`, and pauses status reporting for one hour, so events
are never lost.

The "Operator alerts (Slack)" GitHub workflow is a **watchdog only** (hourly
schedule and manual runs): it posts "Alert runner not running" when the Edge
Function has not completed a run for 60 minutes (each successful run records
`runner_heartbeat:edge` in `ops_alert_state`). It never evaluates or posts the
health alerts, so the two runners cannot duplicate a transition. Edge runs
themselves take a single-runner lease (`ops_alerts_lease`, 120 s, expires on
its own): when a scheduled run and an on-demand dispatch overlap, the later
one skips. This holds while a run finishes within its 120 s lease (requests
time out after 20 s each, so a run normally ends within about 80 s). A manual
**Run workflow** with **send_test** also posts a Slack test message (verifies
the repository secret). For an on-demand health check, run
`select public.ops_alerts_dispatch();`. GitHub Actions
schedules run hours late on this repository (the "hourly" CVE matching ran
every 6 to 11 hours), which is why GitHub is not the primary runner and the
watchdog is best effort.

Setup (once, operator approval):
1. Apply migrations `20261128000001_ops_alert_state.sql` and
   `20261128000003_ops_alerts_cron.sql` (the second enables pg_net and
   schedules the job; it does nothing until step 3 is done).
2. Deploy the function: `supabase functions deploy ops-alerts --remote=<ref>`
   (`verify_jwt = false` in `supabase/config.toml`; it authenticates the
   shared Bearer secret instead and refuses every call while that is unset).
3. Run `supabase/scripts/setup_ops_alerts.sh` on the operator machine. It
   prompts for the Slack webhook URL without echo (or `--keep-slack` to keep
   the current one), generates a new cron secret, and sets the function
   secrets `SLACK_WEBHOOK_URL` and `OPS_ALERTS_CRON_SECRET` plus the Vault
   secrets `ops_alerts_cron_secret` and `ops_alerts_function_url`. Nothing is
   printed or passed on a command line. Never paste the webhook URL into a
   command line, chat, or file; if it leaks, delete it in Slack, create a new
   one, and re-run the script. Rotation of the cron secret is the same script.
4. Verify through the Edge runner (pg_net is asynchronous, so match the
   response to the request id): `select public.ops_alerts_dispatch(true);`
   returns a request id and posts a Slack test message using the function's
   own `SLACK_WEBHOOK_URL`; a few seconds later
   `select status_code from net._http_response where id = <that id>;` shows
   `200`, and the Slack channel shows the test message. Separately, run the
   GitHub workflow with `send_test` to verify the repository secret.
5. GitHub: keep the repository secret `SLACK_WEBHOOK_URL` for the watchdog.
   Optional: the function secret `OPS_DB_QUOTA_MB` after a plan change.

Failure signals: a failed function run returns 500 and is logged in the Edge
Function logs (message only); pg_net keeps the status in
`net._http_response`. The GitHub backup fails (and GitHub emails the workflow's
owner, if Actions email notifications are on) when it cannot run. Alert state
is saved only after Slack accepted the message, so a failed post is retried on
the next run **while the condition lasts**. Logs print counts only.
Spool usage and OpenCanary restarts are not covered yet (#32 follow-up).

### Scheduled observation jobs (pg_cron)

pg_cron also runs candidate CVE matching (`cve-matching`, hourly at :25) and
the KEV/EPSS sync (`threat-intel`, daily 08:15 UTC) through the
`observation-jobs` Edge Function, with the same Vault secrets and shared
Bearer secret as ops-alerts (no extra setup after `setup_ops_alerts.sh`).
Setup: apply migration `20261128000004_observation_jobs_cron.sql` (creates
`observation_jobs_dispatch()` and the two pg_cron jobs; without it nothing is
scheduled), then deploy with
`supabase functions deploy observation-jobs --remote=<ref>`. Each request has a
90 s work budget (the dispatcher waits 120 s; the gateway allows 150 s): NVD
lookups that would start later are deferred to the next run (`nvdDeferred`),
and feed retries stop early. CVE matching reads the newest 500 eligible events
of the last 48 hours (a recent sample; `capped` = 1 when the limit was reached)
and writes in bulk batches of 200; NVD lookups cover every stored catalog CVE
still lacking NVD data, so a deferred lookup is retried even after its event
leaves the sample. The KEV/EPSS sync writes KEV first, then EPSS batch by batch
(the start batch rotates daily); if EPSS cannot finish, the run fails with the
completed count and the next day continues from a different batch. Run a
job on demand with `select public.observation_jobs_dispatch('cve-matching');`
(or `'threat-intel'`) and read `net._http_response` by the returned id; the
response body has counts only. The GitHub workflows of the same names remain as
manual fallbacks (idempotent).

`geoip-refresh` (daily 08:45 UTC, #113, ADR-029) checks whether a newer DB-IP
Lite month exists. Only then does it download the country and ASN databases,
validate them, store the `.mmdb.gz` files in the private `geoip` bucket, and
add a `geoip_releases` row (newest 3 kept). `status` in the response is
`up_to_date`, `stored`, or `not_published`. A failed download or validation
publishes nothing (the row is written only after both files are stored), and
the next day retries. A failure after that point (for example while pruning
old releases) still returns `run_failed`, but the new release may already be
published: check `geoip_releases` and the bucket before assuming nothing
changed. A failed prune is retried by the next run. Ingest then offers the release to the shipper through
10-minute signed URLs, and `sensors.geoip_version` shows what the shipper
loaded. Setup: apply `20261129000001_source_enrichment.sql` (bucket, table,
schedule), deploy `ingest` and `observation-jobs`, then run
`select public.observation_jobs_dispatch('geoip-refresh');` once so a release
exists before the shipper update. Rollout order: migration, `ingest`,
`observation-jobs` (first release), then the shipper. An older ingest rejects
the new event and status fields, so never update the shipper first.

On the sensor (`SHIPPER_GEOIP_DIR`, default `/var/lib/attackarium/geoip`;
empty disables enrichment) the shipper keeps `country-YYYY-MM.mmdb`,
`asn-YYYY-MM.mmdb`, and `manifest.json` (about 18 MB). Each release has its
own files, and the manifest, replaced
atomically after both are written, selects the active pair. A failed install
therefore leaves the previous release loadable. A damaged or mismatching pair
loads nothing and reports no version, and ingest offers the release again.
After a shipper update, check:

- `shipper-metrics.json`: `geoip_version` is the newest release, and
  `geoip_update_failures` / `geoip_offers_rejected` stay at 0. `events_enriched`
  grows with traffic. `enrichment_stripped` > 0 means an ingest rejected the
  labels, so check the ingest version.
- `sensors.geoip_version` in Supabase matches the shipper's version.
- New `attack_events` rows have `enrichment_source = 'dbip-lite'` when at
  least one database has a usable record for the source (a global address can
  be missing from both; private and documentation ranges always stay NULL).
  Look at the share of labeled rows over a few hours rather than one event.

A failed download or check keeps the current database, logs only "geoip update
failed" (never the signed URL), and backs off for an hour.

Roll back: set `SHIPPER_GEOIP_DIR=` (empty) in `/etc/attackarium/shipper.env`
and restart `attackarium-shipper`. That disables enrichment, the version report,
and update offers, so new events are sent without labels. Deleting the
directory alone is not a rollback, because the shipper would report no version
and download the release again. Events already in the spool keep their labels
and are still delivered (the observation is valid). If no further labels may be
stored, clear them in Supabase after the spool drains, for example
`update public.attack_events set src_country = null, src_asn = null,
src_as_org = null, src_network_type = null, network_type_version = null,
enrichment_source = null, enrichment_db_version = null where sensor_id =
'<rolled-back sensor id>' and received_at >= '<rollback time>';`. Keep the
sensor filter: other sensors may still be labeling correctly. Delete `/var/lib/attackarium/geoip` afterwards if wanted.

Public source context (#113 A5): the full maintenance run, which the
15-minute schedule makes on its first run after each UTC hour (same-cutoff
runs skip it), rebuilds `source_context_daily_counts` (private, long-term) and
`source_context_window_counts` (last 1, 7, and 30 complete UTC days) from the
labels. The dashboard reads `public_source_context`, which names a country,
ASN, or network type only when at least 3 distinct sources share it and merges
the rest into `other`. Rollout order: migration
`20261130000001_public_source_context.sql` (it backfills both tables), then the
web deploy (an older view-less database shows the empty state instead of an
error). Check after the migration (operator, read-only):
`select window_days, dimension, count(*), sum(unique_source_count) from
public.source_context_window_counts group by 1, 2 order by 1, 2;` and, as
`anon`, that `select * from public.public_source_context where dimension_key
not in ('other', 'total') and unique_source_count < 3;` returns no rows
(`other` may validly be below 3; `total` counts every source). A labeled event
appears in the windows only after its UTC day is complete and past 01:00 UTC.
After the label rollback above, the windows are rebuilt from the private
per-day source set (`source_context_daily_sources`), which maintenance
refreshes only for the trailing rollup window (8 days by default). To drop the
cleared labels from every window, refresh the source set from the first
affected day, as the operator (service role):
`select public.refresh_source_context_daily_sources('<first affected UTC
day>', now());`, then rebuild everything at once with
`select public.run_observation_maintenance(now(), <retention days>);` (the
scheduled job's event retention, `30` unless it was raised, since the call also
prunes) so the 1-, 7-, and
30-day windows drop them immediately. Without that call, the scheduled job
rebuilds the windows only on its next full run (the first run after the next
UTC hour), so the cleared labels stay public until then. The refresh never rewrites
`source_context_daily_counts`: rows older than the rollup window are frozen
and need an explicit delete for the affected days.

### Conditions to check

Check these five operational conditions regularly (no mandatory third-party
SIEM or Lambda required in MVP):

1. **Sensor heartbeat loss (> 15 min):** Automatically recorded as a coverage
   gap in `sensor_status_events` by `sync_sensor_coverage_gaps()` and surfaced
   as `stale` / `inactive` on `/sensors` and in `get_observation_summary`.
2. **Local spool > 70%:** Slack "Sensor spool filling up" (#32), plus
   `spool_alert: true` in shipper metrics and `journalctl -u attackarium-shipper`.
3. **Database quota > 70% (350 MB of 500 MB):** Verified via
   `pg_database_size(current_database())` and Supabase Dashboard → Database
   usage.
4. **Unexpected egress from sensor:** Guarded by both EC2 Security Group
   outbound rules and host `nftables` firewall; verify via VPC/host logs if
   anomalous billing or AWS abuse mail occurs.
5. **Sustained ingest 401 / 429 / schema rejections:** Review Supabase Edge
   Function (`ingest-events`) logs in Supabase Dashboard → Edge Functions →
   Logs and shipper retry metrics.

## Backup risk & deferral policy (ADR-023)

Independent offsite backups (such as AWS S3 exports or automated `pg_dump` to
external object storage) are **intentionally deferred in MVP** to keep monthly
cost near zero and avoid duplicating operational infrastructure before the
30-day value evaluation completes.

- **Accepted risk:** Supabase Free does not include Point-in-Time Recovery
  (PITR) or guaranteed daily backups. A catastrophic Supabase project failure
  or accidental destructive query could cause permanent loss of historical
  aggregates and sanitized events.
- **Mitigation during MVP:** All schema changes are checked into Git under
  `supabase/migrations`, `admin_audit_logs` is append-only, and destructive DB
  operations require explicit operator approval.
- **Future adoption criteria:** Enable scheduled offsite backups (e.g.,
  encrypted `pg_dump` of aggregate tables or Supabase Pro PITR) if any of the
  following occur:
  1. The 30-day MVP evaluation (`#34`) succeeds and Sweeetpot transitions to
     long-term public service.
  2. Historical aggregates represent > 90 days of irreplaceable longitudinal
     trend data or > 100 MB of unique observations.

## Remote MCP OAuth 2.1 & Operator Admin setup (Phase 2)

1. **Supabase Auth providers:** Enable GitHub (and optionally Google) OAuth
   providers and add `<SITE_URL>/auth/callback` to Redirect URLs.
2. **Supabase Auth OAuth 2.1 Server:** Enable the OAuth 2.1 Server
   (Authorization Code + PKCE) with:
   - Authorization Path: `/oauth/consent`
   - Allow Dynamic OAuth Apps (DCR): ON (for MCP clients such as Cursor/Claude)
   - Asymmetric JWT signing keys (`ES256` / `RS256`, verified via JWKS)
   - Minimal standard OIDC scope `openid` (Supabase OAuth 2.1 Server does not
     support custom scopes; read-only access is enforced server-side across the
     3 read-only tools).
3. **Vercel Environment Variables (Production only for secrets):**
   - `NEXT_PUBLIC_SITE_URL` (Config)
   - `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY` (Config)
   - `SUPABASE_AUTH_ISSUER` (`https://<project-ref>.supabase.co/auth/v1`)
   - `SUPABASE_SERVICE_ROLE_KEY` (Secret, server-only — never in `NEXT_PUBLIC_*`)
   - `ADMIN_ALLOWED_USER_IDS` (Secret, comma-separated operator Supabase Auth UUIDs)
   - Optional: `MCP_REQUIRED_TERMS_VERSION`, `MCP_RATE_LIMIT_PER_MINUTE`
4. **Entitlements & Operator MFA (`aal2`):**
   - Signing in does not grant MCP access. Grant or revoke
     `user_mcp_entitlements.mcp_enabled` (and `is_suspended`) via `/admin` or
     explicit operator SQL.
   - Operators access `/admin` (linked privately inside `/mcp` for allowlisted
     operators only), complete TOTP MFA enrollment/verification on `/admin/mfa`
     to reach `aal2`, and review aggregate MCP usage on `/admin/mcp-usage`.

## Pre-public verification & drills record

| Verification / Drill | Status | Evidence / Notes |
|---|---|---|
| PostgreSQL RLS & default-deny (`anon`/`authenticated`) | Verified | `supabase/tests/rls_test.sql` tested on CI Postgres 16; private tables, `user_mcp_entitlements`, `mcp_usage_buckets`, `mcp_rate_limit_windows`, `admin_audit_logs` verified |
| Secret & PII hygiene | Verified | No `service_role` in `NEXT_PUBLIC_*` or Git; no raw IPs, credentials, payloads, or MCP prompts/tokens stored or logged |
| Log redaction & hostile-input safety | Verified | Sensor/ingest unit tests + `apps/web` unit tests (38/38 passing) covering control-char stripping, URL sanitization, and CSP `form-action 'self'` |
| Ingest outage recovery (local SQLite spool) | Verified | Shipper unit tests cover bounded SQLite spooling, 70% cap warning, backoff, and idempotent replay via `ingest_receipts` |
| Remote MCP OAuth 2.1 + 5-gate authz E2E | Verified | Live Cursor OAuth 2.1 + PKCE consent flow on `https://attackarium.vercel.app/api/mcp` (now `https://sweeetpot.vercel.app/api/mcp`) and live `get_observation_summary` execution verified |
| Operator Admin Console + MFA (`aal2`) | Verified | Live TOTP enrollment on `/admin/mfa`, `aal2` access to `/admin` and `/admin/mcp-usage`, and `401`/`403` denial for unauthenticated/non-allowlisted callers |
| Sensor OS patch window (ADR-026) | Verified 2026-11-25 | First production window: 59 s, Security Group egress open about 2 minutes, no reboot, `verify_egress.sh` passed afterwards |
| Automatic OS security updates (ADR-027) | Verified 2026-11-26 | Rolled out per this runbook. A manual `apt-daily-upgrade` start was skipped (already ran within 24 h) and correctly not recorded; a first manual run hit a transient mirror `404` and was correctly not recorded; the retry installed 13 security updates and recorded `2026-11-26T08:42:02Z`, which reached `/admin`. `verify_egress.sh` passed, and the weekly check passed on a manual run. Pending: confirm that killing a patch-window wrapper keeps `run.lock` held by the unit, during the next approved window (PR #99 review) |
| Live EC2 sensor emergency stop drill | Verified 2026-11-27 | Operator-approved drill of steps 1, 2, and 5. Removed the six inbound decoy rules (EICE management rule kept) at 05:07:50 UTC and stopped the instance at 05:08:22 (EBS volume and Elastic IP kept). `/sensors` showed "Stale heartbeat" and an ongoing "Sensor offline (gap)" from the last heartbeat (05:07:05), not "0 events". The Slack alert fired on a manual run at 05:30 (23 min without heartbeat). Started at 05:31; all four services came back on boot with the updated venv and `TasksMax`; `verify_egress.sh` passed; the decoy rules were restored with a reviewed Terraform plan (6 to add) at 05:35 and a follow-up plan showed no drift. Slack posted RESOLVED at 05:36, and the coverage gap closed at 05:41:44 (about 35 min). Steps 3 and 4 (secret rotation, evidence review) were not needed for a drill. Found: GitHub Actions schedules run hours late, so scheduled Slack alerts are not timely (see the Slack alerts section) |

## What this runbook does not add

- A second AWS account, a dedicated abuse product, or a status page.
- Automatic shutdown, AWS Lambda, or an extra monitoring service.
- Mandatory S3 export of logs or disk images in MVP.
