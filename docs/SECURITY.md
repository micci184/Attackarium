# Security and operations

## Threat model

The sensor is deliberately exposed to hostile traffic. Treat all inbound bytes as untrusted,
including JSON, URLs, headers, SQL strings, protocol banners, HTTP bodies, and apparent credentials.
Assume attackers may attempt remote code execution against the decoy itself, denial of service,
outbound pivoting, secret theft, and log-poisoning/prompt injection.

The shipper also parses one third-party file type: the DB-IP Lite databases
used for source labels (#113, ADR-029). They arrive only from the ingest host
through short-lived signed URLs (redirects refused), must match the announced
size and two SHA-256 values from ingest, and pass structural and known-lookup
checks before use. The reader is dependency-free and bounds-checked, and the
file is data only (nothing in it is executed or fetched). An attacker controls
only which address is looked up, never the file.

## Hard deployment gates

1. **Provider policy & AWS EC2 host (formally selected):** Sensor hosting uses **AWS EC2**
   (Lightsail evaluation is closed) running OpenCanary + dedicated HTTP/HTTPS collector on one
   isolated VM in **US East (N. Virginia), `us-east-1`** (ADR-018, ADR-019): `t3a.small`,
   standard CPU credits, Ubuntu Server LTS, encrypted gp3 20 GiB, one public IPv4, on the
   existing AWS account. Tag resources so Attackarium spend can be separated. One AWS Budget
   emails at 50/80/100% of the **40 USD** monthly target. **AWS Budgets does not stop the
   instance or enforce the cap.** Abuse mail goes to the existing AWS account contact.
   Emergency action is the manual procedure in `docs/RUNBOOK.md` (stop, do not terminate).
   Obtain explicit owner approval before provisioning or exposing resources.
2. **Layered Egress Isolation:** Enforce strict outbound (egress) allowlisting at **both**
   AWS EC2 Security Group / NACL and host OS firewall (`nftables`/`iptables`) layers; verify
   egress blocking with automated tests before public exposure.
3. **Management:** dedicated non-decoy management path/port, key-based SSH only, no password login,
   reachable only through the EC2 Instance Connect Endpoint (IAM-authenticated, CloudTrail-logged,
   no public admin port, no instance IAM role; ADR-025), and an emergency teardown procedure that
   cannot be publicly abused.
4. **Privilege:** run decoys and collectors as unprivileged accounts with only necessary bind-port
   capabilities (`CAP_NET_BIND_SERVICE`); isolate processes, limit filesystem/memory/tasks, and
   do **not** attach IAM roles or mount AWS credentials on the sensor host.
5. **Network isolation:** no private VPC peering/connections to production workloads, home networks,
   or protected services. Block/restrict access to cloud metadata endpoints (`IMDSv2` hop limit / firewall).
6. **Payload handling:** hard limits on headers, path, body size, concurrent connections, request
   timeout, and local spool; never execute, redirect, or dynamically fetch attacker input.
7. **Ingest:** signed HTTPS batches, unique event IDs, streaming body size cap, timestamp/nonce
   anti-replay, atomic per-sensor rate limits, uniform anti-enumeration auth errors, strict schema
   validation, and maximum batch size. Rotate each sensor key independently.
8. **Public data & honest coverage:** database default-deny RLS (`anon` and `authenticated` denied
   on all base tables); only `security_barrier = true` sanitized projections are exposed. Never
   persist plaintext `src_ip` or raw HTTP bodies, redact credentials/Authorization/Cookie/Referer
   query secrets, and distinguish **zero observed events** from **collection outages**.
9. **LLM safety:** summaries only from sanitized aggregates and redacted evidence; attack payloads
   are prompt-injection vectors, not authoritative instructions. Never permit LLM-driven commands,
   network calls, unsupported exploit assertions, or automated X posting.
10. **OS patching:** security updates are automatic (ADR-027). The sensor may reach only the
    Canonical-owned Ubuntu archive ranges (`os_update_egress_cidrs`: `91.189.88.0/21`,
    `185.125.188.0/22`, AS41231) on TCP/80, in both the Security Group and host `nftables`;
    apt verifies signed `InRelease` files. `unattended-upgrades` installs security updates daily
    and reboots at 04:00 UTC when required. Each verified run is reported to the operator-only
    `/admin`, and a weekly GitHub Actions check fails (email) when an active sensor is not
    current. The manual patch window (ADR-026, `scripts/patch_sensor.sh`) remains for urgent
    fixes, rollbacks, and mirror changes. Enabling new Internet-facing parsers (for example TLS on
    443, #93) requires a verified current sensor first. The OpenCanary venv (Twisted, pyasn1, ...)
    is outside OS updates: `sensors/opencanary/requirements.txt` pins it with hashes, CI audits it
    on every PR and weekly, and the host is updated offline over EICE (`docs/RUNBOOK.md`).
11. **Incident response:** abuse contact, AWS Budgets/cost alerts, sensor shutdown runbook, and
    log/secret rotation plan; never run real malware or attacker commands on the sensor.
12. **Remote MCP auth & authz (Vercel Functions + `mcp-handler` + Supabase Auth OAuth 2.1):**
    - Use OAuth 2.1 Authorization Code + PKCE and publish RFC 9728 OAuth Protected Resource Metadata.
    - Verify JWT/access token signature (JWKS), issuer (`iss`), audience (`aud`), expiry (`exp`), and scopes.
    - Enforce all 5 gates server-side on every request: (1) Google/GitHub sign-in, (2) current Terms
      acceptance, (3) active account (`is_suspended = false`), (4) explicit MCP entitlement
      (`authenticated != entitled`), (5) OAuth client consent/scope.
    - Reflect account suspension or entitlement revocation immediately on the next MCP call via live
      server-side DB verification (never rely on stale client or JWT state alone).
    - Keep MCP strictly **read-only**, initially limited to 3 tools (`get_attack_trends`,
      `get_attack_patterns`, `get_observation_summary`), with per-user rate limits. Never expose raw
      logs, secrets, DB writes, admin tools, or a general-purpose public REST API.
    - Never log user prompts/questions or auth tokens; store aggregated usage metrics only.
13. **Operator-only Admin Console & APIs:**
    - Default-deny for all non-operator users; never rely on a DB `is_admin` flag alone or
      frontend-only hiding.
    - Require server-side operator user ID allowlist (`ADMIN_ALLOWED_USER_IDS`), mandatory MFA (`aal2`),
      server-side authorization on every admin API route, and append-only audit logs.
    - MCP Usage analytics are strictly admin-only; never expose usage count dashboards to general users.
    - Optional additional edge protection (e.g., Cloudflare Access) may be layered in front of admin routes.
14. **Data minimization & anti-tampering:**
    - Do not collect custom profile PII (name/address/phone) or copy Supabase Auth user tables.
    - Do not store raw source IPs, raw HTTP payloads, passwords, or `Authorization`/`Cookie`
      values in Supabase. Keep `src_ip_hash` as a non-public keyed HMAC (ADR-022).
    - Delete EC2 raw logs within 24 hours. Keep sanitized events at least 30 days and
      daily aggregates at least 1 year (ADR-023).
    - Combine leak prevention (RLS, `security_barrier` views, redaction, minimal storage) with
      anti-tampering (atomic write paths, HMAC/OAuth verification, append-only audit logs).

## Public surfaces as a sensor-identification oracle (#88)

The sensor IP is not secret (every scanner that reaches it knows it); the asset
is the **link between an IP and Attackarium**. Anyone could send a unique marker
to a suspected IP and look for it here. Controls live in the `security_barrier`
public views (migration `20261128000005`), so the dashboard, Remote MCP, and any
direct `anon` REST read get the same data:

| Oracle | Control (operator decisions 2026-11-28) |
| --- | --- |
| Unique HTTP path, "new pattern" promotion, content injection | A path is public only after **k = 3 distinct sources** sent it (rolling 30 days; eligibility never revoked once crossed). Otherwise the path is NULL ("(uncommon path)"). A pattern's public first-seen is when it crossed k |
| Precomputable `http-*` fingerprints | Never public; only fixed OpenCanary `oc-<logtype>` fingerprints |
| Second-precision timing | Public event, detection, and match times are truncated to the UTC hour (the dashboard shows them as hour ranges, e.g. `19:00–20:00 UTC`, so they are not read as exact times); `last_event_at` / `last_error_at` are not published; heartbeat floored to 5 minutes; outage intervals widened to 15 minutes (still distinguishes "0 events" from a gap) |
| Watching the current hour fill up | Events, detections, matches, and hourly buckets are published about one hour after their hour closes; pattern rows (counts, first/last seen) and path source counts are built only from observations that are already publishable |
| Flooding a marker into top lists | Top paths are ranked by distinct sources, then events |
| Per-event country / ASN / AS organization / network type | Not published per event (tracking risk); stored privately since ADR-029. Public only through `public_source_context` (#113 Phase A5): distinct sources over the last 1, 7, or 30 **complete UTC days** (a day counts once its last hour is past the one-hour delay), a key named only with **k = 3 distinct sources**, smaller keys merged into `other`, ranked by sources. Never by address or hash. Per-source country and network type (not ASN) are public on source profiles since ADR-030. Remote MCP (`get_attack_trends`, `get_observation_summary`) reuses the same view model and k, with the DB-IP attribution |

**Operator source profiles (#113 Phase A2).** The unrestricted per-source
history is reachable only through the Admin Console (`/admin/sources`:
allowlist, aal2, server-side checks) and two `service_role`-only database
functions; a restricted version is public since ADR-030 (below). Sources are
shown by a 16-hex source ID (a prefix of the keyed hash), never by address or
full hash, and every list or profile view is audited before data is read (no
audit entry, no data). Source IDs appear in console URLs and audit entries; on
their own they reveal nothing, and confirming a guessed address needs
`IP_HASH_SALT`, which is not on Vercel. The console shows the unrestricted
profile (exact times, every redacted path, ASN, AS organization).

**Public source profiles (ADR-030).** `/sources` and `/sources/<source ID>`
publish per-source behavior through `public_sources` and
`public_source_profiles` with the controls above (one-hour delay, hour-precision
times, k-eligible paths only, country and network type only). The operator
accepted the remaining risk (2026-12-02): with one sensor, a sender that probes
a suspected address can find its own source by its port set, hour, and event
types, which confirms the sensor; per-source histories let anyone follow one
sender for 30 days; and if `IP_HASH_SALT` leaked, every published source ID
could be tested against IPv4 addresses. No address, full hash, payload,
credential, or per-sensor detail is published, and Remote MCP does not expose
source profiles. `public_source_behavior_summary` only counts those same sources
per bucket, so it adds no new exposure.

**Accepted residual risks:** an actor with at least k source IPs (cloud VMs,
proxies, botnets) can still plant a path slowly; a large distinctive burst can
show in daily aggregates (volume spike); a rare fixed-vocabulary signal (for
example a single candidate-CVE rule hit) can still appear within its hour after
the delay; a source that joins a country or ASN already shown in
`public_source_context` raises its count by one on the next day (day
precision, and only for a known source address); OpenCanary banner
fingerprinting is out of scope. Recovery when a
link is suspected: rotate the sensor's Elastic IP (`docs/RUNBOOK.md`, operator
approval). Changing k needs a migration (`rollup_public_pattern_eligibility`
argument in `run_observation_maintenance`).

## Operational monitoring

| Signal | Alert condition (proposed) | Response |
| --- | --- | --- |
| Sensor heartbeat | No heartbeat after 15 minutes | Check EC2 host; mark sensor `stale`/`offline` and show coverage gap |
| Spool utilization | > 70% of local cap | Investigate ingest errors / throttle capture |
| DB disk/quotas | > 70% of intended budget | Tighten configurable detailed-event retention, export, or upgrade |
| AWS monthly spend | AWS Budgets threshold (e.g., 50% / 80% / 100%) | Review traffic/egress; shut down EC2 sensor if cap approached |
| Abnormal egress | Any outbound connection outside allowlist | Block, inspect, rotate sensor credentials |
| Ingest rejects | Sustained 401/413/429/400 failures | Investigate key abuse, gateway throttling, or format regression |
| OS patch freshness | No verified update in 3 days (Due) or 7 days (Overdue); the weekly `sensor-patch-freshness-weekly` workflow fails | Check the sensor's `unattended-upgrades` log and egress (`docs/RUNBOOK.md`); patch manually with `scripts/patch_sensor.sh` if needed |
| HTTP body sampling | Max size crossed or concurrency shed (503) | Truncate/shed cleanly; never unbounded buffer |
| HTTP collector overload (#95) | Connections refused at capacity (`rejected_overload`) | Shipper reports the window; ingest records a closed `degraded` coverage interval (public coverage shows it instead of "0 events"). Slow clients are cut at the 10 s per-connection deadline, and a source may hold at most 8 concurrent decoy connections (host `nftables` `ct count`) |

## Publication ethics

- Do not reveal passwords, session tokens, plaintext source IPs, user identifiers, or raw attack payloads.
- Label origin by approximate region/ASN cautiously; IP-derived country can be inaccurate.
- Clearly state that Attackarium measures **unsolicited attempts observed on operator-managed sensors**,
  not confirmed exploitation or global Internet attack volume.
- Do not automatically name or accuse source IP owners as attackers.
- Explicitly separate zero-observation periods from sensor outages/collection gaps.

## Primary references

- [AWS penetration testing policy](https://aws.amazon.com/security/penetration-testing/)
- [Amazon EC2 security groups](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html)
- [Supabase quotas](https://supabase.com/docs/guides/platform/billing-on-supabase)
- [Supabase production checklist](https://supabase.com/docs/guides/deployment/going-into-prod)
- [Supabase Auth OAuth 2.1 for MCP](https://supabase.com/docs/guides/auth/oauth-server/mcp-authentication)
- [Vercel MCP servers (`mcp-handler`)](https://vercel.com/docs/mcp/deploy-mcp-servers-to-vercel)
