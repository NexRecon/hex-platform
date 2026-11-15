# Team Deployment (Phase 2) — Design

> **Status: design only**, for milestone `v0.5-team-ready`. Nothing here is built
> yet, and nothing here changes the running lab. Written on 2026-09-21 against the
> lab on `master` (`2ebbd42`). Facts marked *checked* were verified that day
> (dates are UTC).

## Summary

The team deployment keeps the pipeline the lab already has: collectors → object
store → NiFi → Elasticsearch/MongoDB → MISP → OpenCTI, watched by the alerter and
Wazuh. What changes is where it runs and who can reach it. It moves off one laptop
onto servers the team reaches through a VPN, with these properties:

- people log in once, with MFA, on personal accounts that carry roles;
- every connection that crosses a machine is encrypted;
- collectors reach the internet only through an allowlisting proxy, and can only
  write what they collect;
- logs from every part end up in one place;
- deployments come from CI;
- secrets stop living in a plaintext file.

Four findings from the lab shape the design more than that list does:

1. **Four components are out of support** (*checked*). NiFi 1.x support ended on
   2024-12-08. On Elasticsearch/Kibana 8.x, only 8.19 still gets fixes. RabbitMQ 3.13
   support ended on 2024-09-17. MinIO's project was archived on 2026-04-25, and its
   images were removed from Docker Hub on 2026-09-11. A server a team depends on
   cannot start on these, so upgrades come first ([§11](#11-upgrades-first)).
2. **Every service logs in to every store it touches as that store's admin.** NiFi,
   OpenCTI and the alerter use `elastic`, the superuser. The collectors, NiFi,
   OpenCTI and the alerter use MinIO's root key. The collectors, NiFi, the alerter
   and `misp-publisher` use MongoDB's root user. The worker and the connector use the
   OpenCTI admin token, and the publisher and the connector use the MISP admin key.
   So one leaked collector credential opens every data store today
   ([§5](#5-roles-and-service-accounts)).
3. **Collectors write straight into MongoDB.** Run reports, collector state and the
   batch registry go there, as root. A collector on another machine would need a
   password that opens the whole database. The gateway has to stop doing this before
   any collector moves ([§7](#7-real-data-collectors-egress-the-gate)).
4. **The repository has no remote.** Its only copies are on this laptop, and in
   `backups/` on the same disk ([§10](#10-code-ci-and-deployment)).

## 1. Decisions for the owner

These are not engineering choices. The design needs an answer to each one, and the
rest of this document assumes the recommendation.

| # | Decision | Recommendation | Holds up |
|---|---|---|---|
| D1 | Collect real data at all, i.e. leave Phase 1. This needs a legal review of each source: its terms of use, the personal data it carries, and the law where the servers and the team are | Yes. Start with published threat feeds only ([§7.5](#75-first-sources)). Forums, pastes, Telegram and `.onion` each get their own review later | §7 |
| D2 | Where it runs, and how much downtime is acceptable | Three machines: platform 48 GB, monitoring 16 GB, collector 2–4 GB ([§2](#2-topology-and-sizing)). No high availability. Service back within 4 hours, and at most one day of data lost ([§9](#9-backups-restore-availability)) | everything |
| D3 | How the team reaches it | WireGuard. Only the VPN port faces the internet | §3 |
| D4 | Identity provider | Keycloak, self-hosted | §4 |
| D5 | What replaces MinIO | SeaweedFS, if the end-to-end suite passes against it. If it does not, the `pgsty/minio` fork as a bridge | §7, §11 |
| D6 | Where the code lives and CI runs | A private GitHub repository with Actions, and a runner inside the VPN for deploy jobs. Forgejo, self-hosted, if the code must stay on your own servers | §10 |
| D7 | Kibana logins | Stay on the free Basic licence: SSO with MFA in front of Kibana, then a personal Kibana account ([§4](#4-identity-one-login-mfa-personal-accounts)). A Platinum licence removes the second login. So does OpenSearch, but that means migrating the search store | §4 |
| D8 | Rules for real data: default TLP, how long each kind of data is kept, and what personal data may be stored | Default TLP:AMBER. Keep raw batches 90 days, and observables and alerts 1 year. From personal channels, keep the indicators and a link, not the message text | §7 |
| D9 | Tor / `.onion` | Stays off. If it is ever needed, it runs on its own isolated machine, never on the platform | §7 |

**Owner's answer, 2026-09-28: D1–D9 are accepted as recommended.** Two of them
do not switch anything on by themselves:

- **D1** is a yes to the direction only. No real source is collected until the
  legal review of that source is done (step 8 of [§12](#12-order-of-work)).
- **D5** stays conditional: SeaweedFS replaces MinIO only when the end-to-end suite
  passes against it. *That condition was met on 2026-09-29* (see §11): the servers
  use SeaweedFS. The lab itself stays on MinIO until its data is moved over, and
  `OBJECT_STORE_PROVIDER=minio` in `.env.example` is only a marker; no code reads it yet.

## 2. Topology and sizing

```mermaid
flowchart LR
  subgraph T[Analysts]
    U[browser + WireGuard client]
  end
  subgraph C[ti-core - the platform]
    RP[Caddy: TLS, routing] --> KC[Keycloak]
    RP --> OP[oauth2-proxy] --> KB[Kibana]
    RP --> OCTI[OpenCTI]
    RP --> MISP[MISP]
    RP --> NIFI[NiFi]
    S3[(object store)] --> NIFI
    NIFI --> ES[(Elasticsearch)]
    NIFI --> MGO[(MongoDB)]
    MGO --> PUB[misp-publisher] --> MISP --> OCTI
    ES --> ALR[alerter]
  end
  subgraph W[ti-watch - monitoring]
    WZ[Wazuh manager, indexer, dashboard]
  end
  subgraph K[ti-collect - collection]
    COL[collectors] --> EG[egress proxy: allowlist]
  end
  U -- WireGuard --> RP
  U -- WireGuard --> WZ
  EG --> NET((allowlisted sources))
  COL -- WireGuard, S3 write only --> S3
  C -. Wazuh agent .-> WZ
  K -. Wazuh agent .-> WZ
```

Why three machines:

- **ti-watch is separate** because a watcher that falls over with what it watches
  reports nothing. In the lab, Wazuh sharing the platform's memory is what killed
  NiFi, OpenCTI and three other containers on 2026-09-20 (exit 137).
- **ti-collect is separate** because it is the only machine that talks to the
  internet, and what it fetches is untrusted. If it is compromised, the attacker
  holds one write-only key per collector and nothing else.

The sizes below start from the lab's own memory limits (summed from the compose
files, *checked*) and scale them for real data. Treat them as starting points, and
measure again after a month of real data.

| Machine | Service | Lab limit | Team | Why the change |
|---|---|---|---|---|
| ti-core (8 vCPU, 48 GB, 1 TB NVMe) | Elasticsearch | 2 GB | 8 GB (4 GB heap) | it holds the pipeline's indices **and** OpenCTI's |
| | Kibana | 1.5 GB | 1.5 GB | |
| | NiFi | 2 GB | 4 GB | real volumes |
| | MongoDB | 1 GB | 2 GB | |
| | object store | 0.5 GB | 1 GB | |
| | Redis | 0.4 GB | 0.5 GB | |
| | OpenCTI, worker, RabbitMQ, connector | 3.5 GB | 6 GB | a second worker |
| | MISP, its database and cache, publisher | 4.1 GB | 4.1 GB | |
| | alerter | 0.1 GB | 0.1 GB | |
| | Keycloak and its PostgreSQL, Caddy, oauth2-proxy | — | 2 GB | new |
| | **total** | | **≈ 29 GB** | the rest of the 48 GB is file cache for Elasticsearch |
| ti-watch (4 vCPU, 16 GB, 500 GB) | Wazuh manager, indexer, dashboard | 4 GB | 8 GB (2 GB indexer heap) | logs from all three machines ([§8](#8-logs-and-monitoring-in-one-place)) |
| ti-collect (2 vCPU, 2–4 GB, 40 GB) | collectors, egress proxy, Wazuh agent | 0.5 GB | 1 GB | |

**Docker access is root access.** Membership of the `docker` group is equivalent to
root on the host, so only the engineers and the CI deploy user get it. Docker use is
audited with the CIS Docker Benchmark's auditd rules, and the audit log goes to
Wazuh. The lab shows why this matters: on 2026-09-21 its `tor` container was started
three times from outside the working session, and nobody could say by whom.

## 3. Access: VPN, reverse proxy, TLS

- **VPN.** Only WireGuard's UDP port faces the internet, and SSH is reachable through
  the VPN only. There is one WireGuard peer per person and device, so revoking a
  laptop revokes exactly that laptop.
- **One entry point.** Caddy listens on the VPN address only, with one name per tool
  (`kibana.`, `opencti.`, `misp.`, `nifi.`, `wazuh.`, `sso.` under a domain you own).
  The lab's loopback ports disappear, and Caddy is the only thing that publishes a
  port.
- **Certificates.** These names resolve only inside the VPN, so the usual ACME HTTP
  challenge cannot reach them. Recommended: a real domain with the ACME DNS
  challenge. That gives publicly trusted certificates and no browser warnings; the
  DNS provider's API token goes in the secrets store. Alternative: a private CA
  (Caddy's internal CA, or step-ca) whose root certificate every analyst installs.
- **Inside.** Every connection that leaves a machine uses TLS: collectors to the
  object store, Wazuh agents to the manager (already TLS), and analysts to Caddy.
  Between containers on one machine, traffic stays on internal Docker networks, as
  today. Elasticsearch's HTTP TLS (`xpack.security.http.ssl`, off in the lab) comes
  on when Elasticsearch gets a second node or a second host.
- NiFi, MISP and the Wazuh dashboard already serve HTTPS, and Caddy re-encrypts to
  them. Behind Caddy, NiFi also needs its public name in `nifi.web.proxy.host`.

## 4. Identity: one login, MFA, personal accounts

Keycloak runs one realm for the team, and MFA (TOTP or a security key) is required
for everyone. Membership of a Keycloak group is the role
([§5](#5-roles-and-service-accounts)), and each tool reads it from the login token.

| Tool | Single sign-on | How | Role taken from |
|---|---|---|---|
| OpenCTI | yes | OpenID Connect | token groups → OpenCTI groups |
| MISP | yes | MISP's OIDC plugin (the `OIDC_*` settings of misp-docker) | token roles → MISP roles (`OIDC_ROLES_MAPPING`); organisation from `OIDC_DEFAULT_ORG` |
| NiFi | yes | OpenID Connect, with the groups claim `nifi.security.user.oidc.claim.groups` (since 1.19) | claim groups → NiFi groups → policies |
| Wazuh dashboard | yes | OpenSearch security plugin, OpenID Connect | backend roles → role mapping |
| Kibana | **no**: on the Basic licence (*checked*: the lab runs `basic`), OIDC and SAML are paid features | Caddy and oauth2-proxy require a Keycloak login with MFA before Kibana loads. The person then logs in to Kibana with a personal Kibana account | Kibana roles, created by a script from Keycloak group membership |
| object store console | depends on D5 | | engineers only |

- **Built-in admin accounts are for break-glass only.** Nobody logs in as `elastic`,
  the MISP admin, the OpenCTI admin or NiFi's single user. Each gets a long random
  password in the secrets store, and using one raises an alert
  ([§8](#8-logs-and-monitoring-in-one-place)).
- **Leaving the team** takes three steps, and the runbook lists them: disable the
  Keycloak account, which closes every tool behind SSO at once; remove the Kibana
  account, which the same sync script does; delete the person's WireGuard peer.

## 5. Roles and service accounts

### People

There is one Keycloak group per role.

| Role | Who | Kibana | OpenCTI | MISP | NiFi | Wazuh |
|---|---|---|---|---|---|---|
| `analyst` | works the intelligence | read `ti-*` and the dashboards | read, create, edit | create events in the team's organisation; cannot publish | — | — |
| `lead` | decides what is trusted and shared | as analyst | also delete and manage reports | publish (the review step below) | view | — |
| `engineer` | runs the platform | admin | admin | organisation admin | view and operate; changes only through CI | read |
| `security` | watches the platform | read `ti-alerts` | — | — | — | admin |
| `auditor` | reviews | read | read | read | view | read |

**Publishing is the review step.** Today `misp-publisher` creates MISP events
unpublished, and the connector imports unpublished events as well
(`MISP_IMPORT_ONLY_PUBLISHED=false`). With real data, the connector imports
**published** events only, so nothing reaches OpenCTI until a lead has looked at a
source's daily event and published it. There is one event per source per day, so
this comes to a handful of decisions a day.

**Nobody gets write access to the NiFi canvas.** The flow is generated by
`nifi/build_flow.py`, and a deploy replaces any change made on the canvas. A flow
change is a pull request.

### Services

Each service gets its own account, with only what it uses.

| Service | Today | Team |
|---|---|---|
| collectors | MinIO root, MongoDB root | one object-store key per collector, write-only under its own prefixes ([§7.2](#72-one-key-per-collector)) |
| NiFi | MinIO root, ~~`elastic`~~ `nifi_writer` (since 2026-09-29), MongoDB root | object store: read `raw-data/raw/`, write `dead-letter/` and `normalized-data/`. Elasticsearch: write to `ti-observables*`. MongoDB: write `ingest_events` |
| alerter | ~~`elastic`~~ `ti_alerter` (since 2026-09-29), MinIO root, MongoDB root | Elasticsearch: read `ti-observables*` and `ti-indicators*`, create in `ti-alerts*`. Object store: read `dead-letter/`. MongoDB: read `ingest_events` and `collector_runs`, read/write `alerter_state` |
| misp-publisher | MongoDB root, MISP admin key | MongoDB: read `ingest_events`, read/write `publisher_state`. MISP: a user that can add events but not publish them |
| OpenCTI | `elastic`, MinIO root, the core's Redis | Elasticsearch: its own index prefix only; its own bucket and key; its own Redis user |
| worker, connector-misp | OpenCTI admin token; the connector also has the MISP admin key | their own OpenCTI accounts; the connector's MISP key is read-only |
| Wazuh | vendor demo passwords, written into `wazuh/single-node/docker-compose.yml` | generated passwords from the secrets store. Note: `.env.example`'s `WAZUH_INDEXER_PASSWORD` and `WAZUH_API_PASSWORD` are read by nothing today |

None of this needs a paid licence. Elasticsearch roles with index privileges are
part of Basic, MongoDB's community edition has collection-level custom roles, and
both object-store candidates in D5 support per-prefix policies.

## 6. Secrets

**Today.** Every password and key is in `.env`, in plain text, generated by
`install.ps1` and ignored by git. The Wazuh passwords are the vendor's demo values,
written into the compose file. Secrets also leak into places nobody looks:

- environment variables are visible to anyone who can run `docker inspect`;
- Compose writes the value of `${ELASTIC_PASSWORD}` into Elasticsearch's health check
  when it creates the container. The password is then part of the container's
  configuration, and Docker repeats it in an exec event every 15 seconds. That is
  why the lab's `docker-events` proxy drops exec events;
- `backup.ps1` includes `.env` and Wazuh's TLS keys by default, in an unencrypted
  tar.gz.

**Team:**

- **Store.** Use SOPS with age keys. Secrets are kept encrypted in the repository
  (`secrets/*.enc.yaml`), and are decrypted only on the target machine at deploy
  time. Containers get them as Compose `secrets:` files under `/run/secrets`, not as
  environment variables:
  - images that read `*_FILE` variables (Elasticsearch, MongoDB, MariaDB) use those;
  - the lab's own Python services learn to read them;
  - everything else gets a small entrypoint wrapper.

  A vault server (OpenBao or Vault) is the next step if the platform grows past a few
  machines, or needs short-lived database credentials. For three machines, it is one
  more stateful service to keep alive.
- **Health checks stop carrying passwords.** *Done for Elasticsearch in the lab on
  2026-09-29.* Writing `$$ELASTIC_PASSWORD` makes the
  shell inside the container expand the variable at run time, instead of Compose
  writing the value into the configuration. Better still, a `healthcheck` user with
  only the `monitor` privilege.
- **Rotation.** Every credential is regenerated at cut-over, because all of them have
  lived in a plain file on a laptop. After that, rotate yearly, and immediately when
  someone with access leaves.
- **Backups** are encrypted, with the key kept apart from them
  ([§9](#9-backups-restore-availability)).

## 7. Real data: collectors, egress, the gate

**The contract stays.** A collector hands records to the gateway, which writes
`raw-data/raw/<collector>/<date>/<batch>.json`, and everything after the bucket is
unchanged. That contract is what lets collectors move to another machine at all.

### 7.1 The gateway without MongoDB

Today the gateway writes run reports (`collector_runs`), the batch registry
(`ingest_batches`) and Telegram's offset (`collector_state`) straight into MongoDB.
In the team layout:

- run reports and batch records become objects too (`raw-data/runs/<collector>/…`).
  A small NiFi branch copies them into MongoDB, and the alerter's collector-failure
  rule reads them there as it does today;
- a collector's own state, such as Telegram's offset, stays on the collector machine
  in a local volume.

### 7.2 One key per collector

Each collector gets its own object-store key, which may only *write* under that
collector's own prefixes. It cannot list, read or delete. A stolen key lets someone
add junk, which the gate and the dead-letter handling already deal with. It does not
let them read the intelligence or erase what was collected. Versioning on
`raw-data` keeps an overwritten object recoverable.

### 7.3 Egress

The collector machine's firewall denies all outbound traffic except to the egress
proxy, so the proxy is the only way out. The proxy:

- allows only an explicit list of the configured source hosts, over HTTPS (`CONNECT`
  to port 443) only;
- refuses private, loopback and link-local addresses *after* resolving the name. As
  [collectors/README.md](../collectors/README.md) points out, once name resolution
  happens in the proxy, this check has to live there too;
- logs every request, allowed or refused, to Wazuh.

Recommended: Smokescreen, which is built for exactly this and refuses internal
addresses by default. Squid with `dst` ACLs is the familiar alternative. The
collectors' own allowlist (`framework/safety.py`) stays as a second layer. The
`collection` network stays internal, and the proxy is the only thing on it with a
second network.

*In the lab since 2026-09-29:* squid with `dst` ACLs (`egress/`, compose profile
`egress`), allowing `api.telegram.org` only, for the Telegram collector and Telegram
alert delivery. The lab's proxy logs to its container log; sending that to Wazuh is
still open.

### 7.4 The gate for real data

The NiFi lab-safety gate accepts only RFC 5737 addresses, `.example`/`.test` names
and hashes, so every real indicator goes to dead-letter. In Phase 1 that is its job.
For real data it is replaced by a real-data gate, chosen per environment and never
per record. The real-data gate:

- keeps the same structural checks;
- drops or flags known-benign values using MISP's warning lists: private ranges,
  public DNS resolvers such as 8.8.8.8, large CDNs and cloud ranges, and top domains;
- gives every record its source, a TLP (D8), and a confidence based on how reliable
  the source is;
- refuses synthetic `LAB-*` data. The mock collector runs in the lab/staging only,
  and lab data and real data never share an index.

### 7.5 First sources

Start with structured, published threat feeds:

- **abuse.ch** (URLhaus, ThreatFox, Feodo Tracker, MalwareBazaar). These are free
  with an Auth-Key, under fair-use terms. Commercial use may need a paid plan, and
  the D1 review has to settle that. The feeds are CSV/JSON rather than RSS, so this
  needs one new small collector (`feed`) built on the existing framework.
- **Vendors' research blogs**, through the existing RSS collector. Keep the link and
  the extracted indicators, not the article text.

Forums, paste sites, Telegram and `.onion` come later, each after its own review.
They carry personal data, and their terms of use differ.

## 8. Logs and monitoring in one place

The Wazuh indexer on ti-watch holds the logs, since it already stores, searches,
retains and alerts. The platform's own Elasticsearch should not keep the record of
what happens to the platform.

| Source | Collected by | For |
|---|---|---|
| Caddy access log, with the SSO user | Wazuh agent (file) | who opened what; bursts of 401/403 |
| Keycloak events: logins, failures, MFA, admin changes | agent | attacks on accounts; admin changes |
| Docker events (lifecycle and health) | agent, through the filtered proxy, as in the lab | starts, out-of-memory kills, unhealthy containers, unknown containers |
| container logs of the platform services | agent (Docker's json-file logs) | errors, NiFi bulletins, alerter and publisher output |
| egress proxy log | agent on ti-collect | every outbound request, refusals first |
| file integrity of the deployed configuration: compose files, Caddy and Keycloak config | agent (syscheck), as in the lab | configuration drift |
| sshd, sudo, Docker use (auditd) | agent | who used the machine, and Docker |

New rules, next to the lab's 1001xx rules:

| Event | Level |
|---|---|
| a built-in admin account is used (`elastic`, MISP admin, OpenCTI admin) | 10 |
| the egress proxy refuses a request | 7 |
| the egress proxy refuses many requests in a row | 10 |
| repeated Keycloak login failures for one account | 10 |
| a container starts from an image CI did not build or pin (the successor of rule 100101) | 10 |
| a Wazuh agent stops / is lost without a clean stop / starts again. Files changed while it is down raise no alert, so the window has to show. *In the lab since 2026-09-22: 100131 / 100132 / 100130* | 7 / 10 / 7 |

- **Nothing that holds a secret is shipped.** That is the lesson of the exec events
  ([§6](#6-secrets)).
- **Retention:** 90 days searchable, and a year compressed.
- **Notifications:** alerts at level 10 and above go out by mail or chat, through the
  alerter's SMTP/webhook settings (empty until Phase 2) and Wazuh's own integrations.

## 9. Backups, restore, availability

**No high availability in the first team version.** It would take three
Elasticsearch nodes, a MongoDB replica set, a distributed object store, and clustered
Redis and RabbitMQ for OpenCTI. That is about three times the hardware, for a team
that can live with a few hours of downtime. Instead:

- **Targets (part of D2).** At most 24 hours of data lost, and service back within
  4 hours.
- **Nightly backups, with each database's own tool:**
  - snapshots of Elasticsearch and the Wazuh indexer;
  - `mongodump`;
  - `mysqldump` for MISP's MariaDB;
  - a PostgreSQL dump for Keycloak;
  - a mirror of the object-store buckets, OpenCTI's files included.

  `backup.ps1` tars live volumes, which its own header warns can be inconsistent for
  a running database. It stays for the lab.
- **Off the machine.** Backups are encrypted (restic) and go to a second location
  outside the hosting provider.
- **Restore test.** Once a month, restore into staging and time it. That keeps the
  4 hours a measurement, not a hope.

## 10. Code, CI and deployment

The repository has no remote today. The first step is to push it to the D6 host and
protect the default branch: changes by pull request only, with one review and green
CI, and no direct pushes.

On every pull request:

1. **Unit tests:** the same `tests/unit` suite that `scripts/test.ps1` runs (86
   tests, a second or two).
2. **Build** the lab's own images (collectors, alerter, misp-publisher, Wazuh agent),
   tagged with the commit. Base images are pinned by digest. The MinIO episode
   (2026-09-11) is what happens to a tag you do not control.
3. **Scan** the images with Trivy and record what is inside them (SBOM). Fail on
   critical or high findings that have a fix.
4. **Wazuh rules:** keep sample Docker events in the repository, captured from the
   scenarios checked on 2026-09-21, and run them through `wazuh-logtest`. A rule
   that stops matching fails the build. The FIM rules cannot be tested this way,
   because wazuh-logtest reads log lines and FIM events do not arrive as log lines.
5. **Staging:** bring up the lab itself (synthetic data, lab gate on) and run
   `tests/e2e`.

*Status 2026-09-22:* checks 1–4 exist as `scripts/ci.ps1`, and
`.github/workflows/ci.yml` runs that script. Details are in
[tests/README.md](../tests/README.md#ci). They run on this machine today, and on
every pull request once the repository has a remote. Images are tagged `:ci`
rather than with the commit until there is a registry to push them to. Check 5
waits for the runner inside the VPN.

**On merge,** images go to a private registry and staging is redeployed.

**Production** deploys from a tag, after a manual approval, run by the runner inside
the VPN: `pull`, `up`, then `nifi_deploy`, `build_dashboard` and the index templates.
A template change also needs `PUT _mapping` on the existing indices
([deployment.md](deployment.md)).

## 11. Upgrades first

All statuses were *checked* on 2026-09-21. Upgrade one component at a time, in the
lab, and run the end-to-end suite after each.

| Component | Lab | Status | Target |
|---|---|---|---|
| NiFi | 1.28.0 | 1.x support ended 2024-12-08; the last 1.x release is 1.28.1 | 2.x. The flow uses only standard processors, with no scripts, variables or templates, and `build_flow.py` rebuilds it. *Done on 2026-09-28: 2.12.0; see "The NiFi 2.12.0 upgrade" below* |
| Elasticsearch, Kibana | 8.15.0 | 8.x is maintained until 2027-01-15, but only its last minor, 8.19, still gets fixes | 8.19 first (same major, the smallest step); 9.x as a separate project. *Done on 2026-09-28: 8.19.22; see "The Elasticsearch and Kibana 8.19.22 upgrade" below* |
| RabbitMQ | 3.13 | community support ended 2024-09-17 | the 4.x release that the chosen OpenCTI version supports. *Done on 2026-09-22: 4.3, with OpenCTI's settings in `compose/rabbitmq.conf`* |
| MinIO | release of 2024-08-17 | project archived 2026-04-25; images removed from Docker Hub 2026-09-11. The lab now pulls identical ones from quay.io | D5: SeaweedFS. *End-to-end suite passed on it on 2026-09-29; see "SeaweedFS for D5" below* |
| OpenCTI and its connector | 6.2.18 | a 2024 release | the current release, with its matching connector. *Done on 2026-09-22: 7.260921.0. Every count matched before and after; see "The OpenCTI 7 upgrade" below* |
| Wazuh | 4.9.0 | the current line is 4.14 | the current 4.x. The DockerListener patch refuses to apply to changed upstream code, so the upgrade shows whether it is still needed. *Done on 2026-09-26: 4.14.8, and the patch is still needed; see "The Wazuh 4.14.8 upgrade" below* |
| MongoDB | 7.0 | supported until 2027-08-31 | keep; 8.0 later |
| Redis | 7.4 | supported until 2029-12-01 | keep |

### Known vulnerabilities in the images the lab runs

Measured on 2026-09-22 with Trivy 0.74.0, counting only CRITICAL and HIGH
findings that already have a fix.

| Image | Critical | High | Base OS |
|---|---|---|---|
| `opencti/platform:6.2.18` | 22 | 283 | Alpine 3.20, **end of life** |
| `opencti/worker:6.2.18` | 4 | 38 | Alpine 3.20, **end of life** |
| `opencti/connector-misp:6.2.18` | 4 | 38 | Alpine 3.20, **end of life** |
| `wazuh/wazuh-indexer` 4.9.0 → 4.14.8 | 13 → 12 | 304 → 72 | Amazon Linux 2023, September 2024 → August 2026 build |
| `wazuh/wazuh-dashboard` 4.9.0 → 4.14.8 | 12 → 3 | 331 → 57 | as above |
| `wazuh/wazuh-manager` 4.9.0 → 4.14.8 | 8 → 7 | 372 → 149 | as above |
| `apache/nifi` 1.28.0 → 2.12.0 | 15 → 0 | 93 → 6 | Debian 11, **end of life** → Debian 12 |
| `elasticsearch` 8.15.0 → 8.19.22 | 9 → 0 | 77 → 0 | Ubuntu 20.04, **end of life** → Ubuntu 24.04 |
| `kibana` 8.15.0 → 8.19.22 | 6 → 0 | 113 → 3 | as above |
| `misp-core:v2.5.45` | 12 | 37 | Debian 13 |
| MinIO server, 2024-08-17 release | 7 | 122 | UBI 9 |
| MinIO `mc`, 2025-08-13 release | 2 | 45 | UBI 9 |
| `valkey:7.2` (MISP's cache) | 3 | 10 | Debian 13 |
| `curlimages/curl:8.10.1` (`es-setup`) | 2 | 20 | Alpine 3.20, **end of life** |
| `mongo:7.0` | 1 | 96 | Ubuntu 22.04 |
| `mariadb:10.11` (MISP's database) | 1 | 21 | Ubuntu 22.04 |
| `rabbitmq:3.13-management` | 0 | 3 | Ubuntu 24.04 (the tag is rebuilt; RabbitMQ 3.13 itself gets no fixes) |
| `redis:7.4-alpine` | 0 | 2 | Alpine 3.21 |
| `haproxy:3.0.27-alpine` (`docker-events`) | 0 | 0 | Alpine 3.24 |
| the lab's own five images, as CI builds them | 0 | 0 | Debian 13 / 12, Alpine 3.24 |

A finding is not proof that it can be exploited. Many sit in bundled libraries
the service may never call, and the lab is loopback-only with synthetic data.
These counts are the reason upgrades come before the team deployment, and they
give the order:

1. OpenCTI.
2. The Wazuh stack.
3. NiFi.
4. Elasticsearch and Kibana.

MISP, Valkey, MariaDB and `curl` need only a current tag of the same release
line. The lab's own images show what pinning plus a scan in CI keeps clean.

### The OpenCTI 7 upgrade (2026-09-22)

OpenCTI 6.2.18 went to 7.260921.0, the platform, worker and MISP connector
together. RabbitMQ went from 3.13 to 4.3 alongside. Elasticsearch 8.15 stayed:
OpenCTI 7 uses the 8.19 client, which talks to any 8.x server, and has no
minimum-version check.

**Before:**
- a cold backup of the four volumes OpenCTI uses (Elasticsearch, MinIO, Redis,
  RabbitMQ), checked with `restore.ps1 -Verify`;
- baseline counts, read straight from Elasticsearch.

**What changed:**
- OpenCTI 7 requires `APP__ENCRYPTION_KEY` (base64, at least 32 bytes; it
  encrypts stored credentials, so it must never change) and
  `APP__HEALTH_ACCESS_KEY`.
- `install.ps1` generates both, and now draws every secret from the operating
  system's cryptographic generator.
- RabbitMQ has a fixed node name, and reads OpenCTI's message-size and timeout
  settings from `compose/rabbitmq.conf`.
- The connector drops two settings 7.x no longer has, and uses
  `CONNECTOR_DURATION_PERIOD`.

**What happened:** OpenCTI exited once in its migrations ("Missing Filigran
Light default theme"). Its migration runner had run two migrations side by side
(see [troubleshooting](troubleshooting.md)). A second start finished the last
five migrations one at a time.

**Checks:**

| | 6.2.18 | 7.260921.0, after migrating | after the next MISP import |
|---|---|---|---|
| indicators | 728 | 728 | 1319 |
| `indicates` relationships | 341 | 341 | 609 |
| reports | 15 | 15 | 21 |
| observables | 728 | 728 | — |
| all relationships | 1413 | 1413 | — |

- The connector kept its identity and state, and imported the new MISP events
  with no errors.
- Threat guessing from tags still creates `indicates` links.
- Unit (86) and end-to-end (20, MISP included) suites pass.
- The seed tool connects with pycti 7.

**Scan after** (fixable CRITICAL/HIGH):

| Image | Before | After |
|---|---|---|
| platform | 22 / 283 | 1 / 10 |
| worker | 4 / 38 | 0 / 0 |
| connector-misp | 4 / 38 | 0 / 0 |
| RabbitMQ | 0 / 3 | 0 / 0 |

All three OpenCTI images moved off the end-of-life Alpine 3.20 (to 3.23/3.24).

The same day, `misp-core` got a health check (`/users/heartbeat`). The
connector and the publisher now wait for it: both had been starting before MISP
answered.

For D5: OpenCTI's own docker setup now ships `pgsty/silo`, the MinIO fork, as
its object store.

### SeaweedFS for D5 (2026-09-29)

`chrislusf/seaweedfs:4.47` was run next to MinIO (`compose/docker-compose.seaweed.yml`)
with MinIO's credentials and bucket names, so the pipeline needed only another
endpoint. `.\scripts\seaweed_e2e.ps1` rebuilds the NiFi flow against it, runs the
end-to-end suite, and always rebuilds the flow against MinIO afterwards.

**Result:** 20 tests pass, the 4 MISP ones skipped while MISP is stopped. Collectors
wrote batches through the gateway, NiFi listed and fetched them, and the dead-letter
test found NiFi's dead letter through the SeaweedFS endpoint, so both directions
went through SeaweedFS. MinIO and its data were not touched.

**What it took:**
- `weed server` binds only to the one address it detects. On a container in two
  networks, the other network got "connection refused". It now runs with
  `-ip=seaweedfs -ip.bind=0.0.0.0`.
- The healthcheck `curl -s … >/dev/null` reported healthy before S3 was listening.
  It now requires an HTTP status code, and the smoke-test compose has the same fix.
- NiFi's S3 processors need path-style access, already set for NiFi 2.

**Not done yet:** moving the lab's own data from MinIO to SeaweedFS. That is a copy
of the buckets and a change of `MINIO_ENDPOINT`; the servers start on SeaweedFS directly.

### The Elasticsearch and Kibana 8.19.22 upgrade (2026-09-28)

Both went from 8.15.0 to 8.19.22 in place, the last 8.x minor. 8.19.23 was announced
by Elastic's release API, but its images were not published yet, so the newest tag
that exists for both was used.

**What it took:** nothing beyond the two tags. Kibana and the alerter stopped with
Elasticsearch, and the `es_data` volume was backed up cold first
(`backups/20260928-121140`, checksum verified with `restore.ps1 -Verify`), because a
data directory that 8.19 has opened cannot be opened by 8.15 again. Rolling back
means restoring that backup and the two tags. OpenCTI's `opencti_*` indices live in
the same Elasticsearch, and were carried over with it.

**Checked:** cluster green; the index list and every document count are as before
(the only additions are three empty internal alert indices that 8.19 creates); all
28 Kibana saved objects survived, and the three dashboards export with all their
references and no missing one; `.\scripts\test.ps1 -E2E` passes (20 tests, the 4
MISP ones skipped while MISP is stopped). OpenCTI 7.260921.0 was started against
it: no errors, and its own counts (1,347 domain objects, 1,319 observables) equal the
index counts from before the upgrade. The dashboards were not looked at in a
browser: that needs the `elastic` password typed into a login form.

### The NiFi 2.12.0 upgrade (2026-09-28)

`apache/nifi` went from 1.28.0 to 2.12.0. The flow is generated, so nothing was
migrated: `nifi/build_flow.py` was changed to NiFi 2's names and the group rebuilt.

**What it took beyond a new tag:**
- NiFi 2 does not read the 1.x configuration in the old volume, so the service uses
  new volumes (`nifi2_conf`, `nifi2_state`, `nifi2_repo`). The three 1.28 volumes
  were left in place, backed up in `backups/20260928-114554`, which makes rollback
  a matter of the tag and the volume names. They can be removed once the new
  flow has run for a while.
- Properties renamed: `Access Key`/`Secret Key` are `Access Key ID`/`Secret Access
  Key`; the Elasticsearch client takes `HTTP Hosts` plus `Authorization Scheme`
  `BASIC`, `Username` and `Password`; the S3 processors take `AWS Credentials
  Provider Service` (capital S) and `Prefix`; `PutElasticsearchJson` takes `Index`,
  `Identifier Attribute`, `Index Operation`, `Log Error Responses` and `Client
  Service`, and its success relationships are `successful` and `original`.
- `PutMongo` no longer takes a URI: it needs a `MongoDBControllerService`, which
  `build_flow.py` now creates (`mongodb-client`).
- The S3 processors now need `Use Path Style Access`, or NiFi asks for
  `<bucket>.minio` as a hostname. This also holds for SeaweedFS (D5).
- `disable_services` now also disables a service stuck in `ENABLING`, so a deploy
  that failed halfway can be rebuilt.

**Checked:** the flow deploys with no validation errors; `.\scripts\test.ps1 -E2E`
passes (20 tests; the 4 MISP tests skip while MISP is stopped), including that a
document Elasticsearch rejects still reaches the dead letter. ListS3 started with an
empty state and re-read every batch; the deterministic ids meant no duplicates.

### The Wazuh 4.14.8 upgrade (2026-09-26)

Indexer, manager, dashboard and the lab's own agent image went from 4.9.0 to
4.14.8, after a cold backup of all fifteen Wazuh volumes.

**What it took beyond new tags:**
- 4.14 moved the indexer's mounted certificates and configuration under
  `config/` (`/usr/share/wazuh-indexer/config/certs/…`, `…/config/opensearch.yml`,
  `…/config/opensearch-security/internal_users.yml`). On the old paths the
  indexer does not start.
- The indexer and dashboard configuration carried no lab changes, so those files
  were replaced with the 4.14.8 versions. `wazuh_manager.conf` was rebuilt as
  upstream 4.14.8 plus the lab's two changes (`agents_disconnection_time` 2m,
  vulnerability detection off), which also brought in the three malicious-IOC
  lists that 4.14 adds.
- The agent image is rebuilt from the 4.14.8 packages. Wazuh's docker-listener
  still hands every read to `json.loads` (unchanged in 4.14.8), so the lab's
  patch still applies, and the build fails if it ever stops matching. Wazuh now
  publishes an official agent image, which the lab does not use yet: it would
  still need the patch, this lab's `ossec.conf` and its entrypoint.
- OpenSearch went 2.13 to 2.19, the same major, so the indices were kept.

**Checks:** agent 001 stayed enrolled and active; the alert indices from
2026-09-20 on were preserved; 20/20 rule cases passed; a container start raised
100101 one second later; a change under `compose/` raised 100121 at the next
scan; the manager API answers, with `run_as` allowed for `wazuh-wui` as the
4.14.8 dashboard configuration expects. The stack idles at about 2.4 GB, up
from 2.0.

**Scan after** (fixable CRITICAL/HIGH): manager 8/372 → 7/149, indexer
13/304 → 12/72, dashboard 12/331 → 3/57, and the lab's own agent image 0/0.
What is left sits mostly in the Go binaries Wazuh ships inside the images, not
in the operating system: the manager's OS packages went from 241 findings to
38. Nothing here is reachable from outside the VPN in the Phase 2 design, but
it is the reason the images have to keep being pulled and scanned.

## 12. Order of work

Each step ends with a check that shows it worked.

| # | Step | Done when |
|---|---|---|
| 0 | MinIO images from quay.io | done on 2026-09-21: digests identical; unit and end-to-end suites pass |
| 1 | Remote repository and CI: unit tests, image builds, scans | a pull request shows green checks. *CI done on 2026-09-22 (`scripts/ci.ps1`, passing locally); the remote waits for D6* |
| 2 | Upgrades ([§11](#11-upgrades-first)), in the lab | the end-to-end suite, the dashboards and the Wazuh scenarios pass after each one |
| 3 | Service accounts ([§5](#5-roles-and-service-accounts)), secrets as files ([§6](#6-secrets)), rotation; still in the lab | every service works with its own account; nothing uses the admin accounts. *In progress: Elasticsearch done on 2026-09-29 for NiFi and the alerter; see "Service accounts in the lab" below* |
| 4 | Gateway without MongoDB, one key per collector ([§7.1–7.2](#71-the-gateway-without-mongodb)) | a collector delivers a batch with only its key, and is refused when it tries to list, read or delete |
| 5 | Servers: WireGuard, Caddy, Keycloak, SSO for each tool, MFA | a test user in each group sees exactly their row of the §5 table, and disabling the user closes everything |
| 6 | Logs on ti-watch, and the new rules ([§8](#8-logs-and-monitoring-in-one-place)) | each new rule fires on a staged event |
| 7 | Backups, and a timed restore into staging ([§9](#9-backups-restore-availability)) | the restore time is measured |
| 8 | Real data, only after D1 and D8: collector machine, egress proxy, real-data gate, first feeds ([§7](#7-real-data-collectors-egress-the-gate)) | an allowlisted feed arrives end to end; a host that is not on the list, and a private address, are refused at the proxy and show up in Wazuh |
| 9 | Onboarding: accounts, VPN profiles, a one-page runbook | a new analyst gets from nothing to the dashboards with the runbook alone |

Steps 1–4 need no servers, and change nothing for anyone but the lab.

### Service accounts in the lab

Done in parts, with the end-to-end suite after each.

**Elasticsearch (2026-09-29).** `elasticsearch/setup.sh`, run by `es-setup` on every
`up`, creates two roles and their users. Their passwords are new `.env` keys, and
`install.ps1` now adds keys that `.env.example` gained to an existing `.env` without
changing any value already there.

| User | Role | Can |
|---|---|---|
| `nifi_writer` | `ti_nifi_writer` | index into `ti-observables*`; cluster `monitor` |
| `ti_alerter` | `ti_alerter` | read `ti-indicators*`; create in `ti-alerts*`, never overwrite or delete |

*Checked:* the end-to-end suite passes, with the alerter's pass in the test running as
`ti_alerter`. Each account was also refused outside its role: `nifi_writer` cannot
read `ti-observables` or `ti-alerts`, or delete the index; `ti_alerter` cannot
overwrite or delete an alert, write `ti-observables`, or read an OpenCTI index (a
wildcard over them returns nothing, a named one 403). The Elasticsearch health check
now expands `$$ELASTIC_PASSWORD` inside the container, so the password is no longer
in the container's configuration.

**Still on admin accounts:** OpenCTI on `elastic` (it creates its own indices,
templates and ILM policies, so it needs a larger role, tested on its own), every
service on MinIO's root key and MongoDB's root user, and the MISP and OpenCTI admin
keys. The admin tools (`seed_data.ps1`, `build_dashboard.ps1`, the tests' own setup)
keep `elastic` on purpose.

## 13. Risks and open points

- **No high availability.** If ti-core fails, the platform is down for hours
  ([§9](#9-backups-restore-availability)). D2 decides whether that is acceptable.
- **`pgsty/minio` is one person's fork,** kept for supply-chain continuity. It is fine
  as a bridge, not as a destination. OpenCTI's official docker setup adopted it
  as `pgsty/silo` in 2026, which makes it a less lonely bet than it first looked.
- **Kibana's double login** is the first thing people will notice (D7).
- **Turning egress on is a risk in two ways at once.** The platform starts fetching
  third-party content, which is legal exposure, and that content is untrusted input.
  The D1 review is not a formality, and ti-collect is treated as the most exposed
  machine.
- **The lab stays.** It keeps synthetic data and the lab gate, serves as the CI
  staging environment, and never receives real data.
