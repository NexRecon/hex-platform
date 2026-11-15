# Troubleshooting

## Elasticsearch won't start / exits 78
- Cause: `vm.max_map_count` too low in WSL2.
- Fix (in WSL): `wsl -d Ubuntu -u root sysctl -w vm.max_map_count=262144`
  Persist in `/etc/sysctl.conf`.

## Host freezes / high RAM
- You started too many profiles. Run `core` + one heavy profile only.
- Set `.wslconfig` memory cap (see deployment.md) and `wsl --shutdown`.

## "port is already allocated"
- Another service uses the port. Check: `docker ps` and `netstat -ano | findstr :<port>`.
- Change the `*_PORT` in `.env`.

## Kibana: "Kibana server is not ready yet"
- Give ES 60–120s to go green. Check: `docker logs osint-lab-elasticsearch-1`.

## NiFi: HTTPS cert warning
- Expected (self-signed). Accept in browser for the lab.

## docker compose config fails on missing var
- `.env` not created. Run `.\scripts\install.ps1` or `cp .env.example .env`.

## "pull access denied" / "not found" for minio/minio or minio/mc
- MinIO deleted both images from Docker Hub on 2026-09-11. Since 2026-09-21
  the lab pulls them from `quay.io/minio/...` (same digests), so update your
  checkout. An older `docker-compose.yml` only keeps working while the images
  are still cached locally, and `docker image prune -a` removes them.

## OpenCTI 7 upgrade stops at "Missing Filigran Light default theme"
- Seen on 2026-09-22, upgrading 6.2.18 data to 7.260921.0: OpenCTI exited
  (code 1) during its migrations. Its migration runner had run some migrations
  side by side: log lines like "Cleaning deprecated rels > started" appear
  twice. The theme migration that checks for "Filigran Light" ran while the
  one creating that theme was still running.
- Start OpenCTI once more. It resumes after the last migration it recorded,
  and the remaining ones then run one at a time and complete. It leaves two
  extra themes named "Filigran Dark - custom" and "Filigran Light - custom";
  they can be deleted under Settings > Customization. No data is affected.
  The indicator, relationship, report and observable counts were identical
  before and after.

## MISP connector exits at start with "Unable to connect to MISP"
- MISP needs a minute or two after its container starts. Since 2026-09-22
  `misp-core` has a health check (`/users/heartbeat`), and the connector and
  the publisher wait for it. With an older checkout, start the connector again
  once MISP answers: `docker start osint-lab-opencti-connector-misp-1`.

## Wazuh dashboard log fills with "sslv3 alert certificate unknown"
- These are **client** errors: a browser opened https://127.0.0.1:8444, refused
  the lab's self-signed certificate and dropped the connection. The dashboard
  logs one per aborted handshake (71 of them on 2026-09-26). Accept the
  certificate once in the browser, or import
  `wazuh/single-node/config/wazuh_indexer_ssl_certs/root-ca.pem`. Nothing on the
  server side is wrong: the manager logs no errors, and alerts keep arriving.

## Wazuh errors at start: "Not yet initialized (you may need to run securityadmin)"
- The indexer logs these for a few seconds while its security index is still
  loading, and the manager logs `IndexerConnector initialization failed ...
  retrying` until the indexer answers. The agent may log
  `Unable to connect to ...:1514` until the manager is up. All three stop by
  themselves; check the timestamps before treating them as a fault.

## Verify a single service health
```powershell
docker inspect --format "{{.State.Health.Status}}" <container>
```

## Full reset (DESTROYS lab data)
```powershell
.\scripts\stop.ps1 all
docker volume ls | Select-String osint-lab
# remove volumes manually if you really want a clean slate
```
