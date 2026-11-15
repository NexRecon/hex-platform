# HEX Platform — Build Plan

Goal: a clean, English-first codebase that runs from one compose file on Ubuntu,
with real data end to end, then a bilingual (English + Arabic) product.
Each step lists **why it comes here**, **what it touches** (its lane), and
**done when**. Steps in different lanes can run in parallel; one lane = one owner
at a time, so two people never edit the same files.

Measured on `main` (2026-11-15):
- Arabic outside `docs/archive/`: 62 files, ~980 lines in code. **Almost all of it is
  user-facing text** (PDF reports, reporting UI, alert messages); ~3 lines are comments.
  Biggest: `reporting/` ~790 lines, `alerting/` ~50, `pipeline/` ~50, `collectors/tools` ~40.
  Docs: 18 Markdown files, ~1,200 lines.
- Compose: 15 files, 6 stacks chained through `COMPOSE_FILE`; `minio` is defined in 3
  files, `opencti` and `leakradar-approval` in 2; `seaweed*.yml` are finished
  migration scaffolding; `soc.yml` has no services.

## Key decision: English in code, Arabic in catalogs (one move, not two)

The Arabic in code is finished translation work. Rewriting it to English now and
re-adding Arabic later would do the job twice and throw the Arabic away. Instead,
every user-facing string moves to a catalog in one pass:

- code holds only keys and English: `t("alert.severity.high", lang)`
- `locales/en.json` = the English text (new), `locales/ar.json` = the Arabic text (kept)
- English is the default everywhere; Arabic works by setting the language

This satisfies "no Arabic in code" immediately and makes step 7 (bilingual product)
a UI and layout job, not a translation job. `alerting/notify.py` already works this
way (en/ar tables + `ALERT_LANGUAGE`); step 2 generalizes it.

---

## Step 1 — Safety net: every test suite green and in CI
**Why first:** step 2 moves ~790 strings in `reporting/`; without its tests running,
that refactor is blind. Today `reporting/tests` (35) and one `connector/tests` case fail.
**Lane:** `reporting/fonts`, `requirements-dev.txt`, `connector/`, `.github/workflows/ci.yml`
- Replace the Windows-only `tahoma.ttf` with an open font that covers Arabic
  (Noto Sans Arabic + Noto Sans, OFL license) committed under `reporting/fonts/`
- Add `pymupdf` to the dev requirements
- Fix the connector bug: low-risk events are forwarded (`test_low_risk_skipped`)
- Add `reporting/tests` and `connector/tests` to the CI `unit` job
**Done when:** all 5 suites pass in CI, no `shortcut:` comment left in `ci.yml`.

## Step 2 — Language foundation, then Arabic out of the code
**Why here:** it is the first priority, it is self-contained per module, and it
does not touch compose (runs in parallel with step 3).
**Lane:** `shared/platform_common/i18n.py`, `locales/`, then one module at a time
- 2.1 `shared/platform_common/i18n.py`: load `locales/<lang>.json`, `t(key, lang)`,
  fall back to English, fail a test on a missing key. One `PLATFORM_LANGUAGE`
  setting (default `en`); `ALERT_LANGUAGE` becomes an alias, then is removed.
- 2.2 Move strings module by module, smallest first, one PR each:
  `shared` → `alerting` → `pipeline` (notify, assessment policies) → `collectors/tools`
  → `connector/tools` → `opencti-custom/geography.js` → `compat/manifest.json`
  → `reporting` (split: alerts/news → vulnerabilities → assets → intelligence → UI
  `static/` + `templates/`)
- 2.3 Docs: translate the 18 Arabic Markdown files in `docs/` and module READMEs to English
- 2.4 CI guard: fail on Arabic script in `*.py`, `*.js`, `*.html` outside `locales/`
**Done when:** the CI guard passes, reports and alerts render in English by default
and in Arabic with `PLATFORM_LANGUAGE=ar`, all suites green.

## Step 3 — One compose file, one settings file
**Why here:** compose and `.env` are the files everyone touches; merge them while the
team is small, before parallel feature work starts. Parallel to step 2.
**Lane:** `docker-compose.yml`, `compose/`, `.env.example`, `README.md`
- Merge into one `docker-compose.yml`, stacks become Compose profiles:
  `COMPOSE_PROFILES=ti,misp docker compose up -d` (replaces the `COMPOSE_FILE` chains)
- SeaweedFS becomes the object store in the base file (drop the MinIO image and the
  `seaweed-store` override); delete `seaweed.yml`, `seaweed-smoke.yml`, empty `soc.yml`
- Fold `geography.yml` into the OpenCTI service; one definition of `leakradar-approval`
- Rename `connector.yml` / `connectors.yml` services so their purpose is obvious
- `.env.example`: drop dead keys (`MINIO_VERSION`, `OBJECT_STORE_PROVIDER`, `LAB_ENV`,
  keys for removed sources), group by service, every key has one comment line
- Pin the hard-coded images (`valkey`, `mariadb`, `curl`, `seaweedfs`) the same way
- Remove the remaining `.ps1` mentions in READMEs and comments
- Wazuh stays its own upstream compose (`wazuh/single-node/`)
**Done when:** CI parses every profile, `docker compose up -d` brings `core` up healthy on
the dev laptop and the full set on the prod PC, README run section is 5 lines.

## Step 4 — Real data only, storage that scales
**Why here:** needs the merged compose (step 3) and a running stack.
**Lane:** `ingestion/datamode.py`, `nifi/`, `elasticsearch/`, `kibana/`, `tests/e2e/`
- Remove `DATA_MODE=lab`: the NiFi lab gate, lab indices/templates, Kibana lab dashboards
- One index set with final names (drop the `ti-real-` prefix), rewrite e2e against
  real stores with known test records
- Storage: ILM/retention for Elasticsearch (`RAW_RETENTION_DAYS`, `INDICATOR_RETENTION_DAYS`
  already exist in settings), MongoDB indexes for the hot queries, SeaweedFS lifecycle,
  and a backup + restore procedure that is tested
**Done when:** e2e passes against real stores on the dev laptop; a restore from backup works.

## Step 5 — OpenCTI 7
**Why here:** touches the OpenCTI service and geography overlay merged in step 3.
**Lane:** `opencti-custom/`, `connector/`, `connectors-custom/`, `compat/`
- Rebase the geography build on OpenCTI 7, move connectors to matching versions
- Port the compatibility checker (`compat/manifest.json` was read by `compat.ps1`) to Python
**Done when:** the `leak` chain lands events in OpenCTI 7 and the compat check passes.

## Step 6 — Operations tooling in Python
**Why here:** checks the stack as it looks after steps 3–5.
**Lane:** new `tools/`
- Port `verify_wiring.ps1`, `verify_platform.ps1` (live chain checks) and `start-cti.ps1`
  (start connectors one at a time; prevents the 2026-11-01 Elasticsearch overload)
  from the old repo to Python
**Done when:** `python tools/verify.py` passes on the prod PC.

## Step 7 — Bilingual product
**Why last:** steps 1–2 already hold both languages; this is presentation.
**Lane:** `reporting/static`, `reporting/templates`, report layout
- Language switch in the reporting UI (per user), RTL layout for Arabic pages and PDFs
- Kibana / OpenCTI: document which parts follow their own language settings
**Done when:** an analyst can switch EN/AR and get a correct report in either language.

---

## Standing items
- Drop the `zlib1g` upgrade line in the three Python Dockerfiles once a newer
  `python:3.12-slim` digest ships `deb13u1`
- Rotate all secrets at the end of development
- After this plan is agreed: write the team rules (`AGENTS.md`, `CONTRIBUTING.md`,
  CODEOWNERS) and turn each step into GitHub issues on the project board
