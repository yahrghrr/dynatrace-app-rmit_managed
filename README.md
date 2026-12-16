# Kawal: RMiT compliance analyzer for Dynatrace Managed

A standalone Go service, run behind Caddy. Kawal reads Dynatrace Managed APIs, checks the data against BNM RMiT controls, keeps tamper-evident evidence, and publishes the results back to Dynatrace.

* **[docs/PROPOSAL.md](docs/PROPOSAL.md)**: the full proposal
* **[docs/SIMULATOR.md](docs/SIMULATOR.md)**: running and testing without a Dynatrace Managed cluster

## Quick start (no Dynatrace needed)

Requires Go 1.24+.

```bash
make test     # unit + end-to-end tests against the built-in Managed simulator
make demo     # start simulator + Kawal, walk through the main flows
```

Then open http://127.0.0.1:8080 and use the token `kawal-demo-token`.

## What's in this version (v0.1: phase 1, "MVP: Managed only")

| Area | Status |
|---|---|
| Dynatrace Managed connector: entities, problems, events, metrics, security problems, Settings 2.0 maintenance windows, OneAgents, Cluster API users/groups | ✅ `nextPageKey` paging, 429/`Retry-After` and 5xx retry, per-environment rate limit, custom CA |
| Policy pack: 15 RMiT controls as YAML (`policy/rmit/`), thresholds as parameters | ✅ availability budget, RTO, multi-DC, CPU/memory/disk headroom, change tickets, change failure rate, EOL, OneAgent currency, vulnerability SLA, monitoring coverage, leavers, privileged group size, register vs. tag drift |
| Offline EOL catalogue (`policy/eol/catalog.yaml`) | ✅ Java, Node.js, .NET, Tomcat, RHEL, Windows Server |
| Evidence vault: every API response and every evaluation stored with SHA-256, a hash chain and an Ed25519 signature | ✅ local disk (write-once files). `kawal verify` and `/api/v1/evidence/{id}/verify` |
| Findings lifecycle: open → resolved, risk acceptance with expiry, assignment, comments, audit log | ✅ |
| Push to Dynatrace: `rmit.*` metrics (line protocol), `CUSTOM_INFO`/`ERROR_EVENT` events on entities | ✅ events only for newly opened findings |
| Prometheus `/metrics` for an ActiveGate Extensions 2.0 scrape | ✅ |
| Problem-notification webhook → incident clock → draft regulator notification | ✅ |
| REST API `/api/v1` (§6.4) with scoped bearer tokens; embedded UI | ✅ |
| Caddyfile and a hardened systemd unit | ✅ `deploy/` |
| Simulator and tests | ✅ see [docs/SIMULATOR.md](docs/SIMULATOR.md) |

**Not yet (later phases of the proposal):**

* PostgreSQL storage (v1 uses a JSON state file behind a `store` interface)
* S3 object-lock evidence storage
* Vault/CyberArk secrets (`vault:` references are rejected)
* OIDC SSO and maker-checker approval for risk acceptance
* Leader election for HA
* CEL expressions in the policy pack (v1 uses built-in check types plus parameters)
* Enterprise connectors (ITSM, CMDB, IAM, scanner, backup). v1 uses a register and a leaver list from config as stand-ins.
* OTLP receiver, `kawal-probe`, audit packs (PDF/XLSX)
* Recurring maintenance-window schedules

**RMiT paragraph references and every numeric threshold in `policy/rmit/` are placeholders (`TBC by Compliance`).** Confirm them against the current RMiT text before relying on any result.

## Commands

```bash
kawal serve      -config kawal.yaml   # API + UI + scheduler
kawal run-once   -config kawal.yaml   # one collection/evaluation; prints a results table
kawal verify     -config kawal.yaml   # verify the whole evidence chain
kawal check-pack -pack policy/rmit    # validate a policy pack
dtsim [-no-appsec] [-rate-limit-every N] [-max-page-size N]
```

## Running against a real cluster

1. Copy `examples/kawal.example.yaml` to `/etc/kawal/kawal.yaml`. Set the cluster URL, environment IDs and the critical-system register.
2. Issue three Dynatrace tokens:
   * **read**: `entities.read metrics.read problems.read events.read securityProblems.read settings.read DataExport ReadConfig`
   * **ingest**: `metrics.ingest events.ingest`
   * **Cluster API**: read-only

   Provide them as environment variables (`/etc/kawal/kawal.env`).
3. Tag critical entities in Dynatrace with `rmit-critical`, `system:<id>` and `dc:<name>` (the tag keys are configurable).
4. Create a Custom Integration problem notification to `https://kawal.bank.internal/hooks/dynatrace/problems`, using the payload in PROPOSAL §6.3 and `Authorization: Bearer <hooks.token>`.
5. Install `deploy/systemd/kawal.service` and `deploy/caddy/Caddyfile`.

## Layout

```
cmd/kawal              server and CLI
cmd/dtsim              Dynatrace Managed simulator
internal/connectors/dtmanaged   API client (read + ingest)
internal/app           collector (API → facts + evidence) and run orchestration
internal/facts         normalised snapshot model
internal/controls      policy-pack loader, check types, posture scoring
internal/evidence      hash-chained, signed evidence vault
internal/store         findings, evaluations, incidents, runs, audit log
internal/export        Dynatrace line protocol / events, Prometheus exposition
internal/incident      webhook handling, notification clock, draft report
internal/api           REST API, webhook, health, metrics, embedded UI
internal/sim           simulator estate and server
policy/                RMiT controls and EOL catalogue (owned by Compliance)
deploy/                Caddyfile, systemd unit
```
