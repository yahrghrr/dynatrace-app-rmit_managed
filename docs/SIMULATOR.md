# Testing without Dynatrace Managed: the simulator

`cmd/dtsim` is a fake Dynatrace Managed cluster. It serves the API subset Kawal uses, with the same URL layout, auth header, JSON shapes and paging rules, over a fictional bank estate. Kawal talks to it exactly as it would talk to a real cluster: only the URL and tokens in the config change.

```bash
make demo          # simulator + Kawal + a scripted walkthrough
```

Or run the two processes yourself:

```bash
bin/dtsim                                            # http://127.0.0.1:9443
bin/kawal serve -config examples/kawal.sim.yaml      # http://127.0.0.1:8080 (token: kawal-demo-token)
```

## What it implements

| Dynatrace API | Simulated behaviour |
|---|---|
| `GET /e/{env}/api/v2/entities` | `type()`, `tag()`, `entityId()` selectors; `fields=+properties,+tags`; `runsOn` relationships |
| `GET /e/{env}/api/v2/problems` | `from=now-Nd`, `problemSelector=status(),severityLevel()`; `endTime: -1` while open |
| `GET /e/{env}/api/v2/events` | `eventSelector=eventType(...)`; deployment events with `change.ticket` properties |
| `GET /e/{env}/api/v2/metrics/query` | `builtin:host.cpu.usage`, `builtin:host.mem.usage`, `builtin:host.disk.usedPct` split by host |
| `GET /e/{env}/api/v2/securityProblems` | Davis risk level and score, muted/resolved states, affected entities |
| `GET /e/{env}/api/v2/settings/objects` | `builtin:alerting.maintenance-window` with ONCE schedules in `Asia/Kuala_Lumpur` |
| `GET /e/{env}/api/v1/oneagents` | monitoring mode, availability state, agent version |
| `GET /api/v1.0/onpremise/users`, `/groups` | Cluster API users and groups, including the cluster-admin flag |
| `POST /e/{env}/api/v2/metrics/ingest`, `/events/ingest` | Accepts and records what Kawal pushes (see `GET /_sim/ingested`) |

It enforces the behaviours that commonly break clients:

* **Paging.** `pageSize` is capped (5 by default, `-max-page-size`). On follow-up requests, `nextPageKey` must be the **only** query parameter, or the simulator returns 400, the same as Dynatrace v2.
* **Token scopes.** Read, ingest and cluster tokens are separate. A read token cannot ingest (403); an unknown token gets 401.
* **Rate limiting.** `-rate-limit-every N` returns HTTP 429 with `Retry-After` on every Nth request.
* **Missing licence.** `-no-appsec` returns 403 from `securityProblems`, so the vulnerability control reports **not assessable** instead of pass.

Simulator-only endpoints:

| Endpoint | Purpose |
|---|---|
| `POST /_sim/problems` `{"title":…, "severity":"AVAILABILITY", "entities":["ib-app-01"]}` | Opens a problem and sends the Custom Integration webhook (§6.3 of the proposal) to Kawal |
| `POST /_sim/problems/{id or displayId}/close` | Closes it and sends the RESOLVED notification |
| `GET /_sim/ingested` | Everything Kawal pushed (metric lines, events) |
| `GET /_sim/estate` | Estate summary and the demo tokens |

## The simulated estate

All timestamps are relative to the simulator's start time, so results stay the same whenever you run it. Each critical system is built to trip specific controls:

| System | Hosts / DCs | What's wrong with it (by design) |
|---|---|---|
| **Internet Banking** `ibanking` | 4 hosts, DC1 + DC2 | 190 min unplanned downtime of a 240 min budget → **warn**. A further 120 min outage sits inside a planned maintenance window and is **excluded**. A HIGH vulnerability (CVE-2024-38816) is at 25 of 30 SLA days → **warn**. `ib-app-01` CPU at 82% → **warn**. |
| **Core Banking** `core` | 3 hosts, **DC1 only** | 345 min downtime → **fail**. One outage of 300 min > 240 min RTO → **fail**. Single data centre → **fail**. Java 8 and RHEL 7 past EOL → **fail**. Two deployments without a valid change ticket → **fail**. Log4Shell open 20 days (SLA 14) → **fail**. `core-app-01` OneAgent **LOST**, `core-db-02` OneAgent 1.271 (too old), `core-db-01` disk at 91.5%. |
| **Payments Gateway** `payments` | 2 hosts, DC1 + DC2 | Node.js 16 past EOL → **fail**. 1 of 2 deployments followed by a problem within 4 h → 50% change failure rate → **fail**. `pay-02` runs OneAgent in INFRA_ONLY mode → **fail**. Its resolved and muted vulnerabilities are correctly ignored. |
| **Mobile Banking** `mobile` | 2 Windows hosts, DC1 + DC2 | `mb-02` CPU at 93% → **fail** (with an open RESOURCE_CONTENTION problem). Otherwise clean (.NET 10). |
| **Treasury** `treasury` | 2 hosts | Tagged `rmit-critical` in Dynatrace but **missing from the register** → governance **warn** (treated as critical, conservatively). |
| **Card Management** `cards` | none | Critical **in the register** but nothing is tagged in Dynatrace → governance **fail**. |
| HR portal `hrportal` | 1 host | **Not critical.** It has EOL Java, a 600 min outage and a critical CVE, and none of it may show up in results. |

Access review: `former.staff@bank.example` is on the leaver list but still has a Dynatrace account. The Cluster Admins group has 4 members (max 3).

## Automated tests

`go test ./...` runs everything in-process against the simulator, with no network or cluster needed:

* `internal/app/e2e_test.go` covers:
  * the expected outcome of every control and subject in the table above
  * metrics and events pushed to the ingest API, with no duplicate events on re-runs
  * a finding that resolves when the estate is fixed
  * the not-assessable path when AppSec is missing
  * 429 retries
  * the API with auth and scopes, the webhook → incident clock → draft report flow, and entity compliance
* `internal/connectors/dtmanaged/client_test.go` covers paging, `nextPageKey` rules, token and licence errors.
* `internal/evidence/vault_test.go` covers hash-chain verification, and detection of both payload and record tampering.

## Limits: what the simulator can't prove

The simulator is built from the public API documentation. It reproduces API shapes, not every detail of a real cluster. Before go-live, run Kawal against a real Managed environment (a non-production one is fine) and check:

* Field names and values on your cluster version: `softwareTechnologies`, `osVersion`, and OneAgent `availabilityState` values.
* How your teams actually record change tickets on deployment events (property name and format).
* Maintenance windows with recurring schedules. v1 only reads ONCE windows, and logs and skips the rest.
* Rate limits and response times on a large environment.
* The real problem-notification payload from your Custom Integration template.
