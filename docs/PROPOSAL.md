# KAWAL — RMiT Compliance Analyzer for Dynatrace Managed

**Proposal · v0.1 · 26 Nov 2026**

> *Kawal* (Malay: to guard, to control — as in *kawal selia*, "regulatory supervision").
> A standalone service that reads Dynatrace Managed, adds the data Dynatrace doesn't see, checks it against Bank Negara Malaysia's **Risk Management in Technology (RMiT)** policy, and keeps the evidence auditors ask for.

---

## 1. Summary

| Question | Short answer |
|---|---|
| What can Dynatrace Managed alone give us? | Strong coverage of **availability, capacity, change correlation, monitoring coverage, software inventory/EOL, runtime vulnerabilities and incident timelines**. Weak or no coverage of **cryptography posture, privileged access, backup/DR proof, network devices without extensions, third-party contracts**. (§3) |
| Do we need custom agents if people won't install OneAgent? | **Not by default.** Use agentless options first: ActiveGate extensions, private synthetic monitors, the OpenTelemetry Collector, and direct pulls from ITSM, CMDB and scanners. Ship **one optional, read-only probe** (`kawal-probe`) only for the RMiT gaps nothing else covers: TLS/cipher posture, config baselines, backup and replication status. (§4) |
| What does the standalone server look like? Go with Caddy? | **Yes: a single Go binary with Caddy in front.** Caddy handles TLS from the bank's internal CA, mTLS for machine clients, security headers and access logs. Kawal does the collection, rules, evidence vault and API. Data goes in PostgreSQL, evidence files in WORM object storage. (§5) |
| How does Dynatrace get data back? | Four ways: **push** (metric, event and log ingest, so RMiT tiles work on classic dashboards and alerting), **scrape** (Prometheus `/metrics` through an ActiveGate extension), **webhook in** (Dynatrace problem notifications to Kawal, for the incident clock), and **REST** keyed by Dynatrace entity ID. (§6) |
| Why not a Dynatrace App? | **Managed doesn't have the platform** (Grail, DQL, AppEngine, Workflows, Notebooks are SaaS-only). A standalone service is the only option on Managed today. The connector layer is built so that it can later become a Dynatrace App if the bank moves to SaaS. (§9) |

---

## 2. Scope and assumptions

* **Regulation:** BNM RMiT, latest issued version. Controls are written in a **policy pack** (YAML plus expressions), so thresholds and paragraph references can change without code changes. This proposal names RMiT requirements by **domain**. Exact paragraph numbers and numeric thresholds (for example the 4-hour RTO for critical systems, cumulative unplanned downtime limits, and incident notification windows) **must be confirmed against the current RMiT text** by Compliance before go-live.
* **Platform:** Dynatrace **Managed**, one or more clusters, one or more environments per cluster. Environment API v1/v2, Configuration API v1, Settings 2.0 and the Cluster API are reachable from the bank network.
* **Out of scope:** replacing the SIEM, GRC tool or vulnerability scanner. Kawal **reads from** them and **links to** them.
* **Kawal must comply with RMiT itself**: read-only by default, least-privilege tokens, its own audit trail, hardened, and running inside the bank.

---

## 3. What's possible with Dynatrace Managed only

"Managed only" means collection uses only Dynatrace components: **OneAgent, ActiveGate (extensions, private synthetic locations, VMware/Kubernetes/cloud integrations), RUM JavaScript, and Dynatrace ingest APIs**. Kawal reads all of it through the APIs below.

### 3.1 Dynatrace Managed APIs Kawal reads

| API | Endpoint (per environment: `https://{cluster}/e/{env-id}`) | What Kawal uses it for | Token scope |
|---|---|---|---|
| Entities v2 | `/api/v2/entities`, `/api/v2/entityTypes` | Asset inventory: hosts, process groups, services, applications, synthetic monitors, plus OS, technology and version properties, tags, relationships (Smartscape) | `entities.read` |
| Metrics v2 | `/api/v2/metrics/query` | Capacity, utilisation, availability series, synthetic availability, NIC throughput | `metrics.read` |
| Problems v2 | `/api/v2/problems` | Incident timeline, availability impact, MTTR, root cause, evidence | `problems.read` |
| Events v2 | `/api/v2/events` | Deployment, config-change and maintenance events for change correlation | `events.read` |
| SLOs v2 | `/api/v2/slo` | Availability and performance objectives for critical systems | `slo.read` |
| Security problems v2 | `/api/v2/securityProblems` | Third-party/runtime/code-level vulnerabilities, Davis risk score, time open *(Application Security licence)* | `securityProblems.read` |
| Attacks v2 | `/api/v2/attacks` | Runtime Application Protection detections *(licence)* | `attacks.read` |
| Audit logs v2 | `/api/v2/auditlogs` | Who changed monitoring or alerting config (proves the monitoring wasn't tampered with) | `auditLogs.read` |
| Logs v2 | `/api/v2/logs/search`, `/aggregate` | Auth logs, change logs, backup job logs *if* ingested via OneAgent or log ingest | `logs.read` |
| Settings 2.0 | `/api/v2/settings/objects` | Maintenance windows, alerting profiles, management zones, anomaly-detection config | `settings.read` |
| Config v1 | `/api/config/v1/...` | Older config (alerting profiles, notifications) on older cluster versions | `ReadConfig` |
| Synthetic | `/api/v1/synthetic/monitors`, `/api/v2/synthetic/...` | External and internal availability of digital channels | `ReadSyntheticData` |
| RUM (USQL) | `/api/v1/userSessionQueryLanguage/table` | Customer-perceived availability and errors of internet/mobile banking | `DataExport` (USQL) |
| ActiveGates / network zones / extensions | `/api/v2/activeGates`, `/api/v2/networkZones`, `/api/v2/extensions` | Monitoring infrastructure health and coverage | `activeGates.read`, `networkZones.read`, `extensions.read` |
| OneAgents | `/api/v1/oneagents` | Agent version, monitoring mode, health | `DataExport` / `oneAgents.read` (version-dependent) |
| **Cluster API** (`https://{cluster}/api/...`) | `/api/cluster/v2/environments`, `/api/v1.0/onpremise/users`, `/groups`, cluster nodes | Environment list, Dynatrace user/group access review, cluster node health | Cluster API token (read-only) |

All calls follow `nextPageKey` pagination, back off on HTTP `429` using `Retry-After`, and stay under the cluster's configured rate limit. **Every response used for a finding is saved as evidence** (§5.4), because Dynatrace retention (for example ~10 days of PurePaths, ~35 days of RUM sessions, configurable logs) is **much shorter than audit look-back periods**.

### 3.2 RMiT controls with Managed-only data

Coverage: ● fully automatable · ◐ partial (needs a human or extra source to close) · ○ evidence support only

| RMiT domain | What Kawal checks | Dynatrace source | Coverage |
|---|---|---|---|
| **Technology operations: availability of critical systems** | Cumulative **unplanned** downtime per critical system over a rolling 12 months, measured against the RMiT limit. Planned work is excluded using maintenance windows. | Problems (`severityLevel=AVAILABILITY`, impacted entities), synthetic availability, SLOs, maintenance-window settings | ● |
| **DR / data-centre resilience** | Recovery time measured from real incidents (problem open to close) against RTO. Critical systems must have hosts in **≥2 data centres** (host groups, network zones, tags). DR drill events are recorded. | Problems, Entities (host group, network zone, tags), Events (`CUSTOM_ANNOTATION` "DR test") | ◐ (proof of a *successful* DR test still needs the DR runbook or backup tool) |
| **Capacity management** | Headroom thresholds (CPU, memory, disk, JVM/CLR), days until disk is full, peak-season trend | Metrics (`builtin:host.*`, `builtin:tech.jvm.*`) | ● |
| **Network resilience** | Real-time bandwidth-utilisation monitoring exists and alerts on over-utilisation (an explicit RMiT expectation). Retransmission and connectivity health per tier. | Host NIC metrics, network-zone health, **SNMP/Cisco/F5 extensions via ActiveGate** | ◐ (network devices need extensions) |
| **Change management** | Every deployment or process-version change matched to a change ticket ID in event properties. **Unauthorised change** = version changed with no matching event. Change failure rate = problems within N hours of a change. | Events v2 (deployment/config), process-group versions from Entities, Problems | ● with Dynatrace only for detection; ◐ for ticket matching (needs ITSM, §4) |
| **Patch and end-of-life management** | OS and runtime versions (Java, .NET, Node, IIS, Tomcat, DB clients) on critical systems compared with an **offline EOL catalogue**. Age of OneAgent versions. | Entities (`properties.softwareTechnologies`, `osVersion`, `installerVersion`), `/api/v1/oneagents` | ● |
| **Vulnerability management** | Open security problems by Davis risk level, **days open vs. remediation SLA**, exposure (public network, reachable data assets) | Security problems v2 | ● *(needs AppSec)* |
| **Security of digital services** | Customer-facing channels: availability, error rate, Apdex, attack detections | RUM/USQL, synthetic, Attacks v2 | ◐ |
| **Cybersecurity operations** | Attack detections, abnormal request volume (possible DDoS), auth-failure spikes in logs | Attacks v2, service metrics, Logs v2 | ◐ (the SIEM stays the system of record) |
| **Third-party service providers** | Availability and latency of external dependencies (payment gateways, credit bureaus, cloud APIs) seen as outbound service calls and synthetic checks | Entities (external/opaque services), service metrics, synthetic | ◐ (contracts and SLAs come from vendor management) |
| **Access control (of the monitoring platform)** | Dynatrace users and groups compared with HR/IAM leavers. Admin group membership. Config changes by person. | Cluster API (users/groups), Audit logs v2 | ◐ |
| **Monitoring coverage (supports every domain)** | % of critical-system hosts with full-stack OneAgent. Silent agents. Synthetic coverage of each digital channel. | Entities, OneAgents, Synthetic | ● |
| **Incident management and reporting to BNM** | A timeline per problem (detected, acknowledged, mitigated, resolved), a running clock against the notification deadline, and a **draft incident report** filled from problem evidence | Problems v2 + problem-notification webhook (§6.3) | ◐ (a human signs it off) |
| **Cryptography** | TLS certificate expiry on monitored endpoints | Synthetic HTTP monitors (certificate validation) | ○ (cipher/protocol posture needs the probe) |
| **Data loss prevention, technology audit** | Kawal *provides evidence* to these; it doesn't perform them | — | ○ |

**Bottom line:** using Dynatrace Managed alone, about **60% of the operational RMiT controls can be monitored continuously**. The rest are mostly *security posture* and *governance* evidence. Dynatrace doesn't collect that kind of data, so it has to come from elsewhere (§4).

---

## 4. Other data sources, and do we need custom agents?

### 4.1 Gaps that Dynatrace alone doesn't fill

| Gap | Why Dynatrace doesn't cover it |
|---|---|
| Change ticket approval and CAB evidence | Lives in ITSM (ServiceNow, Jira SM, BMC Helix) |
| Critical-system register, owners, data classification | Lives in the CMDB or GRC tool |
| TLS protocol and cipher posture, certificate inventory | Not collected (beyond synthetic expiry checks) |
| Privileged access (who logged in as root or DBA) | Only visible if auth logs are shipped to Dynatrace, and many banks route these only to the SIEM |
| Backup job success, replication lag, DR drill outcome | Lives in backup/storage tools (Commvault, Veeam, NetBackup, Data Guard, SRDF) |
| Infrastructure vulnerabilities (OS CVEs) | Lives in Tenable, Qualys or Rapid7. Dynatrace AppSec covers the application/runtime layer. |
| Hosts where OneAgent **isn't allowed** (mainframe-adjacent, appliances, vendor-sealed boxes, some core banking nodes) | No agent, so no data |

### 4.2 Collection options, ranked by preference

| # | Option | Agent on the host? | Good for | Notes |
|---|---|---|---|---|
| 1 | **Dynatrace ActiveGate Extensions 2.0** (SNMP, WMI, SQL, JMX, Prometheus, vendor packs) | **No**: remote from ActiveGate | Network devices, DBs, Windows without OneAgent, appliances | Data lands in Dynatrace, so Kawal reads it like any other metric. Uses the existing Dynatrace licence and team skills. |
| 2 | **Private synthetic locations** (HTTP and browser monitors) | No | Availability of channels and third-party APIs; TLS expiry | Measures what customers experience. Cheap to run. |
| 3 | **Direct API pulls by Kawal** (ITSM, CMDB, IAM/AD, scanners, backup tools, vCenter) | No | Ticket matching, critical-system register, privileged groups, OS CVEs, backup status | Read-only service accounts. No footprint on the monitored estate. |
| 4 | **OpenTelemetry Collector** (`hostmetrics`, `filelog`, `journald`, `k8s` receivers) | Yes, but it's **open source, CNCF-governed, and many bank security teams already accept it** | Hosts where OneAgent isn't approved, auth/audit log forwarding | Sends OTLP to **Dynatrace** (`/api/v2/otlp/...` via ActiveGate, depending on version) **and/or to Kawal**, with one config to switch. |
| 5 | **`kawal-probe`** (custom, optional) | Remote by default; can run on the host if needed | Only the RMiT gaps that 1–4 don't cover | See §4.3 |

**Recommendation:** we **don't need a custom host agent for the main use case.** Options 1–4 cover the "no OneAgent" situation using components that bank security and architecture teams already know. We do build **`kawal-probe`**, but as a small **read-only, mostly agentless scanner**, not an agent spread across the whole estate.

### 4.3 `kawal-probe`: a small probe only where needed

* **Single static Go binary**, about 15 MB, no runtime dependencies. Signed (cosign) with an SBOM published. FIPS 140-3 mode available (Go 1.24+ native FIPS module).
* **Default mode: remote/agentless.** It runs on 1–2 hardened jump hosts per zone and reaches targets over existing channels:
  * TLS scanner: protocol versions, cipher suites, certificate chain, expiry, key size, on every listening endpoint in the critical-system register.
  * Config baseline checks over SSH/WinRM using a **read-only** account: password policy, SSH root login, NTP sync and drift, audit daemon on, CIS-style checks for RMiT hardening.
  * Backup and DR collectors: plugins for backup-tool APIs, database replication-lag queries.
* **Optional on-host mode** for sealed zones that only allow outbound traffic: the same binary, run as a systemd/Windows service, no root needed for most checks, never opens a listening port.
* **Output is OTLP** (metrics plus logs with `kawal.*` attributes). Kawal ingests it, and it can also go to Dynatrace so the same facts show up there.
* **No remote command execution.** Check bundles are signed and pinned. The probe only reports.

### 4.4 Data-source map

```mermaid
flowchart LR
  subgraph Estate["Bank estate"]
    H1[Hosts with OneAgent]
    H2[Hosts without OneAgent]
    ND[Network devices / appliances]
    EP[Endpoints / channels]
  end

  subgraph DT["Dynatrace Managed cluster"]
    AG[ActiveGate<br/>Extensions 2.0 · Private Synthetic]
    ENV[(Environment<br/>APIs v1/v2)]
    CL[(Cluster API)]
  end

  subgraph Ext["Enterprise systems"]
    ITSM[ITSM<br/>change tickets]
    CMDB[CMDB / GRC<br/>critical-system register]
    IAM[AD / IAM]
    VS[Vuln scanner]
    BK[Backup / DR tools]
  end

  OTEL[OpenTelemetry<br/>Collector]
  PROBE[kawal-probe<br/>agentless scanner]
  K[[KAWAL]]

  H1 -- OneAgent --> ENV
  ND -- SNMP --> AG --> ENV
  EP -- synthetic --> AG
  H2 -- hostmetrics / logs --> OTEL
  OTEL -- OTLP --> ENV
  OTEL -- OTLP --> K
  PROBE -- TLS / SSH / WinRM read-only --> H2
  PROBE -- TLS --> EP
  PROBE -- OTLP --> K
  ENV -- REST pull --> K
  CL -- REST pull --> K
  ITSM & CMDB & IAM & VS & BK -- REST pull --> K
```

---

## 5. Standalone server architecture

### 5.1 Is it Go running Caddy?

**Yes, as two processes: Caddy in front and Kawal (Go) behind.** Here's why:

| Concern | Who handles it | Why |
|---|---|---|
| TLS certificates from the bank's internal CA, renewal, OCSP stapling | **Caddy** | Caddy's main strength. It can use internal ACME (e.g. step-ca or AD CS via ACME) or static certs in air-gapped zones. |
| mTLS for machine-to-machine API clients | **Caddy** | `client_auth` with a trust pool; Kawal then reads the verified client identity from headers |
| Security headers, compression, JSON access logs, request limits | **Caddy** | One place to configure and audit |
| Collection, rules engine, evidence vault, REST API, UI | **Kawal** (Go) | Domain logic. Plain `net/http`, no framework lock-in. |
| SSO for the UI (OIDC/SAML through the bank IdP, e.g. ADFS or Entra ID) | **Kawal** | Role mapping (auditor, control owner, admin) is part of the app |

> Alternative: Caddy can be **embedded** (Kawal built with `xcaddy` as a Caddy module) to ship one binary. That's tidy, but upgrades of the two get tied together. We recommend keeping them as separate processes and using plain Go TLS only for very small single-VM pilots.

**Why Go:** single static binary (easy to get through bank change control, works air-gapped), good concurrency for many paginated API pulls, strong standard library for HTTP/TLS/crypto, native FIPS 140-3 mode, and the same language for the probe. It also matches the Caddy and OpenTelemetry ecosystems.

### 5.2 Component view

```mermaid
flowchart TB
  subgraph Edge
    CADDY[Caddy<br/>TLS · mTLS · headers · access log]
  end

  subgraph Kawal["kawal (Go binary)"]
    direction TB
    API[REST API /api/v1<br/>OpenAPI 3.1]
    UI[Web UI<br/>embedded via go:embed]
    HOOK[Webhook receiver<br/>/hooks/dynatrace]
    OTLPR[OTLP receiver<br/>:4317 / :4318]
    PROM[/metrics<br/>Prometheus exposition/]

    subgraph Collect["Collection"]
      SCHED[Scheduler<br/>cron + rate limiter]
      DTC[dtmanaged connector<br/>env v2 · config v1 · settings · cluster]
      XC[Enterprise connectors<br/>ITSM · CMDB · IAM · scanner · backup]
    end

    NORM[Normaliser<br/>asset graph + facts]
    ENG[Control engine<br/>policy pack YAML + CEL]
    EVD[Evidence vault<br/>SHA-256 hash chain]
    RPT[Reporting<br/>audit packs · BNM incident draft]
    OUT[Dynatrace exporter<br/>metrics · events · logs ingest]
  end

  PG[(PostgreSQL<br/>facts · findings · history)]
  OBJ[(Object storage<br/>WORM / object-lock<br/>raw evidence)]
  VAULT[(Secrets<br/>HashiCorp Vault / CyberArk)]

  CADDY --> API & UI & HOOK
  SCHED --> DTC & XC
  DTC & XC & OTLPR & HOOK --> NORM --> ENG --> EVD
  DTC & XC --> EVD
  ENG --> PG
  EVD --> OBJ
  EVD --> PG
  ENG --> RPT
  ENG --> OUT
  ENG --> PROM
  DTC & XC -.-> VAULT
```

### 5.3 Deployment topology

```mermaid
flowchart LR
  subgraph MZ["Management / tooling zone"]
    LB[Internal LB / VIP]
    subgraph N1["kawal-01 (active)"]
      C1[Caddy] --> K1[kawal]
    end
    subgraph N2["kawal-02 (standby)"]
      C2[Caddy] --> K2[kawal]
    end
    PGP[(PostgreSQL primary)]
    PGS[(PostgreSQL replica)]
    S3[(S3-compatible<br/>object-lock storage)]
  end
  subgraph DTZ["Dynatrace zone"]
    DTM[Managed cluster nodes]
    DTAG[ActiveGates]
  end
  USERS[Auditors · Risk · Ops] --> LB --> C1 & C2
  K1 & K2 --> PGP
  PGP --> PGS
  K1 & K2 --> S3
  K1 -- HTTPS 443, read-only token --> DTM
  DTM -- problem webhook --> LB
  DTAG -- scrape /metrics --> LB
```

* **Sizing (pilot):** 2 × VM, 4 vCPU / 8 GB each. PostgreSQL 16, 4 vCPU / 16 GB / 500 GB. Object storage sized for evidence retention, which follows the bank's record policy (commonly **7 years**).
* **HA:** active/standby with leader election through a PostgreSQL advisory lock, so only one node runs the collection schedule while both serve the UI/API.
* **Runtime:** RHEL with systemd (default for bank VMs), or Podman/Kubernetes with Helm. Same binary either way.
* **Network:** outbound only to the Dynatrace cluster and enterprise APIs. Inbound only from users, Dynatrace webhooks and ActiveGate scrapes.

### 5.4 Evidence vault (what makes this an *audit* tool)

Each control evaluation stores:

```
evidence_id      ev_01JDK3…
control_id       RMIT-AVAIL-01
collected_at     2026-11-26T02:00:04Z
source           dynatrace:env-prod:/api/v2/problems?problemSelector=…
request_hash     sha256:…        # exact query issued
payload_ref      s3://kawal-evidence/2026/11/26/ev_01JDK3….json.zst
payload_sha256   sha256:…
prev_hash        sha256:…        # hash chain → tamper-evident
signed_by        kawal-01 (Ed25519, key in Vault)
```

Auditors can re-check any finding by matching the stored payload hash to the hash chain, even after Dynatrace has aged out the original data.

### 5.5 Repository layout

```
dynatrace-app-rmit_managed/
├── cmd/
│   ├── kawal/                 # server
│   └── kawal-probe/           # optional agentless probe
├── internal/
│   ├── connectors/
│   │   ├── dtmanaged/         # env v2, config v1, settings 2.0, cluster API
│   │   ├── itsm/  cmdb/  iam/  scanner/  backup/
│   │   └── otlp/              # OTLP receiver
│   ├── collect/               # scheduler, rate limiting, retries
│   ├── facts/                 # normalised asset graph & facts
│   ├── controls/              # policy-pack loader + CEL engine
│   ├── evidence/              # vault, hash chain, signing
│   ├── api/                   # REST handlers (oapi-codegen from api/openapi.yaml)
│   ├── export/                # Dynatrace ingest + Prometheus exposition
│   └── report/                # audit packs (PDF/XLSX), BNM incident draft
├── policy/rmit/               # control catalogue (YAML) — owned by Compliance
├── api/openapi.yaml
├── web/                       # UI (embedded)
├── deploy/
│   ├── caddy/Caddyfile
│   ├── systemd/
│   └── helm/
└── docs/
```

### 5.6 Examples

**Configuration (`kawal.yaml`)**

```yaml
dynatrace:
  clusters:
    - name: dc1-managed
      url: https://dynatrace.bank.internal
      cluster_token: vault:secret/kawal/dt/dc1/cluster   # read-only
      environments:
        - id: 3f1b…            # PROD
          token: vault:secret/kawal/dt/dc1/prod
          critical_system_tag: "rmit-critical"            # tag/MZ marking critical systems
  rate_limit_per_minute: 40
  export:
    enabled: true
    environment: 3f1b…
    token: vault:secret/kawal/dt/dc1/prod-ingest          # metrics/events/logs ingest only

sources:
  itsm:    { type: servicenow, url: https://bank.service-now.com, token: vault:… }
  cmdb:    { type: servicenow-cmdb, class: cmdb_ci_business_app, critical_field: u_rmit_critical }
  scanner: { type: tenable-sc, url: https://tenable.bank.internal, token: vault:… }

policy_pack: /etc/kawal/policy/rmit
evidence:
  store: s3://kawal-evidence
  object_lock: compliance
  retention: 7y
```

**A control in the policy pack (`policy/rmit/patch-eol-01.yaml`)**

```yaml
id: RMIT-PATCH-EOL-01
title: No end-of-life software on critical systems
domain: Technology Operations › Patch and EOL Management
rmit_ref: "Patch & EOL management — ¶ TBC by Compliance"
severity: high
schedule: "0 2 * * *"
scope:
  entities: 'type(PROCESS_GROUP),tag("rmit-critical")'
facts:
  - dt.process_group.software_technologies
  - dt.host.os_version
  - catalog.eol            # offline endoflife snapshot, updated monthly
rule: |
  entity.technologies.all(t,
    !eol.isPast(t.type, t.version) || exceptions.approved(entity.id, t))
on_fail:
  finding: "{{t.type}} {{t.version}} on {{entity.name}} is past EOL ({{eol.date}})"
  push_to_dynatrace: event   # CUSTOM_INFO on the entity
```

**Dynatrace connector: paginated entity read**

```go
func (c *Client) Entities(ctx context.Context, selector, fields string, fn func(Entity) error) error {
	q := url.Values{
		"entitySelector": {selector},
		"fields":         {fields}, // e.g. "+properties.softwareTechnologies,+tags"
		"from":           {"now-72h"},
		"pageSize":       {"500"},
	}
	for {
		var page entitiesPage
		if err := c.get(ctx, "/api/v2/entities", q, &page); err != nil { // Authorization: Api-Token …
			return err
		}
		for _, e := range page.Entities {
			if err := fn(e); err != nil {
				return err
			}
		}
		if page.NextPageKey == "" {
			return nil
		}
		q = url.Values{"nextPageKey": {page.NextPageKey}} // DT v2: nextPageKey must be sent alone
	}
}
```

**Caddyfile**

```caddyfile
{
	admin off
	auto_https disable_redirects
}

# Human UI + Dynatrace webhooks (OIDC + bearer tokens handled by kawal)
kawal.bank.internal {
	tls /etc/kawal/tls/ui.crt /etc/kawal/tls/ui.key
	encode zstd gzip
	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
		X-Content-Type-Options nosniff
		X-Frame-Options DENY
		Referrer-Policy no-referrer
		-Server
	}
	request_body { max_size 5MB }
	reverse_proxy 127.0.0.1:8080
	log {
		output file /var/log/caddy/kawal-ui.json
		format json
	}
}

# Machine API — mutual TLS required
kawal-api.bank.internal:8443 {
	tls /etc/kawal/tls/api.crt /etc/kawal/tls/api.key {
		client_auth {
			mode require_and_verify
			trust_pool file /etc/kawal/tls/clients-ca.pem
		}
	}
	reverse_proxy 127.0.0.1:8080 {
		header_up X-Client-Cert-Subject {tls_client_subject}
	}
	log {
		output file /var/log/caddy/kawal-api.json
		format json
	}
}
```

---

## 6. API layers so Dynatrace can use Kawal's data

Four integration paths. Use whichever fits each use case. They all share the same data model, keyed by **Dynatrace entity ID**, so it joins cleanly with Smartscape.

```mermaid
sequenceDiagram
  autonumber
  participant DT as Dynatrace Managed
  participant AG as ActiveGate
  participant K as Kawal

  Note over K,DT: A — Push (Kawal → Dynatrace ingest APIs)
  K->>DT: POST /api/v2/metrics/ingest  (rmit.* metrics, dt.entity.* dims)
  K->>DT: POST /api/v2/events/ingest   (CUSTOM_INFO / ERROR_EVENT on entity)
  K->>DT: POST /api/v2/logs/ingest     (findings as structured logs)

  Note over AG,K: B — Scrape (Dynatrace pulls)
  AG->>K: GET /metrics  (Extensions 2.0 Prometheus data source)
  AG->>K: GET /api/v1/health (synthetic HTTP monitor)

  Note over DT,K: C — Webhook (Dynatrace → Kawal)
  DT->>K: POST /hooks/dynatrace/problems (problem notification)
  K-->>DT: 202 Accepted → starts BNM incident clock

  Note over DT,K: D — REST on demand
  DT->>K: GET /api/v1/entities/{dtEntityId}/compliance (custom ext / links)
```

### 6.1 A: Push into Dynatrace (recommended default)

The best fit for Managed. Classic dashboards, alerting profiles, Davis and management zones all work on **ingested metrics and events**, so RMiT posture appears next to operational data without changing anything in Dynatrace.

**Metrics** (line protocol, `metrics.ingest` scope)

```
rmit.control.status,control=RMIT-PATCH-EOL-01,domain=patch_eol,dt.entity.process_group=PROCESS_GROUP-9A1B… 0
rmit.findings.open,severity=high,domain=availability gauge,12
rmit.availability.unplanned_downtime_minutes,system=ibanking,dt.entity.service=SERVICE-5C2E… gauge,95
rmit.availability.downtime_budget_remaining_pct,system=ibanking gauge,60.4
rmit.vuln.sla_breached,risk=critical gauge,3
rmit.posture.score,domain=overall gauge,87.5
```

**Events** (`events.ingest` scope). They attach to the entity and show up on its page and in problems:

```json
{
  "eventType": "CUSTOM_INFO",
  "title": "RMiT: EOL runtime detected (Java 8u202)",
  "entitySelector": "type(PROCESS_GROUP),entityId(PROCESS_GROUP-9A1B…)",
  "properties": {
    "rmit.control": "RMIT-PATCH-EOL-01",
    "rmit.severity": "high",
    "kawal.finding": "https://kawal.bank.internal/findings/fn_01JDK…",
    "kawal.evidence_sha256": "sha256:…"
  }
}
```

Set `eventType: ERROR_EVENT` for controls marked `raise_problem: true` (for example, a critical system that has used **>80% of its downtime budget**). Davis then opens a problem and existing alerting and on-call routing handle it.

**Optional writes (off by default, each needs approval):** tagging entities with `rmit-critical` from the CMDB register via `/api/v2/tags`, so Dynatrace and the CMDB agree on which systems are critical.

### 6.2 B: Dynatrace pulls from Kawal

| Mechanism | Endpoint on Kawal | Use |
|---|---|---|
| **Extensions 2.0 Prometheus data source** on ActiveGate | `GET /metrics` | Alternative to push when the bank prefers that Dynatrace pulls (no ingest token on Kawal) |
| **Synthetic HTTP monitor** | `GET /api/v1/health`, `GET /api/v1/posture/summary` | Monitors Kawal itself, which RMiT expects for compliance tooling too. Can assert on JSON content. |
| **Custom Extensions 2.0 (Python data source)** | `GET /api/v1/...` | Richer pulls where the cluster version supports Python extensions |

### 6.3 C: Webhooks from Dynatrace into Kawal

Set up a **Custom Integration** problem notification in Dynatrace that POSTs to `https://kawal.bank.internal/hooks/dynatrace/problems` with a bearer token header. Payload template:

```json
{
  "problemId": "{PID}",
  "displayId": "{ProblemID}",
  "state": "{State}",
  "severity": "{ProblemSeverity}",
  "impact": "{ProblemImpact}",
  "title": "{ProblemTitle}",
  "url": "{ProblemURL}",
  "tags": "{Tags}",
  "impactedEntities": {ImpactedEntities}
}
```

When the problem affects a critical system, Kawal starts the **incident clock** and pre-fills the regulator notification draft. That gives exact detection timestamps that can be defended in front of BNM.

### 6.4 D: Kawal REST API (`/api/v1`, OpenAPI 3.1)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/posture/summary` | Overall and per-domain scores, open findings by severity |
| GET | `/api/v1/controls` · `/controls/{id}` · `/controls/{id}/evaluations` | Control catalogue and evaluation history |
| GET | `/api/v1/findings?status=&severity=&domain=&dtEntityId=` | Findings, filterable by Dynatrace entity |
| PATCH | `/api/v1/findings/{id}` | Accept risk, assign, add comment (audited) |
| GET | `/api/v1/entities/{dtEntityId}/compliance` | **All RMiT findings for one Dynatrace entity**, for links from Dynatrace |
| GET | `/api/v1/systems` · `/systems/{id}/availability?from=&to=` | Critical-system register and rolling downtime vs. budget |
| GET | `/api/v1/incidents` · `/incidents/{id}/report` | Incident timelines and the BNM notification draft |
| GET | `/api/v1/evidence/{id}` · `/evidence/{id}/verify` | Evidence payload and hash-chain verification |
| POST | `/api/v1/reports/audit-pack` | Build a signed audit pack (PDF + XLSX + raw evidence) for a period |
| POST | `/hooks/dynatrace/problems` | Webhook receiver (§6.3) |
| — | `:4317` / `:4318` | OTLP receiver for the probe and OTel Collector |
| GET | `/metrics` · `/healthz` · `/readyz` | Prometheus exposition, health checks |

**Auth:** API tokens with scopes (`findings.read`, `findings.write`, `evidence.read`, `reports.create`, `hooks.ingest`), in a format similar to Dynatrace's, plus mTLS on the machine endpoint and OIDC for people. All calls are audited by Kawal.

**Example response:** `GET /api/v1/entities/SERVICE-5C2E…/compliance`

```json
{
  "dtEntityId": "SERVICE-5C2E…",
  "system": { "id": "ibanking", "name": "Internet Banking", "critical": true },
  "score": 72,
  "controls": [
    { "id": "RMIT-AVAIL-01", "status": "warn",
      "detail": "Unplanned downtime 95 min of 240 min budget (rolling 12m)" },
    { "id": "RMIT-PATCH-EOL-01", "status": "fail",
      "detail": "Java 8u202 past EOL on 2 process groups",
      "finding": "fn_01JDK…", "evidence": "ev_01JDK3…" },
    { "id": "RMIT-CHG-02", "status": "pass" }
  ],
  "evaluatedAt": "2026-11-26T02:00:41Z"
}
```

---

## 7. Securing Kawal itself

* **Read-only Dynatrace tokens** for collection. A **separate** ingest-only token for export. Cluster token with read-only scopes. All secrets in Vault/CyberArk, rotated, never on disk.
* **Least privilege for people:** roles `viewer`, `control-owner`, `auditor` (read plus evidence verification), `admin`. Risk acceptance needs maker-checker approval.
* **Own audit trail:** every API call, login, risk acceptance and policy-pack change is logged and also sent as logs to Dynatrace/SIEM.
* **Supply chain:** reproducible builds, SBOM, signed binaries and containers, dependency scanning in CI, FIPS 140-3 build option.
* **Policy pack under change control:** Compliance owns the YAML in Git. Changes go through pull requests with review, and Kawal records the pack version with every evaluation.

---

## 8. Delivery plan

| Phase | Duration (indicative) | Outcome |
|---|---|---|
| **0 · Discovery** | 2 weeks | Confirm RMiT paragraphs and thresholds with Compliance. Agree the critical-system register source. Check Managed cluster versions and licences (AppSec, log monitoring). Get tokens issued. |
| **1 · MVP: Managed only** | 6–8 weeks | Kawal + Caddy on 2 VMs. Dynatrace Managed connector. ~12 controls (availability budget, capacity, monitoring coverage, EOL, AppSec SLA, change detection, DT access review). Evidence vault. Push metrics and events to Dynatrace. Basic UI. |
| **2 · Enterprise sources** | 6 weeks | ITSM change matching, CMDB register sync, IAM leavers, vulnerability scanner. Problem webhook and incident clock with BNM draft. REST API v1 published. |
| **3 · Gap coverage** | 6 weeks | `kawal-probe` (TLS posture, config baseline, backup/DR collectors). OTel Collector pattern for non-OneAgent hosts. Network-device extensions. |
| **4 · Assurance** | 4 weeks | Audit packs, board-level reporting, internal audit walkthrough, pen-test of Kawal, production hand-over. |

**MVP success criteria:** the RMiT availability, patch/EOL and monitoring-coverage controls are evaluated daily for every critical system. Results appear on a Dynatrace classic dashboard through ingested `rmit.*` metrics. Internal Audit can verify any finding back to its original Dynatrace payload.

---

## 9. Risks, open questions and future path

| Item | Notes / mitigation |
|---|---|
| RMiT text and thresholds | Kept as parameters in the policy pack. Compliance signs off each control definition. |
| Dynatrace data retention is shorter than audit periods | The evidence vault snapshots everything used for a finding (§5.4) |
| Managed API rate limits on large environments | Incremental pulls (`from=` last run), entity caching, scheduling outside peak hours, per-environment limiter |
| Managed features vary by cluster version | Version is detected at start-up. Connectors fall back from Settings 2.0 to Config v1 and check which scopes are available. |
| AppSec / log monitoring licences may not be in place | Those controls are marked "not assessable (no source)" instead of "pass" |
| Critical systems defined inconsistently | The CMDB is the source of truth. Kawal flags differences between CMDB and Dynatrace tags as a finding. |
| **Future: Dynatrace SaaS migration** | Connector interface is abstracted. A `dtsaas` connector using DQL/Grail can replace `dtmanaged`, and the UI can be rebuilt as a Dynatrace App while the control engine and policy pack stay as they are. |
| **Future: other regulators** | The same engine with other packs: MAS TRM (SG), OJK (ID), BSP Circular 982 (PH), DORA (EU) |

---

## 10. Name

**Recommended: KAWAL**. It's short, local, and means *to guard/control*. It also connects to *kawal selia* (regulatory supervision), which BNM stakeholders will recognise.

| Candidate | Meaning | Remarks |
|---|---|---|
| **Kawal** ✅ | Guard / control (Malay) | Recommended. Product: *Kawal*; probe: *kawal-probe*; metrics prefix `rmit.*` |
| Tegar | Steadfast, resilient (Malay) | Fits the operational-resilience theme |
| Pantau | Monitor, observe (Malay) | Descriptive, but sounds more like monitoring than compliance |
| Tiang | Pillar | Suits a "pillars of RMiT" framing |
| RiskLens | — | Neutral English option. Likely trademark conflicts. |

*(Run a trademark and internal-naming check before external use.)*
