# Kawal — RMiT Compliance Analyzer for Dynatrace Managed

Standalone Go service (behind Caddy) that reads Dynatrace Managed APIs, adds enterprise and agentless sources, checks the data against BNM RMiT controls, keeps tamper-evident evidence, and publishes results back to Dynatrace.

See **[docs/PROPOSAL.md](docs/PROPOSAL.md)** for the full proposal.
