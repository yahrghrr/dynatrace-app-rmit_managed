#!/usr/bin/env bash
# Runs the Dynatrace Managed simulator and Kawal side by side, then walks
# through the main flows with curl. Ctrl-C stops both.
set -euo pipefail
cd "$(dirname "$0")/.."
go build -trimpath -o bin/ ./cmd/...
rm -rf data/sim && mkdir -p data

bin/dtsim -listen 127.0.0.1:9443 & SIM=$!
bin/kawal serve -config examples/kawal.sim.yaml 2> data/kawal-demo.log & KAWAL=$!
trap 'kill $SIM $KAWAL 2>/dev/null' EXIT

T='Authorization: Bearer kawal-demo-token'
until curl -sf -H "$T" localhost:8080/readyz >/dev/null; do sleep 0.5; done

echo; echo "== Posture"
curl -s -H "$T" localhost:8080/api/v1/posture/summary | python3 scripts/demo_fmt.py posture

echo; echo "== Open findings"
curl -s -H "$T" "localhost:8080/api/v1/findings?status=open" | python3 scripts/demo_fmt.py findings

echo; echo "== Dynatrace opens a problem on Internet Banking → webhook → incident clock"
curl -s -XPOST localhost:9443/_sim/problems -d '{"title":"Internet Banking login failures","entities":["ib-app-01","ibanking-frontend"]}'; echo
INC=$(curl -s -H "$T" localhost:8080/api/v1/incidents | python3 scripts/demo_fmt.py incident)
echo; echo "== Draft regulator notification (first lines)"
curl -s -H "$T" localhost:8080/api/v1/incidents/$INC/report | head -16

echo; echo "== What Kawal pushed into Dynatrace"
curl -s localhost:9443/_sim/ingested | python3 scripts/demo_fmt.py ingested

echo; echo "== Evidence chain"
curl -s -H "$T" localhost:8080/api/v1/evidence/verify | python3 scripts/demo_fmt.py verify

echo
echo "UI:        http://127.0.0.1:8080/   (token: kawal-demo-token)"
echo "Simulator: http://127.0.0.1:9443/   (POST /_sim/problems to raise more problems)"
echo "Ctrl-C to stop."
wait
