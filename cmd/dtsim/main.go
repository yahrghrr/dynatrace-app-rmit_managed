// Command dtsim runs the Dynatrace Managed simulator used to develop,
// demonstrate and test Kawal without a Managed cluster.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/sim"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:9443", "listen address")
	pageSize := flag.Int("max-page-size", 5, "cap pageSize to force nextPageKey pagination")
	rl := flag.Int("rate-limit-every", 0, "return HTTP 429 on every Nth request (0 = off)")
	retry := flag.Int("retry-after", 1, "Retry-After seconds on 429")
	noAppSec := flag.Bool("no-appsec", false, "simulate an environment without the Application Security licence")
	hook := flag.String("webhook-url", "http://127.0.0.1:8080/hooks/dynatrace/problems", "where problem notifications are sent")
	hookTok := flag.String("webhook-token", "sim-webhook-token", "bearer token for problem notifications")
	verbose := flag.Bool("v", false, "log every request")
	flag.Parse()

	lv := slog.LevelInfo
	if *verbose {
		lv = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
	s := sim.New(sim.NewEstate(time.Now()), sim.Options{
		MaxPageSize: *pageSize, RateLimitEvery: *rl, RetryAfterSeconds: *retry, NoAppSec: *noAppSec,
		WebhookURL: *hook, WebhookToken: *hookTok, Logger: log,
	})
	fmt.Fprintf(os.Stderr, `Dynatrace Managed simulator
  cluster URL     http://%s
  environment     %s
  read token      %s
  ingest token    %s
  cluster token   %s
  webhooks to     %s
`, *addr, sim.EnvID, sim.ReadToken, sim.IngestToken, sim.ClusterToken, *hook)
	srv := &http.Server{Addr: *addr, Handler: s, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
}
