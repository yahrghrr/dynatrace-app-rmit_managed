// Package app wires collection, evaluation, evidence, storage and export
// into one run, and schedules runs.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/config"
	dt "github.com/yahrghrr/dynatrace-app-rmit_managed/internal/connectors/dtmanaged"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/controls"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/eol"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/evidence"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/export"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/store"
)

// App is the running Kawal instance.
type App struct {
	Cfg       *config.Config
	Pack      *controls.Pack
	Catalog   *eol.Catalog
	Vault     *evidence.Vault
	Store     *store.Store
	Collector *Collector
	Exporter  *export.Exporter
	Log       *slog.Logger

	runMu   sync.Mutex
	running bool
}

// ErrRunInProgress is returned when a run is already executing.
var ErrRunInProgress = errors.New("a run is already in progress")

// New builds an App from config.
func New(cfg *config.Config, log *slog.Logger) (*App, error) {
	pack, err := controls.LoadPack(cfg.PolicyPack)
	if err != nil {
		return nil, err
	}
	cat, err := eol.Load(cfg.EOLCatalog)
	if err != nil {
		return nil, fmt.Errorf("eol catalogue: %w", err)
	}
	vault, err := evidence.Open(cfg.Evidence.Dir, cfg.Evidence.SigningKeyFile, cfg.Evidence.NodeName)
	if err != nil {
		return nil, fmt.Errorf("evidence vault: %w", err)
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	httpc, err := dt.NewHTTPClient(cfg.Dynatrace.CACertFile, 60*time.Second)
	if err != nil {
		return nil, err
	}
	a := &App{Cfg: cfg, Pack: pack, Catalog: cat, Vault: vault, Store: st, Log: log,
		Collector: &Collector{Cfg: cfg, Vault: vault, HTTP: httpc, Log: log}}
	if ex := cfg.Dynatrace.Export; ex.Enabled {
		tok, err := ex.Token.Resolve()
		if err != nil {
			return nil, fmt.Errorf("export token: %w", err)
		}
		a.Exporter = &export.Exporter{
			Client:  &dt.Client{BaseURL: ex.URL, EnvID: ex.Environment, Token: tok, HTTP: httpc, Limiter: dt.NewLimiter(cfg.Dynatrace.RateLimitPerMinute)},
			Metrics: ex.Metrics, Events: ex.Events, PublicURL: cfg.PublicURL, Pack: pack,
		}
	}
	return a, nil
}

// SetHTTPClient overrides the HTTP client (tests).
func (a *App) SetHTTPClient(c *http.Client) {
	a.Collector.HTTP = c
	if a.Exporter != nil {
		a.Exporter.Client.HTTP = c
	}
}

// Running reports whether a run is in progress.
func (a *App) Running() bool {
	a.runMu.Lock()
	defer a.runMu.Unlock()
	return a.running
}

// Run performs one collect → evaluate → evidence → store → export cycle.
func (a *App) Run(ctx context.Context, trigger string) (*store.Run, error) {
	a.runMu.Lock()
	if a.running {
		a.runMu.Unlock()
		return nil, ErrRunInProgress
	}
	a.running = true
	a.runMu.Unlock()
	defer func() { a.runMu.Lock(); a.running = false; a.runMu.Unlock() }()

	run := &store.Run{ID: evidence.NewID("run_"), StartedAt: time.Now().UTC(), PackVersion: a.Pack.Version, Trigger: trigger, Counts: map[string]int{}}
	log := a.Log.With("run", run.ID)
	log.Info("run started", "trigger", trigger)

	snap, err := a.Collector.Collect(ctx, run.ID)
	if err != nil {
		run.Status, run.Error, run.FinishedAt = "error", err.Error(), time.Now().UTC()
		_, _ = a.Store.ApplyRun(run, nil, nil)
		return run, err
	}
	run.Sources = snap.Sources

	x := &controls.Ctx{Snap: snap, Catalog: a.Catalog, Now: snap.CollectedAt, DatacentreTag: a.Cfg.Dynatrace.DatacentreTagKey}
	var evals []controls.Evaluation
	for _, c := range a.Pack.Controls {
		if !c.IsEnabled() {
			continue
		}
		ev := controls.Evaluate(c, x, run.ID, a.Pack.Version)
		payload, _ := json.Marshal(map[string]any{"control": c, "evaluation": ev, "environments": snap.Environments})
		rec, err := a.Vault.Put(evidence.Meta{Kind: "evaluation", ControlID: c.ID, RunID: run.ID,
			Source: "kawal:evaluation:" + c.ID, Request: run.ID + "/" + c.ID, At: snap.CollectedAt}, payload)
		if err != nil {
			log.Error("evidence write failed", "control", c.ID, "err", err)
		} else {
			ev.EvidenceID = rec.ID
		}
		evals = append(evals, ev)
		run.Counts[ev.Status]++
	}
	run.Status, run.FinishedAt = "ok", time.Now().UTC()
	res, err := a.Store.ApplyRun(run, evals, snap)
	if err != nil {
		return run, fmt.Errorf("store: %w", err)
	}
	log.Info("run finished", "counts", run.Counts, "newFindings", len(res.NewFindings), "resolved", len(res.ResolvedFindings),
		"evidence", a.Vault.Count(), "took", run.FinishedAt.Sub(run.StartedAt).Round(time.Millisecond))

	if a.Exporter != nil {
		sent, err := a.Exporter.Push(ctx, evals, a.Store.Findings(store.FindingFilter{}), res.NewFindings)
		if len(sent) > 0 {
			_ = a.Store.MarkExported(sent)
		}
		if err != nil {
			log.Warn("export to Dynatrace failed", "err", err)
		} else {
			log.Info("exported to Dynatrace", "events", len(sent))
		}
	}
	return run, nil
}

// Loop runs on the configured interval until ctx is cancelled.
func (a *App) Loop(ctx context.Context) {
	if a.Cfg.Schedule.RunOnStart {
		if _, err := a.Run(ctx, "startup"); err != nil && !errors.Is(err, context.Canceled) {
			a.Log.Error("run failed", "err", err)
		}
	}
	t := time.NewTicker(time.Duration(a.Cfg.Schedule.Interval))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := a.Run(ctx, "schedule"); err != nil && !errors.Is(err, ErrRunInProgress) {
				a.Log.Error("run failed", "err", err)
			}
		}
	}
}
