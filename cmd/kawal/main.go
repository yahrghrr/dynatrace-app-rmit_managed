// Command kawal is the RMiT compliance analyzer for Dynatrace Managed.
//
//	kawal serve     -config kawal.yaml   # API + UI + scheduler
//	kawal run-once  -config kawal.yaml   # one collection/evaluation, print results
//	kawal verify    -config kawal.yaml   # verify the whole evidence chain
//	kawal check-pack -pack policy/rmit   # validate a policy pack
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/api"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/app"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/config"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/controls"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/store"
)

func main() {
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "run-once":
		err = runOnce(args)
	case "verify":
		err = verify(args)
	case "check-pack":
		err = checkPack(args)
	case "version":
		fmt.Println("kawal", api.Version)
	default:
		err = fmt.Errorf("unknown command %q (serve, run-once, verify, check-pack, version)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kawal:", err)
		os.Exit(1)
	}
}

func setup(args []string, name string) (*app.App, *slog.Logger, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	cfgPath := fs.String("config", "kawal.yaml", "path to kawal.yaml")
	level := fs.String("log-level", "info", "debug, info, warn, error")
	_ = fs.Parse(args)
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(*level))
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return nil, nil, err
	}
	a, err := app.New(cfg, log)
	return a, log, err
}

func serve(args []string) error {
	a, log, err := setup(args, "serve")
	if err != nil {
		return err
	}
	srv, err := api.New(a, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hs := &http.Server{Addr: a.Cfg.Listen, Handler: srv, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute}
	go a.Loop(ctx)
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = hs.Shutdown(sh)
	}()
	log.Info("kawal listening", "addr", a.Cfg.Listen, "pack", a.Pack.Version, "controls", len(a.Pack.Controls))
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runOnce(args []string) error {
	a, _, err := setup(args, "run-once")
	if err != nil {
		return err
	}
	run, err := a.Run(context.Background(), "cli")
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "CONTROL\tSTATUS\tSUMMARY\n")
	for _, e := range a.Store.LatestEvaluations() {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", e.ControlID, strings.ToUpper(e.Status), e.Summary)
	}
	tw.Flush()
	p := controls.ComputePosture(a.Store.LatestEvaluations())
	open := a.Store.Findings(store.FindingFilter{Status: store.FindingOpen})
	fmt.Printf("\nrun %s: posture score %.1f, %d open findings, %d evidence records\n", run.ID, p.Overall, len(open), a.Vault.Count())
	return nil
}

func verify(args []string) error {
	a, _, err := setup(args, "verify")
	if err != nil {
		return err
	}
	n, probs := a.Vault.VerifyAll()
	if len(probs) > 0 {
		for _, p := range probs {
			fmt.Println("FAIL", p)
		}
		return fmt.Errorf("evidence chain: %d problems in %d records", len(probs), n)
	}
	fmt.Printf("evidence chain OK: %d records verified\n", n)
	return nil
}

func checkPack(args []string) error {
	fs := flag.NewFlagSet("check-pack", flag.ExitOnError)
	dir := fs.String("pack", "policy/rmit", "policy pack directory")
	_ = fs.Parse(args)
	p, err := controls.LoadPack(*dir)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "ID\tSEVERITY\tCHECK\tSOURCES\n")
	for _, c := range p.Controls {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.ID, c.Severity, c.Check, strings.Join(c.Sources, ","))
	}
	tw.Flush()
	fmt.Printf("\npack %s OK: %d controls (version %s)\n", *dir, len(p.Controls), p.Version)
	return nil
}
