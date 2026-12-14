package config

import (
	"path/filepath"
	"testing"
)

func TestExampleConfigsLoad(t *testing.T) {
	for _, f := range []string{"kawal.sim.yaml", "kawal.example.yaml"} {
		c, err := Load(filepath.Join("..", "..", "examples", f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if len(c.Dynatrace.Clusters) == 0 || c.Dynatrace.CriticalTag != "rmit-critical" {
			t.Errorf("%s: unexpected config %+v", f, c.Dynatrace)
		}
	}
}

func TestSecretResolve(t *testing.T) {
	t.Setenv("KAWAL_TEST_SECRET", "s3cret")
	if v, err := Secret("env:KAWAL_TEST_SECRET").Resolve(); err != nil || v != "s3cret" {
		t.Fatalf("env: %q %v", v, err)
	}
	if _, err := Secret("env:KAWAL_DOES_NOT_EXIST").Resolve(); err == nil {
		t.Fatal("missing env var should error")
	}
	if _, err := Secret("vault:secret/x").Resolve(); err == nil {
		t.Fatal("vault: is not supported yet and must error")
	}
}
