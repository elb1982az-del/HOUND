package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDefaultsAndOverrides(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Threshold != 70 || cfg.WindowSeconds != 10 || cfg.Response.TTLSeconds != 600 || cfg.Response.Backend != "auto" {
		t.Fatalf("bad defaults: %+v", cfg)
	}
	if len(cfg.Response.Allowlist) < 2 || cfg.Response.Allowlist[0] != "127.0.0.1" {
		t.Fatalf("default allowlist: %+v", cfg.Response.Allowlist)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte(`{
		"threshold": 55,
		"window_seconds": 3.5,
		"response": {"enabled": true, "dry_run": true, "ttl_seconds": 12, "backend": "iptables", "allowlist": ["127.0.0.1", "198.51.100.7"]},
		"export": {"evidence_dir": "/tmp/ev", "webhook": {"enabled": true, "url": "http://127.0.0.1:9/x", "retries": 1, "secret": "s"}}
	}`), 0644)
	cfg, err = Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Threshold != 55 || cfg.WindowSeconds != 3.5 || !cfg.Response.Enabled || !cfg.Response.DryRun || cfg.Response.TTLSeconds != 12 {
		t.Fatalf("override failed: %+v", cfg)
	}
	if cfg.Response.Allowlist[1] != "198.51.100.7" || cfg.Export.EvidenceDir != "/tmp/ev" || !cfg.Export.Webhook.Enabled || cfg.Export.Webhook.Retries != 1 {
		t.Fatalf("nested override failed: %+v", cfg)
	}
	if cfg.Response.Ratelimit.Burst != 20 || cfg.Export.Syslog.Facility != "local0" {
		t.Fatalf("defaults not filled: %+v", cfg)
	}
}
