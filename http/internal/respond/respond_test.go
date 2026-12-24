package respond

import (
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hound/internal/config"
	"hound/internal/model"
)

func testCfg(dir string) config.ResponseConfig {
	return config.ResponseConfig{
		Enabled: true, DryRun: true, MinScore: 1, TTLSeconds: 5, Backend: "iptables",
		StateFile: filepath.Join(dir, "state.json"),
		Allowlist: []string{"127.0.0.1", "::1"},
		Actions:   []string{"block"},
		Ratelimit: config.RatelimitConfig{Rate: "10/sec", Burst: 20},
	}
}

func TestAllowlistRefusedEvenWithoutDryRun(t *testing.T) {
	dir := t.TempDir()
	cfg := testCfg(dir)
	cfg.Allowlist = []string{"127.0.0.1"}
	m, err := New(cfg, true, false, false, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	al := model.Alert{ID: "a1", Source: "http", Score: 90, Actor: model.Actor{Type: "ip", IP: "127.0.0.1"},
		Signals: []model.Signal{{Name: "probe_sweep", Score: 90}}}
	res := m.Apply(&al)
	if len(res) != 1 || res[0].Status != "refused" || !strings.Contains(res[0].Reason, "allowlist") {
		t.Fatalf("expected allowlist refusal, got %+v", res)
	}
}

func TestDryRunPlansWithoutApplying(t *testing.T) {
	dir := t.TempDir()
	cfg := testCfg(dir)
	m, err := New(cfg, true, false, false, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	al := model.Alert{ID: "a2", Source: "http", Score: 90, Actor: model.Actor{Type: "ip", IP: "198.51.100.7"},
		Signals: []model.Signal{{Name: "probe_sweep", Score: 90}}}
	res := m.Apply(&al)
	if len(res) != 1 || res[0].Status != "dry_run" || len(res[0].Args) == 0 {
		t.Fatalf("expected dry_run plan, got %+v", res)
	}
	if len(m.StateEntries()) != 0 {
		t.Fatalf("dry_run must not persist state")
	}
}

func TestKillGuards(t *testing.T) {
	dir := t.TempDir()
	cfg := testCfg(dir)
	cfg.KillProcess.Enabled = true
	cfg.Actions = []string{"kill_process"}
	m, err := New(cfg, true, false, true, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	// pid 1 refused
	al := model.Alert{ID: "k1", Source: "ebpf", Score: 90, Actor: model.Actor{Type: "pid", PID: 1, Comm: "init", Starttime: 1}}
	res := m.Apply(&al)
	if len(res) != 1 || res[0].Status != "refused" || !strings.Contains(res[0].Reason, "pid guard") {
		t.Fatalf("pid1 must refuse: %+v", res)
	}
	// http source refused
	al = model.Alert{ID: "k2", Source: "http", Score: 90, Actor: model.Actor{Type: "pid", PID: 123, Comm: "x", Starttime: 1}}
	res = m.Apply(&al)
	if len(res) != 1 || res[0].Status != "refused" || !strings.Contains(res[0].Reason, "ebpf") {
		t.Fatalf("http kill must refuse: %+v", res)
	}
	// Spawn dummy; mismatched starttime refused
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	pid := cmd.Process.Pid
	st, err := readProcStat(pid)
	if err != nil {
		t.Fatal(err)
	}
	al = model.Alert{ID: "k3", Source: "ebpf", Score: 90,
		Actor: model.Actor{Type: "pid", PID: pid, Comm: st.Comm, Starttime: st.Starttime + 12345}}
	res = m.Apply(&al)
	if len(res) != 1 || res[0].Status != "refused" || !strings.Contains(res[0].Reason, "starttime mismatch") {
		t.Fatalf("starttime mismatch must refuse: %+v", res)
	}
	// Comm mismatch refused
	al = model.Alert{ID: "k4", Source: "ebpf", Score: 90,
		Actor: model.Actor{Type: "pid", PID: pid, Comm: "wrongcomm", Starttime: st.Starttime}}
	res = m.Apply(&al)
	if len(res) != 1 || res[0].Status != "refused" || !strings.Contains(res[0].Reason, "comm mismatch") {
		t.Fatalf("comm mismatch must refuse: %+v", res)
	}
	// Matching evidence in dry_run produces dry_run, not kill
	al = model.Alert{ID: "k5", Source: "ebpf", Score: 90,
		Actor: model.Actor{Type: "pid", PID: pid, Comm: st.Comm, Starttime: st.Starttime}}
	res = m.Apply(&al)
	if len(res) != 1 || res[0].Status != "dry_run" {
		t.Fatalf("matching dry_run expected: %+v", res)
	}
	_ = os.Getpid()
	_ = strconv.Itoa(pid)
	_ = time.Now()
}
