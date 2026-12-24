package engine

import (
	"fmt"
	"testing"
	"time"

	"hound/internal/model"
)

func httpEv(ts time.Time, ip, path string, status int, keys []string, user, pass string) model.Event {
	return model.Event{
		Timestamp: ts, Source: "http", IP: ip, UAFamily: "python", UA: "python-requests",
		Method: "GET", Path: path, QueryKeys: keys, Status: status,
		UsernameHash: user, PasswordHash: pass,
		RawLine: fmt.Sprintf("GET %s %d", path, status),
	}
}

func hasSignal(al model.Alert, name string) bool {
	for _, s := range al.Signals {
		if s.Name == name {
			return true
		}
	}
	return false
}

func TestProbeSweepAttackAndBenign(t *testing.T) {
	base := time.Now().UTC()
	eng := New(70, 10, 3)
	var got *Detection
	for i := 1; i <= 15; i++ {
		ev := httpEv(base.Add(time.Duration(i)*10*time.Millisecond), "203.0.113.10",
			fmt.Sprintf("/item/%d", i), 404, []string{"id"}, "", "")
		if d := eng.Observe(ev); d != nil {
			got = d
		}
	}
	if got == nil || !hasSignal(got.Alert, "probe_sweep") {
		t.Fatalf("expected probe_sweep alert, got %+v", got)
	}

	benign := New(70, 10, 3)
	paths := []string{"/", "/about", "/docs", "/pricing", "/contact", "/blog", "/faq", "/terms", "/privacy", "/status"}
	for i, p := range paths {
		ev := httpEv(base.Add(time.Duration(i)*200*time.Millisecond), "198.51.100.7", p, 200, nil, "", "")
		if d := benign.Observe(ev); d != nil && d.Alert.Score >= 70 {
			t.Fatalf("benign traffic alerted: %+v", d.Alert)
		}
	}
}

func TestErrorLearningAttack(t *testing.T) {
	base := time.Now().UTC()
	eng := New(70, 10, 3)
	var got *Detection
	seq := []struct {
		status int
		path   string
		keys   []string
	}{
		{400, "/search", []string{"q"}},
		{404, "/search", []string{"id"}},
		{401, "/search", []string{"user"}},
		{403, "/search", []string{"filter"}},
		{200, "/search", []string{"sort"}},
	}
	idx := 0
	for round := 0; round < 3; round++ {
		for _, s := range seq {
			idx++
			ev := httpEv(base.Add(time.Duration(idx)*50*time.Millisecond), "203.0.113.10", s.path, s.status, s.keys, "", "")
			if d := eng.Observe(ev); d != nil {
				got = d
			}
		}
	}
	if got == nil || !hasSignal(got.Alert, "error_learning") {
		t.Fatalf("expected error_learning alert, got %+v", got)
	}
}

func TestCredVelocityAttack(t *testing.T) {
	base := time.Now().UTC()
	eng := New(70, 10, 3)
	var got *Detection
	for i := 1; i <= 8; i++ {
		ev := httpEv(base.Add(time.Duration(i)*80*time.Millisecond), "203.0.113.10", "/login", 401,
			[]string{"username", "password"}, fmt.Sprintf("u%d", i%4), fmt.Sprintf("p%d", i%4))
		if d := eng.Observe(ev); d != nil {
			got = d
		}
	}
	if got == nil || !hasSignal(got.Alert, "cred_velocity") {
		t.Fatalf("expected cred_velocity alert, got %+v", got)
	}
}

func TestSingleRequestWarmupNeverAlerts(t *testing.T) {
	eng := New(1, 10, 3)
	ev := httpEv(time.Now().UTC(), "203.0.113.10", "/", 200, nil, "", "")
	if d := eng.Observe(ev); d != nil {
		t.Fatalf("single request must not alert: %+v", d.Alert)
	}
}

func TestEBPFSignals(t *testing.T) {
	base := time.Now().UTC()
	eng := New(50, 5, 2)
	var got *Detection
	ev := model.Event{Timestamp: base, Source: "ebpf", PID: 4242, Comm: "scanner", EventType: "execve"}
	if d := eng.Observe(ev); d != nil {
		got = d
	}
	for i := 0; i < 12; i++ {
		e := model.Event{Timestamp: base.Add(time.Duration(i+1) * 30 * time.Millisecond), Source: "ebpf",
			PID: 4242, Comm: "scanner", EventType: "connect", DestIP: "203.0.113.10", DestPort: 8000 + i%4}
		if d := eng.Observe(e); d != nil {
			got = d
		}
	}
	if got == nil || !hasSignal(got.Alert, "probe_sweep") || !hasSignal(got.Alert, "error_learning") || !hasSignal(got.Alert, "cred_velocity") {
		t.Fatalf("expected all ebpf signals, got %+v", got)
	}
	if len(got.Alert.RecommendedActions) == 0 || got.Alert.RecommendedActions[0] != "kill_process" {
		t.Fatalf("ebpf alert must recommend kill_process: %+v", got.Alert.RecommendedActions)
	}
}
