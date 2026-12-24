package export

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"hound/internal/config"
	"hound/internal/model"
)

func sampleAlert() model.Alert {
	now := time.Now().UTC().Format(time.RFC3339)
	return model.Alert{
		Schema: "hound.alert.v1", ID: "test-alert-1", Timestamp: now, Source: "http",
		Actor: model.Actor{Type: "ip", IP: "203.0.113.10", UAFamily: "python"},
		Signals: []model.Signal{{Name: "probe_sweep", Score: 40, Details: map[string]any{}}, {Name: "cred_velocity", Score: 40, Details: map[string]any{}}},
		Score: 80, Threshold: 70, Window: model.Window{Start: now, End: now, Seconds: 1},
		EvidenceRef: "/tmp/evidence/test.json", RecommendedActions: []string{"block", "drop_session"},
	}
}

func sampleEvidence(a model.Alert) model.EvidenceRecord {
	return model.EvidenceRecord{Schema: "hound.evidence.v1", AlertID: a.ID, Source: a.Source, Timestamp: a.Timestamp, Actor: a.Actor, Signals: a.Signals, Score: a.Score, Window: a.Window}
}

func TestFail2banLineMatchesFilterRegex(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "fail2ban.log")
	cfg := config.Default()
	cfg.Export.Fail2ban = config.Fail2banConfig{Enabled: true, LogFile: logFile}
	m := New(cfg.Export, nil)
	a := sampleAlert()
	m.Dispatch(a, sampleEvidence(a))
	m.Close()
	b, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(b))
	// Read shipped failregex and substitute <HOST>.
	fr, err := os.ReadFile("../../../../examples/fail2ban/filter.d/hound.conf")
	if err != nil {
		t.Skipf("shipped filter not found yet: %v", err)
	}
	var pat string
	for _, l := range strings.Split(string(fr), "\n") {
		if strings.HasPrefix(l, "failregex") {
			pat = strings.TrimSpace(strings.TrimPrefix(l, "failregex"))
			pat = strings.TrimPrefix(pat, "=")
			pat = strings.TrimSpace(pat)
		}
	}
	if pat == "" {
		t.Fatal("no failregex in filter")
	}
	pat = strings.ReplaceAll(pat, "<HOST>", `\S+`)
	re := regexp.MustCompile(pat)
	if !re.MatchString(line) {
		t.Fatalf("line %q does not match %q", line, pat)
	}
	if !strings.Contains(line, "src=203.0.113.10") || !strings.Contains(line, "evidence_ref=/tmp/evidence/test.json") {
		t.Fatalf("line missing fields: %s", line)
	}
}

func TestWebhookHMACAndRetries(t *testing.T) {
	var gotBody []byte
	var gotSig, gotHeader string
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(500)
			return
		}
		gotBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-Hound-Signature")
		gotHeader = r.Header.Get("X-Custom")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	m := New(config.ExportConfig{Webhook: config.WebhookConfig{
		Enabled: true, URL: srv.URL, TimeoutSeconds: 2, Retries: 2, BackoffMS: 10,
		Secret: "topsecret", Headers: map[string]string{"X-Custom": "yes"},
	}}, nil)
	a := sampleAlert()
	ev := sampleEvidence(a)
	m.Dispatch(a, ev)
	m.Close()
	if calls < 2 {
		t.Fatalf("expected retry, calls=%d", calls)
	}
	if gotHeader != "yes" {
		t.Fatalf("custom header missing")
	}
	mac := hmac.New(sha256.New, []byte("topsecret"))
	mac.Write(gotBody)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != want {
		t.Fatalf("signature mismatch got=%s want=%s", gotSig, want)
	}
	var payload struct {
		Alert    model.Alert          `json:"alert"`
		Evidence model.EvidenceRecord `json:"evidence"`
	}
	if err := json.Unmarshal(gotBody, &payload); err != nil || payload.Alert.ID != a.ID || payload.Evidence.AlertID != a.ID {
		t.Fatalf("bad webhook payload: %s err=%v", gotBody, err)
	}
}

func TestSyslogUDPAndCEF(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	addr := pc.LocalAddr().String()
	cfg := config.ExportConfig{
		Syslog: config.SyslogConfig{Enabled: true, Network: "udp", Address: addr, Facility: "local0"},
		SIEM:   config.SIEMConfig{Enabled: true, Format: "cef", Network: "udp", Address: addr},
	}
	m := New(cfg, nil)
	a := sampleAlert()
	m.Dispatch(a, sampleEvidence(a))
	pc.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	var msgs []string
	for i := 0; i < 2; i++ {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("udp read %d: %v", i, err)
		}
		msgs = append(msgs, string(buf[:n]))
	}
	m.Close()
	var sawSyslog, sawCEF bool
	for _, msg := range msgs {
		if strings.HasPrefix(msg, "<") && strings.Contains(msg, "hound.alert.v1") && strings.Contains(msg, "203.0.113.10") {
			sawSyslog = true
		}
		if strings.HasPrefix(msg, "CEF:0|HOUND|hound|") {
			sawCEF = true
			if !strings.Contains(msg, "src=203.0.113.10") || !strings.Contains(msg, "probe_sweep") || !strings.Contains(msg, "evidence_ref") && !strings.Contains(msg, "/tmp/evidence/test.json") {
				t.Fatalf("CEF missing fields: %s", msg)
			}
		}
	}
	if !sawSyslog || !sawCEF {
		t.Fatalf("missing syslog or CEF: %q", msgs)
	}
	if !strings.HasPrefix(BuildCEF(a), "CEF:0|HOUND|hound|1.0|") {
		t.Fatalf("bad CEF header")
	}
}
