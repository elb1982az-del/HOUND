package export

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"hound/internal/config"
	"hound/internal/model"
)

type ExportFunc func(alert model.Alert, ev model.EvidenceRecord) error

type target struct {
	name string
	fn   ExportFunc
}

type Manager struct {
	mu      sync.Mutex
	targets []target
	logger  *log.Logger
	wg      sync.WaitGroup
	closed  bool
}

func New(cfg config.ExportConfig, logger *log.Logger) *Manager {
	if logger == nil {
		logger = log.New(os.Stderr, "hound-export: ", log.LstdFlags)
	}
	m := &Manager{logger: logger}
	if cfg.Fail2ban.Enabled {
		c := cfg.Fail2ban
		m.targets = append(m.targets, target{name: "fail2ban", fn: func(a model.Alert, ev model.EvidenceRecord) error {
			return exportFail2ban(c, a, logger)
		}})
	}
	if cfg.Syslog.Enabled {
		c := cfg.Syslog
		m.targets = append(m.targets, target{name: "syslog", fn: func(a model.Alert, ev model.EvidenceRecord) error {
			return exportSyslog(c, a, logger)
		}})
	}
	if cfg.Webhook.Enabled {
		c := cfg.Webhook
		m.targets = append(m.targets, target{name: "webhook", fn: func(a model.Alert, ev model.EvidenceRecord) error {
			return exportWebhook(c, a, ev, logger)
		}})
	}
	if cfg.SIEM.Enabled {
		c := cfg.SIEM
		m.targets = append(m.targets, target{name: "siem", fn: func(a model.Alert, ev model.EvidenceRecord) error {
			return exportSIEM(c, a, logger)
		}})
	}
	return m
}

// Dispatch sends the alert to all configured exporters asynchronously so
// exporter failures or slow endpoints never block detection.
func (m *Manager) Dispatch(alert model.Alert, ev model.EvidenceRecord) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	for _, t := range m.targets {
		t := t
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			defer func() {
				if r := recover(); r != nil {
					m.logger.Printf("export %s panic: %v", t.name, r)
				}
			}()
			if err := t.fn(alert, ev); err != nil {
				m.logger.Printf("export %s failed alert=%s: %v", t.name, alert.ID, err)
			} else {
				m.logger.Printf("export %s ok alert=%s evidence_ref=%s", t.name, alert.ID, alert.EvidenceRef)
			}
		}()
	}
	m.mu.Unlock()
}

func (m *Manager) HasTargets() bool { return len(m.targets) > 0 }

func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.wg.Wait()
}

func severityWord(score int) int {
	// RFC5424 severity: 3=err, 4=warning, 5=notice
	if score >= 90 {
		return 3
	}
	if score >= 70 {
		return 4
	}
	return 5
}

func facilityCode(name string) int {
	switch strings.ToLower(name) {
	case "kern":
		return 0
	case "user":
		return 1
	case "mail":
		return 2
	case "daemon":
		return 3
	case "auth", "security":
		return 4
	case "syslog":
		return 5
	case "lpr":
		return 6
	case "news":
		return 7
	case "uucp":
		return 8
	case "cron":
		return 9
	case "authpriv":
		return 10
	case "ftp":
		return 11
	case "local0":
		return 16
	case "local1":
		return 17
	case "local2":
		return 18
	case "local3":
		return 19
	case "local4":
		return 20
	case "local5":
		return 21
	case "local6":
		return 22
	case "local7":
		return 23
	default:
		return 4
	}
}

func hostname() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "host"
}

func signalNames(alert model.Alert) []string {
	out := make([]string, 0, len(alert.Signals))
	for _, s := range alert.Signals {
		out = append(out, s.Name)
	}
	return out
}

func exportFail2ban(c config.Fail2banConfig, alert model.Alert, logger *log.Logger) error {
	line := fmt.Sprintf("%s %s hound[%d]: ALERT id=%s signal=%s score=%d src=%s actor=%s evidence_ref=%s\n",
		time.Now().UTC().Format(time.RFC3339), hostname(), os.Getpid(), alert.ID,
		strings.Join(signalNames(alert), ","), alert.Score, alert.Actor.IP, alert.Actor.Type, alert.EvidenceRef)
	if c.LogFile != "" {
		f, err := os.OpenFile(c.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(line)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
	}
	if c.UseClient && alert.Actor.IP != "" {
		if p, err := exec.LookPath("fail2ban-client"); err == nil {
			jail := c.Jail
			if jail == "" {
				jail = "hound"
			}
			cmd := exec.Command(p, "set", jail, "banip", alert.Actor.IP)
			out, err := cmd.CombinedOutput()
			if err != nil {
				logger.Printf("fail2ban-client banip failed: %v (%s)", err, strings.TrimSpace(string(out)))
			} else {
				logger.Printf("fail2ban-client banip ok: %s", strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

func rfc5424(facility string, severity int, app string, msg string) string {
	pri := facilityCode(facility)*8 + severity
	ts := time.Now().UTC().Format(time.RFC3339)
	return fmt.Sprintf("<%d>1 %s %s %s %d - - %s", pri, ts, hostname(), app, os.Getpid(), msg)
}

func sendSyslog(c config.SyslogConfig, payload string, logger *log.Logger) error {
	netw := strings.ToLower(c.Network)
	if netw == "" || netw == "local" {
		if c.Address != "" && c.Address != "/dev/log" {
			netw = "udp"
		} else {
			addr := c.Address
			if addr == "" {
				addr = "/dev/log"
			}
			conn, err := net.Dial("unixgram", addr)
			if err == nil {
				_, werr := conn.Write([]byte(payload))
				conn.Close()
				if werr == nil {
					return nil
				}
				err = werr
			}
			logger.Printf("local syslog fallback logger (unixgram %s unavailable: %v): %s", addr, err, payload)
			return nil
		}
	}
	addr := c.Address
	if addr == "" {
		addr = "127.0.0.1:514"
	}
	if netw == "unix" || netw == "unixgram" {
		conn, err := net.Dial("unixgram", addr)
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = conn.Write([]byte(payload))
		return err
	}
	if netw == "tcp" {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = conn.Write([]byte(payload + "\n"))
		return err
	}
	conn, err := net.DialTimeout("udp", addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(payload))
	return err
}

func exportSyslog(c config.SyslogConfig, alert model.Alert, logger *log.Logger) error {
	b, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	msg := rfc5424(c.Facility, severityWord(alert.Score), "hound", string(b))
	return sendSyslog(c, msg, logger)
}

func exportWebhook(c config.WebhookConfig, alert model.Alert, ev model.EvidenceRecord, logger *log.Logger) error {
	body, err := json.Marshal(map[string]any{"alert": alert, "evidence": ev})
	if err != nil {
		return err
	}
	timeout := time.Duration(c.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	retries := c.Retries
	if retries < 0 {
		retries = 0
	}
	backoff := time.Duration(c.BackoffMS) * time.Millisecond
	if backoff <= 0 {
		backoff = 200 * time.Millisecond
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		req, err := http.NewRequest(http.MethodPost, c.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "hound/1.0")
		for k, v := range c.Headers {
			req.Header.Set(k, v)
		}
		if c.Secret != "" {
			mac := hmac.New(sha256.New, []byte(c.Secret))
			mac.Write(body)
			req.Header.Set("X-Hound-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			err = fmt.Errorf("webhook status %d", resp.StatusCode)
		}
		lastErr = err
		if attempt < retries {
			time.Sleep(backoff << uint(attempt))
		}
	}
	return lastErr
}

func cefEscapeHeader(s string) string {
	return strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\n", " ").Replace(s)
}

func cefEscapeExt(s string) string {
	return strings.NewReplacer(`\`, `\\`, "=", `\=`, "\n", " ", "\r", " ").Replace(s)
}

func cefSeverity(score int) int {
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return score / 10
}

func BuildCEF(alert model.Alert) string {
	names := strings.Join(signalNames(alert), ",")
	ext := []string{
		"src=" + cefEscapeExt(alert.Actor.IP),
		"act=" + cefEscapeExt(strings.Join(alert.RecommendedActions, ",")),
		"cs1Label=Signals",
		"cs1=" + cefEscapeExt(names),
		"cs2Label=EvidenceRef",
		"cs2=" + cefEscapeExt(alert.EvidenceRef),
		"cs3Label=Actor",
		"cs3=" + cefEscapeExt(fmt.Sprintf("type=%s ua_family=%s pid=%d comm=%s", alert.Actor.Type, alert.Actor.UAFamily, alert.Actor.PID, alert.Actor.Comm)),
		"msg=" + cefEscapeExt(fmt.Sprintf("score=%d threshold=%d signals=%s", alert.Score, alert.Threshold, names)),
	}
	for _, s := range alert.Signals {
		if s.Name == "cred_velocity" {
			ext = append(ext, "suser="+cefEscapeExt(alert.Actor.UAFamily))
			break
		}
	}
	// CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
	return fmt.Sprintf("CEF:0|HOUND|hound|1.0|%s|%s|%d|%s",
		cefEscapeHeader(alert.ID), cefEscapeHeader(strings.Join(signalNames(alert), "+")), cefSeverity(alert.Score), strings.Join(ext, " "))
}

func exportSIEM(c config.SIEMConfig, alert model.Alert, logger *log.Logger) error {
	var payload string
	switch strings.ToLower(c.Format) {
	case "json":
		b, err := json.Marshal(alert)
		if err != nil {
			return err
		}
		payload = string(b)
	default:
		payload = BuildCEF(alert)
	}
	sc := config.SyslogConfig{Enabled: true, Network: c.Network, Address: c.Address, Facility: c.Facility}
	return sendSyslog(sc, payload, logger)
}
