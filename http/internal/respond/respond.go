package respond

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hound/internal/config"
	"hound/internal/model"
)

type RuleSpec struct {
	Action  string `json:"action"`
	IP      string `json:"ip,omitempty"`
	AlertID string `json:"alert_id"`
	Rate    string `json:"rate,omitempty"`
	Burst   int    `json:"burst,omitempty"`
	TTL     int    `json:"ttl,omitempty"`
	Chain   string `json:"-"`
}

type StateEntry struct {
	Key        string    `json:"key"`
	IP         string    `json:"ip,omitempty"`
	Action     string    `json:"action"`
	AlertID    string    `json:"alert_id"`
	TTLSeconds int       `json:"ttl_seconds"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Backend    string    `json:"backend"`
	RuleArgs   []string  `json:"rule_args"`
	Handle     int       `json:"handle,omitempty"`
	PID        int       `json:"pid,omitempty"`
	Comm       string    `json:"comm,omitempty"`
	Starttime  uint64    `json:"starttime,omitempty"`
}

type stateFile struct {
	Entries []StateEntry `json:"entries"`
}

type Backend interface {
	Name() string
	Init() error
	Apply(spec RuleSpec) (args []string, handle int, err error)
	Remove(spec RuleSpec, handle int) error
	Plan(spec RuleSpec) []string
}

type Manager struct {
	cfg        config.ResponseConfig
	backend    Backend
	enabled    bool
	dryRun     bool
	killEnable bool

	mu      sync.Mutex
	state   map[string]*StateEntry
	logger  *log.Logger
	stop    chan struct{}
	wg      sync.WaitGroup
	closed  bool
	OnDropSession func(ip string) []string
	OnAction      func(ar model.ActionResult)
}

func New(cfg config.ResponseConfig, enabled bool, forceDryRun bool, killFlag bool, logger *log.Logger) (*Manager, error) {
	if logger == nil {
		logger = log.New(os.Stderr, "hound-respond: ", log.LstdFlags)
	}
	m := &Manager{
		cfg: cfg, enabled: enabled, dryRun: cfg.DryRun || forceDryRun,
		killEnable: cfg.KillProcess.Enabled || killFlag,
		state: map[string]*StateEntry{}, logger: logger, stop: make(chan struct{}),
	}
	if m.cfg.MinScore <= 0 {
		m.cfg.MinScore = 70
	}
	if m.cfg.TTLSeconds <= 0 {
		m.cfg.TTLSeconds = 600
	}
	if m.cfg.Ratelimit.Rate == "" {
		m.cfg.Ratelimit.Rate = "10/sec"
	}
	if m.cfg.Ratelimit.Burst <= 0 {
		m.cfg.Ratelimit.Burst = 20
	}
	if len(m.cfg.Allowlist) == 0 {
		m.cfg.Allowlist = []string{"127.0.0.1", "::1"}
	}
	if len(m.cfg.Actions) == 0 {
		m.cfg.Actions = []string{"block"}
	}
	backend, err := buildBackend(m.cfg, logger)
	if err != nil {
		// Keep manager without backend so kill/dry-run can still work, but real
		// actions will fail with the recorded reason.
		m.logger.Printf("backend init error: %v", err)
	} else {
		m.backend = backend
		if m.enabled && !m.dryRun {
			if err := backend.Init(); err != nil {
				m.logger.Printf("backend init failed: %v", err)
				if backend.Name() == "nft" {
					m.logger.Printf("nft backend failed during init; falling back to iptables")
					fb := &IPTablesBackend{logger: m.logger}
					if ferr := fb.Init(); ferr == nil {
						m.backend = fb
					} else {
						m.logger.Printf("iptables fallback init failed: %v", ferr)
					}
				}
			}
		}
	}
	m.loadState()
	if m.enabled {
		m.wg.Add(1)
		go m.cleanupLoop()
	}
	return m, nil
}

func buildBackend(cfg config.ResponseConfig, logger *log.Logger) (Backend, error) {
	switch strings.ToLower(cfg.Backend) {
	case "iptables":
		b := &IPTablesBackend{logger: logger}
		return b, nil
	case "nft":
		if b, err := NewNFTBackend(logger); err == nil {
			return b, nil
		} else {
			logger.Printf("nft backend failed (%v); falling back to iptables", err)
			return &IPTablesBackend{logger: logger}, nil
		}
	case "auto", "":
		if b, err := NewNFTBackend(logger); err == nil {
			return b, nil
		} else {
			logger.Printf("nft unavailable (%v); using iptables", err)
		}
		return &IPTablesBackend{logger: logger}, nil
	default:
		return nil, fmt.Errorf("unknown backend %q", cfg.Backend)
	}
}

func (m *Manager) Enabled() bool { return m.enabled }
func (m *Manager) DryRun() bool  { return m.dryRun }
func (m *Manager) BackendName() string {
	if m.backend == nil {
		return ""
	}
	return m.backend.Name()
}

func (m *Manager) statePath() string {
	p := m.cfg.StateFile
	if p == "" {
		p = "/var/lib/hound/state.json"
	}
	return p
}

func (m *Manager) loadState() {
	b, err := os.ReadFile(m.statePath())
	if err != nil {
		return
	}
	var sf stateFile
	if err := json.Unmarshal(b, &sf); err != nil {
		m.logger.Printf("state file parse error: %v", err)
		return
	}
	now := time.Now()
	reapply := make([]StateEntry, 0, len(sf.Entries))
	for i := range sf.Entries {
		e := sf.Entries[i]
		if e.Key == "" {
			e.Key = e.IP + "|" + e.Action
		}
		if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			// Remove expired persisted rules.
			if m.backend != nil && !m.dryRun {
				spec := RuleSpec{Action: e.Action, IP: e.IP, AlertID: e.AlertID}
				if err := m.backend.Remove(spec, e.Handle); err != nil {
					m.logger.Printf("remove expired persisted %s %s: %v", e.Action, e.IP, err)
				}
			}
			continue
		}
		cp := e
		m.state[e.Key] = &cp
		reapply = append(reapply, cp)
	}
	if m.enabled && !m.dryRun && m.backend != nil {
		for _, e := range reapply {
			if e.Action == "kill_process" {
				continue
			}
			spec := m.specFor(e.IP, e.Action, e.AlertID)
			if _, _, err := m.backend.Apply(spec); err != nil {
				m.logger.Printf("re-apply persisted %s %s failed: %v", e.Action, e.IP, err)
			}
		}
	}
	m.saveStateLocked()
}

func (m *Manager) saveStateLocked() {
	if m.dryRun {
		return
	}
	path := m.statePath()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		m.logger.Printf("state mkdir: %v", err)
		return
	}
	sf := stateFile{Entries: make([]StateEntry, 0, len(m.state))}
	for _, e := range m.state {
		sf.Entries = append(sf.Entries, *e)
	}
	b, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0640); err != nil {
		m.logger.Printf("state write: %v", err)
		return
	}
	_ = os.Chmod(tmp, 0640)
	if err := os.Rename(tmp, path); err != nil {
		m.logger.Printf("state rename: %v", err)
	}
}

func (m *Manager) cleanupLoop() {
	defer m.wg.Done()
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			m.cleanupExpired()
		}
	}
}

func (m *Manager) cleanupExpired() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	changed := false
	for k, e := range m.state {
		if e.ExpiresAt.IsZero() || now.Before(e.ExpiresAt) {
			continue
		}
		if e.Action == "kill_process" {
			delete(m.state, k)
			changed = true
			continue
		}
		if m.backend != nil && !m.dryRun {
			spec := m.specFor(e.IP, e.Action, e.AlertID)
			if err := m.backend.Remove(spec, e.Handle); err != nil {
				m.logger.Printf("unban %s %s (alert %s): %v", e.Action, e.IP, e.AlertID, err)
			} else {
				m.logger.Printf("unban %s %s alert=%s expired_ttl=%ds", e.Action, e.IP, e.AlertID, e.TTLSeconds)
			}
		}
		delete(m.state, k)
		changed = true
	}
	if changed {
		m.saveStateLocked()
	}
}

func (m *Manager) specFor(ip, action, alertID string) RuleSpec {
	return RuleSpec{
		Action: action, IP: ip, AlertID: alertID,
		Rate: m.cfg.Ratelimit.Rate, Burst: m.cfg.Ratelimit.Burst, TTL: m.cfg.TTLSeconds,
	}
}

func (m *Manager) isAllowlistedIP(ip string) bool {
	parsed := net.ParseIP(ip)
	for _, a := range m.cfg.Allowlist {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if a == ip {
			return true
		}
		if parsed != nil {
			if ap := net.ParseIP(a); ap != nil && ap.Equal(parsed) {
				return true
			}
		}
	}
	return false
}

func (m *Manager) isAllowlistedPID(pid int) bool {
	for _, p := range m.cfg.KillProcess.AllowlistPIDs {
		if p == pid {
			return true
		}
	}
	for _, a := range m.cfg.Allowlist {
		a = strings.TrimSpace(a)
		if a == fmt.Sprintf("pid:%d", pid) || a == fmt.Sprintf("%d", pid) {
			return true
		}
	}
	return false
}

func (m *Manager) actionsFor(alert model.Alert) []string {
	var chosen []string
	seen := map[string]bool{}
	for _, s := range alert.Signals {
		if acts, ok := m.cfg.SignalActions[s.Name]; ok {
			for _, a := range acts {
				if !seen[a] {
					seen[a] = true
					chosen = append(chosen, a)
				}
			}
		}
	}
	if len(chosen) == 0 {
		for _, a := range m.cfg.Actions {
			if !seen[a] {
				seen[a] = true
				chosen = append(chosen, a)
			}
		}
	}
	if alert.Source == "ebpf" {
		if m.killEnable && !seen["kill_process"] {
			chosen = append([]string{"kill_process"}, chosen...)
		}
		// Remove IP-based actions for PID actors (no IP).
		filtered := chosen[:0]
		for _, a := range chosen {
			if a == "kill_process" {
				filtered = append(filtered, a)
			}
		}
		chosen = filtered
	}
	return chosen
}

func nowRFC3339() string { return time.Now().UTC().Format(time.RFC3339) }

// Apply runs configured response actions for an alert. All results are returned
// and appended to alert.Response.
func (m *Manager) Apply(alert *model.Alert) []model.ActionResult {
	if !m.enabled {
		return nil
	}
	if alert.Score < m.cfg.MinScore {
		return nil
	}
	actions := m.actionsFor(*alert)
	var results []model.ActionResult
	for _, action := range actions {
		var res model.ActionResult
		switch action {
		case "block", "ratelimit", "drop_session":
			res = m.applyIPAction(*alert, action)
		case "kill_process":
			res = m.applyKill(*alert)
		default:
			res = model.ActionResult{Action: action, Status: "failed", Reason: "unknown action", Timestamp: nowRFC3339()}
		}
		results = append(results, res)
		m.logger.Printf("response alert=%s action=%s status=%s target=%s reason=%s", alert.ID, res.Action, res.Status, res.Target, res.Reason)
		if m.OnAction != nil {
			m.OnAction(res)
		}
	}
	alert.Response = append(alert.Response, results...)
	return results
}

func (m *Manager) applyIPAction(alert model.Alert, action string) model.ActionResult {
	res := model.ActionResult{Action: action, Target: alert.Actor.IP, Timestamp: nowRFC3339()}
	if alert.Source != "http" && alert.Actor.IP == "" {
		res.Status = "refused"
		res.Reason = "no source ip on actor"
		return res
	}
	ipStr := alert.Actor.IP
	if net.ParseIP(ipStr) == nil {
		res.Status = "refused"
		res.Reason = "invalid or missing source ip"
		return res
	}
	if m.isAllowlistedIP(ipStr) {
		res.Status = "refused"
		res.Reason = "source ip is allowlisted"
		return res
	}
	spec := m.specFor(ipStr, action, alert.ID)
	ttl := m.cfg.TTLSeconds
	res.TTLSeconds = ttl
	res.UnbanAt = time.Now().Add(time.Duration(ttl) * time.Second).UTC().Format(time.RFC3339)
	if m.dryRun {
		res.Status = "dry_run"
		res.Reason = "dry_run enabled"
		if m.backend != nil {
			res.Args = m.backend.Plan(spec)
		}
		return res
	}
	if m.backend == nil {
		res.Status = "failed"
		res.Reason = "no response backend available"
		return res
	}
	key := ipStr + "|" + action
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.state[key]; ok && time.Now().Before(existing.ExpiresAt) {
		res.Status = "applied"
		res.Backend = existing.Backend
		res.Reason = "already active (idempotent)"
		res.Args = existing.RuleArgs
		res.TTLSeconds = existing.TTLSeconds
		res.UnbanAt = existing.ExpiresAt.UTC().Format(time.RFC3339)
		return res
	}
	args, handle, err := m.backend.Apply(spec)
	if err != nil {
		res.Status = "failed"
		res.Backend = m.backend.Name()
		res.Args = args
		res.Reason = err.Error()
		return res
	}
	res.Status = "applied"
	res.Backend = m.backend.Name()
	res.Args = args
	if action == "drop_session" {
		closed := []string{}
		if m.OnDropSession != nil {
			closed = m.OnDropSession(ipStr)
		}
		ct := logConntrackDelete(ipStr, m.logger)
		res.Details = map[string]any{
			"proxy_sessions_closed": len(closed),
			"proxy_sessions":        closed,
			"conntrack":             ct,
		}
		m.logger.Printf("drop_session ip=%s alert=%s closed_proxy_sessions=%d conntrack=%s", ipStr, alert.ID, len(closed), ct)
	}
	entry := &StateEntry{
		Key: key, IP: ipStr, Action: action, AlertID: alert.ID, TTLSeconds: ttl,
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Duration(ttl) * time.Second),
		Backend: m.backend.Name(), RuleArgs: args, Handle: handle,
	}
	m.state[key] = entry
	m.saveStateLocked()
	return res
}

// IsBlocked reports whether an IP currently has an active block action.
func (m *Manager) IsBlocked(ip string) bool { return m.hasActive(ip, "block") }

// IsThrottled reports whether an IP currently has an active ratelimit action.
func (m *Manager) IsThrottled(ip string) bool { return m.hasActive(ip, "ratelimit") }

func (m *Manager) hasActive(ip, action string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.state[ip+"|"+action]
	if !ok {
		return false
	}
	if !e.ExpiresAt.IsZero() && time.Now().After(e.ExpiresAt) {
		return false
	}
	return true
}

// Close stops cleanup goroutines. Active bans remain applied/persisted.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.stop)
	m.mu.Unlock()
	m.wg.Wait()
}

// StateSummary returns active entries for logging/testing.
func (m *Manager) StateEntries() []StateEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]StateEntry, 0, len(m.state))
	for _, e := range m.state {
		out = append(out, *e)
	}
	return out
}
