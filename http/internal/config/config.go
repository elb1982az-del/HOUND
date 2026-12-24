package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type RatelimitConfig struct {
	Rate  string `json:"rate"`
	Burst int    `json:"burst"`
}

type KillProcessConfig struct {
	Enabled       bool   `json:"enabled"`
	AllowlistPIDs []int  `json:"allowlist_pids"`
}

type ResponseConfig struct {
	Enabled      bool                `json:"enabled"`
	DryRun       bool                `json:"dry_run"`
	MinScore     int                 `json:"min_score"`
	TTLSeconds   int                 `json:"ttl_seconds"`
	Backend      string              `json:"backend"`
	StateFile    string              `json:"state_file"`
	Allowlist    []string            `json:"allowlist"`
	Actions      []string            `json:"actions"`
	SignalActions map[string][]string `json:"signal_actions"`
	Ratelimit    RatelimitConfig     `json:"ratelimit"`
	DropSession  struct {
		Enabled bool `json:"enabled"`
	} `json:"drop_session"`
	KillProcess KillProcessConfig `json:"kill_process"`
}

type Fail2banConfig struct {
	Enabled     bool   `json:"enabled"`
	LogFile     string `json:"log_file"`
	Jail        string `json:"jail"`
	UseClient   bool   `json:"use_client"`
}

type SyslogConfig struct {
	Enabled  bool   `json:"enabled"`
	Network  string `json:"network"`
	Address  string `json:"address"`
	Facility string `json:"facility"`
}

type WebhookConfig struct {
	Enabled   bool              `json:"enabled"`
	URL       string            `json:"url"`
	TimeoutSeconds int          `json:"timeout_seconds"`
	Retries   int               `json:"retries"`
	BackoffMS int               `json:"backoff_ms"`
	Secret    string            `json:"secret"`
	Headers   map[string]string `json:"headers"`
}

type SIEMConfig struct {
	Enabled  bool   `json:"enabled"`
	Format   string `json:"format"`
	Network  string `json:"network"`
	Address  string `json:"address"`
	Facility string `json:"facility"`
}

type ExportConfig struct {
	EvidenceDir string         `json:"evidence_dir"`
	Fail2ban    Fail2banConfig `json:"fail2ban"`
	Syslog      SyslogConfig   `json:"syslog"`
	Webhook     WebhookConfig  `json:"webhook"`
	SIEM        SIEMConfig     `json:"siem"`
}

type Config struct {
	Threshold       int            `json:"threshold"`
	WindowSeconds   float64        `json:"window_seconds"`
	WarmupRequests  int            `json:"warmup_requests"`
	AlertFile       string         `json:"alert_file"`
	Response        ResponseConfig `json:"response"`
	Export          ExportConfig   `json:"export"`
}

func Default() Config {
	return Config{
		Threshold:      70,
		WindowSeconds:  10,
		WarmupRequests: 3,
		Response: ResponseConfig{
			MinScore:   70,
			TTLSeconds: 600,
			Backend:    "auto",
			StateFile:  "/var/lib/hound/state.json",
			Allowlist:  []string{"127.0.0.1", "::1"},
			Actions:    []string{"block"},
			SignalActions: map[string][]string{},
			Ratelimit: RatelimitConfig{Rate: "10/sec", Burst: 20},
		},
		Export: ExportConfig{
			EvidenceDir: "./evidence",
			Fail2ban: Fail2banConfig{
				LogFile: "/var/log/hound-fail2ban.log",
				Jail:    "hound",
			},
			Syslog: SyslogConfig{
				Network:  "local",
				Address:  "/dev/log",
				Facility: "local0",
			},
			Webhook: WebhookConfig{
				TimeoutSeconds: 5,
				Retries:        3,
				BackoffMS:      200,
			},
			SIEM: SIEMConfig{
				Format:   "cef",
				Network:  "udp",
				Facility: "local0",
			},
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if len(b) == 0 {
		return cfg, errors.New("empty config")
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	normalize(&cfg)
	return cfg, nil
}

func normalize(c *Config) {
	if c.Threshold <= 0 || c.Threshold > 100 {
		c.Threshold = 70
	}
	if c.WindowSeconds <= 0 {
		c.WindowSeconds = 10
	}
	if c.WarmupRequests <= 0 {
		c.WarmupRequests = 3
	}
	if c.Response.MinScore <= 0 {
		c.Response.MinScore = c.Threshold
	}
	if c.Response.TTLSeconds <= 0 {
		c.Response.TTLSeconds = 600
	}
	if c.Response.Backend == "" {
		c.Response.Backend = "auto"
	}
	if c.Response.StateFile == "" {
		c.Response.StateFile = "/var/lib/hound/state.json"
	}
	if len(c.Response.Allowlist) == 0 {
		c.Response.Allowlist = []string{"127.0.0.1", "::1"}
	}
	if len(c.Response.Actions) == 0 {
		c.Response.Actions = []string{"block"}
	}
	if c.Response.Ratelimit.Rate == "" {
		c.Response.Ratelimit.Rate = "10/sec"
	}
	if c.Response.Ratelimit.Burst <= 0 {
		c.Response.Ratelimit.Burst = 20
	}
	if c.Export.EvidenceDir == "" {
		c.Export.EvidenceDir = "./evidence"
	}
	if c.Export.Fail2ban.LogFile == "" {
		c.Export.Fail2ban.LogFile = "/var/log/hound-fail2ban.log"
	}
	if c.Export.Fail2ban.Jail == "" {
		c.Export.Fail2ban.Jail = "hound"
	}
	if c.Export.Syslog.Facility == "" {
		c.Export.Syslog.Facility = "local0"
	}
	if c.Export.Syslog.Network == "" {
		c.Export.Syslog.Network = "local"
	}
	if c.Export.Syslog.Address == "" {
		c.Export.Syslog.Address = "/dev/log"
	}
	if c.Export.Webhook.TimeoutSeconds <= 0 {
		c.Export.Webhook.TimeoutSeconds = 5
	}
	if c.Export.SIEM.Format == "" {
		c.Export.SIEM.Format = "cef"
	}
	if c.Export.SIEM.Network == "" {
		c.Export.SIEM.Network = "udp"
	}
	if c.Export.SIEM.Facility == "" {
		c.Export.SIEM.Facility = "local0"
	}
}

func AbsPath(base, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}
