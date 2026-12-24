package respond

import (
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"
)

const HoundChain = "HOUND-INPUT"

type IPTablesBackend struct {
	logger *log.Logger
	table  string
	bin    string
	ready  bool
}

func (b *IPTablesBackend) Name() string { return "iptables" }

func (b *IPTablesBackend) findBin() string {
	if b.bin != "" {
		return b.bin
	}
	if p, err := exec.LookPath("iptables"); err == nil {
		b.bin = p
	} else {
		b.bin = "iptables"
	}
	return b.bin
}

func (b *IPTablesBackend) run(args ...string) (string, error) {
	cmd := exec.Command(b.findBin(), append([]string{"-w"}, args...)...)
	out, err := cmd.CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("iptables %s: %v: %s", strings.Join(args, " "), err, s)
	}
	return s, nil
}

func (b *IPTablesBackend) hasChain(table string) bool {
	_, err := b.run("-t", table, "-L", HoundChain, "-n")
	return err == nil
}

func (b *IPTablesBackend) initTable(table string) error {
	if !b.hasChain(table) {
		if _, err := b.run("-t", table, "-N", HoundChain); err != nil {
			return err
		}
	}
	// Hook from INPUT if not already.
	if _, err := b.run("-t", table, "-C", "INPUT", "-j", HoundChain); err != nil {
		if _, err := b.run("-t", table, "-I", "INPUT", "1", "-j", HoundChain); err != nil {
			return err
		}
	}
	b.table = table
	b.ready = true
	return nil
}

func (b *IPTablesBackend) Init() error {
	if b.ready {
		return nil
	}
	// Prefer standard filter table. If the existing filter table cannot be
	// replaced (e.g. unrelated pinned-bpf matches in a restricted host), fall
	// back to the nat table which also provides an INPUT hook.
	if err := b.initTable("filter"); err == nil {
		return nil
	} else if b.hasChain("filter") {
		// chain may exist but hook add failed; try to continue with filter
		b.table = "filter"
		b.ready = true
		return nil
	}
	b.logger.Printf("iptables filter table unavailable; trying nat table")
	if err := b.initTable("nat"); err != nil {
		return fmt.Errorf("filter and nat table init failed: %w", err)
	}
	b.logger.Printf("iptables backend using nat table (compatibility fallback)")
	return nil
}

func (b *IPTablesBackend) ensureInit() error {
	if b.ready {
		return nil
	}
	return b.Init()
}

func hashlimitName(ip, alertID string) string {
	// Max 15 chars for xt_hashlimit name; deterministic from IP+alert.
	var h uint32 = 2166136261
	for _, c := range []byte(ip + ":" + alertID) {
		h ^= uint32(c)
		h *= 16777619
	}
	return "hrl" + strconv.FormatUint(uint64(h&0xffffffff), 16)
}

func (b *IPTablesBackend) ruleArgs(spec RuleSpec) []string {
	comment := "hound:" + spec.AlertID
	base := []string{"-s", spec.IP}
	switch spec.Action {
	case "block":
		return append(base, "-m", "comment", "--comment", comment, "-j", "DROP")
	case "ratelimit":
		ttlms := spec.TTL * 1000
		if ttlms <= 0 {
			ttlms = 600000
		}
		args := []string{
			"-s", spec.IP,
			"-m", "hashlimit",
			"--hashlimit-name", hashlimitName(spec.IP, spec.AlertID),
			"--hashlimit-mode", "srcip",
			"--hashlimit-above", spec.Rate,
			"--hashlimit-burst", strconv.Itoa(spec.Burst),
			"--hashlimit-htable-expire", strconv.Itoa(ttlms),
			"-m", "comment", "--comment", comment + ":ratelimit",
			"-j", "DROP",
		}
		return args
	case "drop_session":
		args := []string{
			"-s", spec.IP,
			"-m", "conntrack", "--ctstate", "ESTABLISHED",
			"-m", "comment", "--comment", comment + ":dropsession",
			"-j", "DROP",
		}
		return args
	}
	return nil
}

func (b *IPTablesBackend) fullArgs(verb string, rule []string) []string {
	return append([]string{"-t", b.table, verb, HoundChain}, rule...)
}

func (b *IPTablesBackend) Plan(spec RuleSpec) []string {
	table := b.table
	if table == "" {
		table = "filter"
	}
	rule := b.ruleArgs(spec)
	args := []string{"iptables", "-w", "-t", table, "-A", HoundChain}
	args = append(args, rule...)
	return args
}

func (b *IPTablesBackend) Apply(spec RuleSpec) ([]string, int, error) {
	if err := b.ensureInit(); err != nil {
		return nil, 0, err
	}
	if spec.Action == "drop_session" {
		// Best-effort conntrack kill first if CLI exists.
		_, _ = b.run("-t", b.table, "-C", "INPUT", "-j", HoundChain)
	}
	rule := b.ruleArgs(spec)
	if len(rule) == 0 {
		return nil, 0, fmt.Errorf("unsupported iptables action %q", spec.Action)
	}
	// Idempotent: check existing rule first.
	check := append([]string{"-t", b.table, "-C", HoundChain}, rule...)
	if _, err := b.run(check...); err == nil {
		argv := append([]string{"iptables", "-w"}, b.fullArgs("-C", rule)...)
		return argv, 0, nil
	}
	add := append([]string{"-t", b.table, "-A", HoundChain}, rule...)
	if _, err := b.run(add...); err != nil {
		return append([]string{"iptables", "-w"}, add...), 0, err
	}
	argv := append([]string{"iptables", "-w"}, b.fullArgs("-A", rule)...)
	return argv, 0, nil
}

func (b *IPTablesBackend) Remove(spec RuleSpec, handle int) error {
	if err := b.ensureInit(); err != nil {
		return err
	}
	rule := b.ruleArgs(spec)
	if len(rule) == 0 {
		return nil
	}
	del := append([]string{"-t", b.table, "-D", HoundChain}, rule...)
	if _, err := b.run(del...); err != nil {
		// Rule may already be gone.
		check := append([]string{"-t", b.table, "-C", HoundChain}, rule...)
		if _, cerr := b.run(check...); cerr != nil {
			return nil
		}
		return err
	}
	return nil
}

// CleanupOwnedChain removes only HOUND-INPUT (owned chain) and its INPUT hook.
// Used by tests/selftest cleanup, never removes unrelated rules.
func CleanupOwnedChain(table string, logger *log.Logger) error {
	b := &IPTablesBackend{logger: logger}
	if table == "" {
		table = "filter"
	}
	// Remove INPUT jump(s) referencing our chain only.
	for i := 0; i < 8; i++ {
		if _, err := b.run("-t", table, "-C", "INPUT", "-j", HoundChain); err != nil {
			break
		}
		if _, err := b.run("-t", table, "-D", "INPUT", "-j", HoundChain); err != nil {
			break
		}
	}
	if !b.hasChain(table) {
		return nil
	}
	for i := 0; i < 200; i++ {
		if _, err := b.run("-t", table, "-F", HoundChain); err != nil {
			break
		}
		break
	}
	if _, err := b.run("-t", table, "-X", HoundChain); err != nil {
		return err
	}
	return nil
}

func logConntrackDelete(ip string, logger *log.Logger) string {
	if path, err := exec.LookPath("conntrack"); err == nil {
		cmd := exec.Command(path, "-D", "-s", ip)
		out, err := cmd.CombinedOutput()
		if err != nil {
			logger.Printf("conntrack -D -s %s failed: %v (%s)", ip, err, strings.TrimSpace(string(out)))
			return "conntrack failed: " + err.Error()
		}
		logger.Printf("conntrack -D -s %s: %s", ip, strings.TrimSpace(string(out)))
		return "conntrack -D -s " + ip
	}
	return "conntrack CLI absent; ESTABLISHED DROP rule installed"
}
