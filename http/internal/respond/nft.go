package respond

import (
	"fmt"
	"log"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

type NFTBackend struct {
	logger *log.Logger
	bin    string
}

func (b *NFTBackend) Name() string { return "nft" }

func (b *NFTBackend) findBin() string {
	if b.bin == "" {
		if p, err := exec.LookPath("nft"); err == nil {
			b.bin = p
		} else {
			b.bin = "nft"
		}
	}
	return b.bin
}

func (b *NFTBackend) run(cmdline string) (string, error) {
	cmd := exec.Command(b.findBin(), cmdline)
	out, err := cmd.CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("nft %s: %v: %s", cmdline, err, s)
	}
	return s, nil
}

func NewNFTBackend(logger *log.Logger) (*NFTBackend, error) {
	b := &NFTBackend{logger: logger}
	// Probe only: this fails in restricted chroots where nft netlink cache init
	// fails. Table/chain/set creation happens in Init() after enable/dry-run is
	// known so dry_run never mutates the host.
	if _, err := b.run("list tables"); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *NFTBackend) Init() error {
	// Ignore failures if objects already exist, but verify at least table exists.
	_, _ = b.run("add table inet hound")
	if _, err := b.run("add chain inet hound input { type filter hook input priority 0 ; policy accept ; }"); err != nil {
		// chain may already exist
		if _, lerr := b.run("list chain inet hound input"); lerr != nil {
			return err
		}
	}
	if _, err := b.run("add set inet hound blocklist { type ipv4_addr ; flags timeout ; }"); err != nil {
		if _, lerr := b.run("list set inet hound blocklist"); lerr != nil {
			return err
		}
	}
	// Ensure blocklist rule exists; ignore duplicate failures.
	_, _ = b.run("add rule inet hound input ip saddr @blocklist counter drop comment \"hound-blocklist\"")
	return nil
}

func sanitizeNFT(s string) string {
	return strings.NewReplacer(`"`, "", "\n", "", ";", "").Replace(s)
}

func (b *NFTBackend) Plan(spec RuleSpec) []string {
	return []string{"nft", b.planCommand(spec)}
}

func (b *NFTBackend) planCommand(spec RuleSpec) string {
	id := sanitizeNFT(spec.AlertID)
	switch spec.Action {
	case "block":
		return fmt.Sprintf("add element inet hound blocklist { %s timeout %ds }", spec.IP, spec.TTL)
	case "ratelimit":
		rate := sanitizeNFT(spec.Rate)
		return fmt.Sprintf("add rule inet hound input ip saddr %s limit rate over %s burst %d packets counter drop comment \"hound:ratelimit:%s\"", spec.IP, rate, spec.Burst, id)
	case "drop_session":
		return fmt.Sprintf("add rule inet hound input ip saddr %s ct state established counter drop comment \"hound:dropsession:%s\"", spec.IP, id)
	}
	return ""
}

func (b *NFTBackend) Apply(spec RuleSpec) ([]string, int, error) {
	cmdline := b.planCommand(spec)
	if cmdline == "" {
		return nil, 0, fmt.Errorf("unsupported nft action %q", spec.Action)
	}
	if spec.Action == "block" {
		// Idempotent: delete existing element first (ignore error).
		_, _ = b.run(fmt.Sprintf("delete element inet hound blocklist { %s }", spec.IP))
	}
	if _, err := b.run(cmdline); err != nil {
		return []string{"nft", cmdline}, 0, err
	}
	handle := 0
	if spec.Action != "block" {
		handle = b.findRuleHandle(fmt.Sprintf("hound:%s:", spec.Action) + sanitizeNFT(spec.AlertID))
	}
	return []string{"nft", cmdline}, handle, nil
}

func (b *NFTBackend) findRuleHandle(comment string) int {
	out, err := b.run("-a list chain inet hound input")
	if err != nil {
		return 0
	}
	re := regexp.MustCompile(`# handle (\d+)`)
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, comment) {
			if m := re.FindStringSubmatch(line); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func (b *NFTBackend) Remove(spec RuleSpec, handle int) error {
	if spec.Action == "block" {
		_, err := b.run(fmt.Sprintf("delete element inet hound blocklist { %s }", spec.IP))
		if err != nil && strings.Contains(err.Error(), "No such file") {
			return nil
		}
		return err
	}
	if handle <= 0 {
		handle = b.findRuleHandle(fmt.Sprintf("hound:%s:", spec.Action) + sanitizeNFT(spec.AlertID))
	}
	if handle <= 0 {
		return nil
	}
	_, err := b.run(fmt.Sprintf("delete rule inet hound input handle %d", handle))
	return err
}
