package respond

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hound/internal/model"
)

type procStat struct {
	PID       int
	Comm      string
	PPID      int
	Starttime uint64
}

func readProcStat(pid int) (procStat, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procStat{}, err
	}
	s := string(b)
	l := strings.IndexByte(s, '(')
	r := strings.LastIndexByte(s, ')')
	if l < 0 || r < 0 || r <= l {
		return procStat{}, fmt.Errorf("malformed stat")
	}
	comm := s[l+1 : r]
	rest := strings.Fields(strings.TrimSpace(s[r+1:]))
	// rest[0] = field 3 (state); field 4 ppid => rest[1]; field 22 starttime => rest[19].
	if len(rest) < 20 {
		return procStat{}, fmt.Errorf("short stat")
	}
	ppid, _ := strconv.Atoi(rest[1])
	st, err := strconv.ParseUint(rest[19], 10, 64)
	if err != nil {
		return procStat{}, err
	}
	return procStat{PID: pid, Comm: comm, PPID: ppid, Starttime: st}, nil
}

func isAncestor(target int, self int) bool {
	cur := self
	seen := map[int]bool{}
	for cur > 1 && !seen[cur] {
		seen[cur] = true
		st, err := readProcStat(cur)
		if err != nil {
			return false
		}
		if st.PPID == target {
			return true
		}
		cur = st.PPID
	}
	return false
}

func (m *Manager) applyKill(alert model.Alert) model.ActionResult {
	pid := alert.Actor.PID
	res := model.ActionResult{
		Action: "kill_process", Target: strconv.Itoa(pid),
		Timestamp: nowRFC3339(),
		Details: map[string]any{"pid": pid, "comm": alert.Actor.Comm, "starttime": alert.Actor.Starttime, "source": alert.Source},
	}
	refuse := func(reason string) model.ActionResult {
		res.Status = "refused"
		res.Reason = reason
		return res
	}
	if alert.Source != "ebpf" {
		return refuse("kill_process only permitted for ebpf-sourced alerts")
	}
	if !m.killEnable {
		return refuse("kill_process not enabled")
	}
	if pid <= 1 {
		return refuse("pid guard: pid must be > 1")
	}
	self := os.Getpid()
	if pid == self {
		return refuse("pid guard: refusing to kill self")
	}
	if isAncestor(pid, self) {
		return refuse("pid guard: refusing to kill ancestor/self")
	}
	if m.isAllowlistedPID(pid) {
		return refuse("pid guard: pid is allowlisted")
	}
	st, err := readProcStat(pid)
	if err != nil {
		return refuse("pid guard: cannot read /proc/<pid>/stat: " + err.Error())
	}
	if alert.Actor.Comm == "" || st.Comm != alert.Actor.Comm {
		return refuse(fmt.Sprintf("comm mismatch: recorded=%q current=%q", alert.Actor.Comm, st.Comm))
	}
	if alert.Actor.Starttime == 0 || st.Starttime != alert.Actor.Starttime {
		return refuse(fmt.Sprintf("starttime mismatch: recorded=%d current=%d (possible PID reuse)", alert.Actor.Starttime, st.Starttime))
	}
	if m.dryRun {
		res.Status = "dry_run"
		res.Reason = "dry_run enabled; SIGKILL not sent"
		res.Args = []string{"SIGKILL", strconv.Itoa(pid)}
		return res
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		res.Status = "failed"
		res.Reason = "SIGKILL failed: " + err.Error()
		return res
	}
	res.Status = "applied"
	res.Reason = "SIGKILL sent after guard verification"
	res.Args = []string{"SIGKILL", strconv.Itoa(pid)}
	res.TTLSeconds = 0
	m.mu.Lock()
	m.state["pid:"+strconv.Itoa(pid)+"|kill_process"] = &StateEntry{
		Key: "pid:" + strconv.Itoa(pid) + "|kill_process", Action: "kill_process", AlertID: alert.ID,
		PID: pid, Comm: alert.Actor.Comm, Starttime: alert.Actor.Starttime,
		CreatedAt: time.Now(), ExpiresAt: time.Now().AddDate(100, 0, 0), Backend: "kernel",
		RuleArgs: []string{"SIGKILL", strconv.Itoa(pid)},
	}
	m.saveStateLocked()
	m.mu.Unlock()
	return res
}
