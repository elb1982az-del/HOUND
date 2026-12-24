package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hound/internal/model"
)

type Engine struct {
	mu           sync.Mutex
	threshold    int
	window       time.Duration
	warmup       int
	actors       map[string]*actorState
	cooldown     time.Duration
	clock        func() time.Time
}

type actorState struct {
	events       []model.Event
	lastAlert    time.Time
	lastAlertSig string
	totalSeen    int
	firstSeen    time.Time
}

type Detection struct {
	Alert    model.Alert
	Evidence *model.EvidenceData
}

func New(threshold int, windowSeconds float64, warmup int) *Engine {
	if threshold <= 0 || threshold > 100 {
		threshold = 70
	}
	if windowSeconds <= 0 {
		windowSeconds = 10
	}
	if warmup <= 0 {
		warmup = 3
	}
	return &Engine{
		threshold: threshold,
		window:    time.Duration(windowSeconds * float64(time.Second)),
		warmup:    warmup,
		actors:    make(map[string]*actorState),
		cooldown:  time.Second,
		clock:     func() time.Time { return time.Now().UTC() },
	}
}

func ActorKey(e model.Event) string {
	if e.Source == "ebpf" {
		return fmt.Sprintf("pid:%d", e.PID)
	}
	return e.IP + "|" + e.UAFamily
}

func NewID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("h-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// Observe adds an event and returns a Detection if an alert threshold is crossed.
func (e *Engine) Observe(ev model.Event) *Detection {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = e.clock()
	}
	key := ActorKey(ev)
	st := e.actors[key]
	if st == nil {
		st = &actorState{firstSeen: ev.Timestamp}
		e.actors[key] = st
	}
	st.events = append(st.events, ev)
	st.totalSeen++
	cutoff := ev.Timestamp.Add(-e.window)
	// Trim to sliding window using event time (handles replay logs).
	keep := st.events[:0]
	for _, x := range st.events {
		if !x.Timestamp.Before(cutoff) {
			keep = append(keep, x)
		}
	}
	st.events = keep
	if len(st.events) == 0 {
		return nil
	}

	signals, evd := e.score(st, ev)
	score := 0
	for _, s := range signals {
		score += s.Score
	}
	if score > 100 {
		score = 100
	}
	if score < e.threshold {
		return nil
	}
	// Warm-up baseline: a single normal request never alerts. Also require at
	// least warmup events in the window before firing.
	if len(st.events) < e.warmup && st.totalSeen < e.warmup {
		return nil
	}
	sigKey := ""
	for _, s := range signals {
		sigKey += s.Name + ","
	}
	if !st.lastAlert.IsZero() && ev.Timestamp.Sub(st.lastAlert) < e.cooldown && sigKey == st.lastAlertSig {
		return nil
	}
	st.lastAlert = ev.Timestamp
	st.lastAlertSig = sigKey

	first := st.events[0].Timestamp
	last := st.events[len(st.events)-1].Timestamp
	for _, x := range st.events {
		if x.Timestamp.Before(first) {
			first = x.Timestamp
		}
		if x.Timestamp.After(last) {
			last = x.Timestamp
		}
	}
	secs := last.Sub(first).Seconds()
	if secs < 0 {
		secs = 0
	}
	actor := model.Actor{Type: "ip", IP: ev.IP, UA: ev.UA, UAFamily: ev.UAFamily}
	if ev.Source == "ebpf" {
		actor = model.Actor{Type: "pid", PID: ev.PID, Comm: ev.Comm, Starttime: ev.Starttime}
	}
	recActions := recommended(ev.Source, signals)
	alert := model.Alert{
		Schema:             "hound.alert.v1",
		ID:                 NewID(),
		Timestamp:          ev.Timestamp.UTC().Format(time.RFC3339Nano),
		Source:             ev.Source,
		Actor:              actor,
		Signals:            signals,
		Score:              score,
		Threshold:          e.threshold,
		Window:             model.Window{Start: first.UTC().Format(time.RFC3339Nano), End: last.UTC().Format(time.RFC3339Nano), Seconds: round3(secs)},
		RecommendedActions: recActions,
		Evidence:           evd,
	}
	return &Detection{Alert: alert, Evidence: evd}
}

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }

func recommended(source string, signals []model.Signal) []string {
	if source == "ebpf" {
		return []string{"kill_process"}
	}
	hasAuth := false
	hasErr := false
	for _, s := range signals {
		if s.Name == "cred_velocity" {
			hasAuth = true
		}
		if s.Name == "error_learning" {
			hasErr = true
		}
	}
	if hasAuth {
		return []string{"drop_session", "block"}
	}
	if hasErr {
		return []string{"ratelimit", "block"}
	}
	return []string{"block"}
}

func clampScore(n int) int {
	if n < 0 {
		return 0
	}
	if n > 100 {
		return 100
	}
	return n
}

func (e *Engine) score(st *actorState, latest model.Event) ([]model.Signal, *model.EvidenceData) {
	if latest.Source == "ebpf" {
		return e.scoreEBPF(st, latest)
	}
	return e.scoreHTTP(st, latest)
}

func isAuthPath(p string) bool {
	l := strings.ToLower(p)
	tokens := []string{"login", "signin", "sign-in", "signon", "token", "auth", "oauth", "session", "jwt", "sso", "/logon"}
	for _, t := range tokens {
		if strings.Contains(l, t) {
			return true
		}
	}
	return false
}

func (e *Engine) scoreHTTP(st *actorState, latest model.Event) ([]model.Signal, *model.EvidenceData) {
	evs := st.events
	first := evs[0].Timestamp
	last := evs[len(evs)-1].Timestamp
	for _, x := range evs {
		if x.Timestamp.Before(first) {
			first = x.Timestamp
		}
		if x.Timestamp.After(last) {
			last = x.Timestamp
		}
	}
	span := last.Sub(first).Seconds()
	if span < 1 {
		span = 1
	}
	n := len(evs)
	rps := float64(n) / span

	paths := map[string]int{}
	qkeys := map[string]int{}
	statusCounts := map[string]int{}
	numericPrefix := map[string]map[int]bool{}
	errCount := 0
	err404 := 0
	for _, x := range evs {
		if x.Path != "" {
			paths[x.Path]++
		}
		for _, k := range x.QueryKeys {
			qkeys[k]++
		}
		if x.Status > 0 {
			statusCounts[strconv.Itoa(x.Status)]++
		}
		if x.Status == 400 || x.Status == 401 || x.Status == 403 || x.Status == 404 {
			errCount++
		}
		if x.Status == 404 || x.Status == 403 {
			err404++
		}
		// sequential numeric suffix detection
		base, num, ok := splitNumericSuffix(x.Path)
		if ok {
			if numericPrefix[base] == nil {
				numericPrefix[base] = map[int]bool{}
			}
			numericPrefix[base][num] = true
		}
	}
	seqMax := 0
	for _, nums := range numericPrefix {
		if len(nums) > seqMax {
			seqMax = len(nums)
		}
	}
	// ---- probe_sweep ----
	ps := 0
	psDetails := map[string]any{}
	if len(st.events) >= 2 {
		if rps >= 3 {
			ps += 15
			psDetails["velocity_ge_3_rps"] = true
		}
		if rps >= 10 {
			ps += 25
			psDetails["velocity_ge_10_rps"] = true
		}
	}
	dp := len(paths)
	if dp >= 10 {
		ps += 15
		psDetails["many_distinct_paths"] = dp
	}
	if dp >= 20 {
		ps += 20
		psDetails["very_many_distinct_paths"] = dp
	}
	dq := len(qkeys)
	if dq >= 5 {
		ps += 15
		psDetails["many_query_keys"] = dq
	}
	if dq >= 10 {
		ps += 15
		psDetails["very_many_query_keys"] = dq
	}
	if seqMax >= 3 {
		ps += 40
		psDetails["sequential_numeric_paths"] = seqMax
	}
	if err404 >= 4 && (float64(err404)/float64(n)) >= 0.3 {
		ps += 30
		psDetails["notfound_forbidden_concentration"] = round3(float64(err404) / float64(n))
	}
	// baseline comparison
	elapsedTotal := last.Sub(st.firstSeen).Seconds()
	if elapsedTotal < 1 {
		elapsedTotal = 1
	}
	baselineRPS := float64(st.totalSeen) / elapsedTotal
	psDetails["rps"] = round3(rps)
	psDetails["baseline_rps"] = round3(baselineRPS)
	psDetails["distinct_paths"] = dp
	psDetails["distinct_query_keys"] = dq
	psDetails["events"] = n
	ps = clampScore(ps)

	// ---- error_learning ----
	el := 0
	elDetails := map[string]any{}
	run := 0
	maxRun := 0
	transitions := 0
	prevWasErr := false
	samePathQKeys := map[string]map[string]bool{}
	for _, x := range evs {
		isErr := x.Status == 400 || x.Status == 401 || x.Status == 403 || x.Status == 404
		if isErr {
			run++
			if run > maxRun {
				maxRun = run
			}
			prevWasErr = true
		} else if x.Status >= 200 && x.Status < 300 {
			if prevWasErr && run >= 1 {
				transitions++
			}
			prevWasErr = false
			run = 0
		} else {
			prevWasErr = false
			run = 0
		}
		if len(x.QueryKeys) > 0 && x.Path != "" {
			if samePathQKeys[x.Path] == nil {
				samePathQKeys[x.Path] = map[string]bool{}
			}
			for _, k := range x.QueryKeys {
				samePathQKeys[x.Path][k] = true
			}
		}
	}
	maxSame := 0
	for _, m := range samePathQKeys {
		if len(m) > maxSame {
			maxSame = len(m)
		}
	}
	if maxRun >= 3 && transitions >= 1 {
		el += 45
		elDetails["error_run_then_success"] = maxRun
		elDetails["error_success_transitions"] = transitions
	}
	if transitions >= 2 {
		el += 15
		elDetails["multiple_shape_changes"] = transitions
	}
	if errCount >= 3 && dq >= 4 {
		el += 30
		elDetails["parameter_guessing_on_errors"] = dq
	}
	if maxSame >= 4 && errCount >= 2 {
		el += 15
		elDetails["repeated_path_varying_params"] = maxSame
	}
	if errCount >= 5 {
		el += 15
		elDetails["error_count"] = errCount
	}
	el = clampScore(el)

	// ---- cred_velocity ----
	cv := 0
	cvDetails := map[string]any{}
	authCount := 0
	authFail := 0
	users := map[string]bool{}
	passes := map[string]bool{}
	for _, x := range evs {
		if !isAuthPath(x.Path) {
			continue
		}
		authCount++
		if x.Status == 401 || x.Status == 403 {
			authFail++
		}
		if x.UsernameHash != "" {
			users[x.UsernameHash] = true
		}
		if x.PasswordHash != "" {
			passes[x.PasswordHash] = true
		}
	}
	if authCount >= 3 {
		cv += 25
		cvDetails["auth_requests_ge_3"] = true
	}
	if authCount >= 5 {
		cv += 20
		cvDetails["auth_requests_ge_5"] = true
	}
	if authFail >= 3 {
		cv += 25
		cvDetails["auth_failures_ge_3"] = authFail
	}
	if authFail >= 5 {
		cv += 15
		cvDetails["auth_failures_ge_5"] = authFail
	}
	if len(users) >= 3 {
		cv += 20
		cvDetails["distinct_usernames_ge_3"] = len(users)
	}
	if len(users) >= 5 {
		cv += 10
		cvDetails["distinct_usernames_ge_5"] = len(users)
	}
	if len(passes) >= 3 {
		cv += 15
		cvDetails["distinct_passwords_ge_3"] = len(passes)
	}
	if authCount > 0 && float64(authCount)/span >= 2 {
		cv += 15
		cvDetails["auth_rate_ge_2_rps"] = true
	}
	cvDetails["auth_requests"] = authCount
	cvDetails["auth_failures"] = authFail
	cvDetails["distinct_usernames"] = len(users)
	cvDetails["distinct_passwords"] = len(passes)
	cv = clampScore(cv)

	var signals []model.Signal
	if ps > 0 {
		signals = append(signals, model.Signal{Name: "probe_sweep", Score: ps, Details: psDetails})
	}
	if el > 0 {
		signals = append(signals, model.Signal{Name: "error_learning", Score: el, Details: elDetails})
	}
	if cv > 0 {
		signals = append(signals, model.Signal{Name: "cred_velocity", Score: cv, Details: cvDetails})
	}
	evd := buildHTTPEvidence(evs, span, rps, paths, qkeys, statusCounts)
	return signals, evd
}

func splitNumericSuffix(p string) (string, int, bool) {
	i := len(p)
	for i > 0 && p[i-1] >= '0' && p[i-1] <= '9' {
		i--
	}
	if i == len(p) || i == 0 {
		return "", 0, false
	}
	// Require a non-digit just before; base includes trailing slash or separator.
	n, err := strconv.Atoi(p[i:])
	if err != nil {
		return "", 0, false
	}
	base := p[:i]
	if base == "" || base == "/" {
		return "", 0, false
	}
	// Avoid matching purely numeric path components like /v1 (still okay if base /v? no).
	if !strings.ContainsAny(base, "/-_.?") && len(base) < 3 {
		return "", 0, false
	}
	return base, n, true
}

func buildHTTPEvidence(evs []model.Event, span, rps float64, paths, qkeys, statusCounts map[string]int) *model.EvidenceData {
	const capSamples = 200
	samples := make([]model.RequestSample, 0, len(evs))
	for i, x := range evs {
		if i >= capSamples {
			break
		}
		samples = append(samples, model.RequestSample{
			TS: x.Timestamp.UTC().Format(time.RFC3339Nano), Method: x.Method, Path: x.Path,
			QueryKeys: x.QueryKeys, Status: x.Status, UA: x.UA, Line: x.RawLine,
		})
	}
	ia := model.InterArrival{Count: 0}
	if len(evs) >= 2 {
		var diffs []float64
		for i := 1; i < len(evs); i++ {
			d := evs[i].Timestamp.Sub(evs[i-1].Timestamp).Seconds() * 1000
			if d < 0 {
				d = 0
			}
			diffs = append(diffs, d)
		}
		sort.Float64s(diffs)
		sum := 0.0
		for _, d := range diffs {
			sum += d
		}
		ia = model.InterArrival{Count: len(diffs), MinMS: round3(diffs[0]), MaxMS: round3(diffs[len(diffs)-1]), AvgMS: round3(sum / float64(len(diffs)))}
	}
	sc := map[string]int{}
	for k, v := range statusCounts {
		sc[k] = v
	}
	rawLine := ""
	if len(evs) > 0 {
		rawLine = evs[len(evs)-1].RawLine
	}
	return &model.EvidenceData{
		Samples: samples, DistinctPaths: len(paths), DistinctQueryKeys: len(qkeys),
		RPS: round3(rps), InterArrival: ia, StatusCounts: sc, RawPathLine: rawLine,
	}
}

func (e *Engine) scoreEBPF(st *actorState, latest model.Event) ([]model.Signal, *model.EvidenceData) {
	evs := st.events
	first := evs[0].Timestamp
	last := evs[len(evs)-1].Timestamp
	for _, x := range evs {
		if x.Timestamp.Before(first) {
			first = x.Timestamp
		}
		if x.Timestamp.After(last) {
			last = x.Timestamp
		}
	}
	span := last.Sub(first).Seconds()
	if span < 1 {
		span = 1
	}
	connects := 0
	execs := 0
	ports := map[int]bool{}
	hosts := map[string]bool{}
	hostPorts := map[string]map[int]bool{}
	portCounts := map[int]int{}
	lastExec := time.Time{}
	postExecConnects := 0
	postExecPorts := map[int]bool{}
	minPortsPerHost := 0
	for _, x := range evs {
		if x.EventType == "execve" {
			execs++
			if x.Timestamp.After(lastExec) {
				lastExec = x.Timestamp
			}
			continue
		}
		connects++
		if x.DestPort > 0 {
			ports[x.DestPort] = true
			portCounts[x.DestPort]++
		}
		hosts[x.DestIP] = true
		if hostPorts[x.DestIP] == nil {
			hostPorts[x.DestIP] = map[int]bool{}
		}
		if x.DestPort > 0 {
			hostPorts[x.DestIP][x.DestPort] = true
		}
		if !lastExec.IsZero() && x.Timestamp.Sub(lastExec) >= 0 && x.Timestamp.Sub(lastExec) <= 2*time.Second {
			postExecConnects++
			if x.DestPort > 0 {
				postExecPorts[x.DestPort] = true
			}
		}
	}
	// Also count connects that happened before any exec but within 2s after a later exec? Keep causal.
	_ = execs
	maxHostPorts := 0
	for _, ps := range hostPorts {
		if len(ps) > maxHostPorts {
			maxHostPorts = len(ps)
		}
	}
	// Rapid retry burst: >=5 connects within 1s.
	rapidBurst := 0
	for i := range evs {
		if evs[i].EventType == "execve" {
			continue
		}
		c := 0
		for j := i; j < len(evs); j++ {
			if evs[j].EventType == "execve" {
				continue
			}
			if evs[j].Timestamp.Sub(evs[i].Timestamp) <= time.Second {
				c++
			}
		}
		if c > rapidBurst {
			rapidBurst = c
		}
	}
	_ = minPortsPerHost
	rps := float64(connects) / span

	// probe_sweep (ebpf)
	ps := 0
	psd := map[string]any{}
	if len(ports) >= 5 {
		ps += 25
		psd["distinct_ports_ge_5"] = len(ports)
	}
	if len(ports) >= 10 {
		ps += 25
		psd["distinct_ports_ge_10"] = len(ports)
	}
	if rps >= 5 {
		ps += 20
		psd["connect_rate_ge_5_rps"] = round3(rps)
	}
	if len(hosts) >= 2 {
		ps += 10
		psd["distinct_hosts_ge_2"] = len(hosts)
	}
	if connects >= 10 {
		ps += 10
		psd["connect_count_ge_10"] = connects
	}
	psd["distinct_ports"] = len(ports)
	psd["distinct_hosts"] = len(hosts)
	psd["connects"] = connects
	ps = clampScore(ps)

	// error_learning (ebpf)
	el := 0
	eld := map[string]any{}
	if maxHostPorts >= 3 {
		el += 50
		eld["same_host_distinct_ports_ge_3"] = maxHostPorts
	}
	if rapidBurst >= 5 {
		el += 25
		eld["rapid_retry_burst_ge_5"] = rapidBurst
	}
	if postExecConnects >= 3 {
		el += 25
		eld["post_exec_connect_burst_ge_3"] = postExecConnects
	}
	eld["max_host_ports"] = maxHostPorts
	el = clampScore(el)

	// cred_velocity (ebpf)
	cv := 0
	cvd := map[string]any{}
	maxSamePort := 0
	for _, c := range portCounts {
		if c > maxSamePort {
			maxSamePort = c
		}
	}
	if postExecConnects >= 3 {
		cv += 30
		cvd["post_exec_connect_burst"] = postExecConnects
	}
	if len(postExecPorts) >= 3 {
		cv += 30
		cvd["post_exec_distinct_ports_ge_3"] = len(postExecPorts)
	}
	if maxSamePort >= 5 {
		cv += 25
		cvd["same_port_burst_ge_5"] = maxSamePort
	}
	if postExecConnects > 0 && float64(postExecConnects)/span >= 2 {
		cv += 15
		cvd["post_exec_rate_ge_2_rps"] = true
	}
	cvd["post_exec_connects"] = postExecConnects
	cvd["max_same_port_connects"] = maxSamePort
	cv = clampScore(cv)

	var signals []model.Signal
	if ps > 0 {
		signals = append(signals, model.Signal{Name: "probe_sweep", Score: ps, Details: psd})
	}
	if el > 0 {
		signals = append(signals, model.Signal{Name: "error_learning", Score: el, Details: eld})
	}
	if cv > 0 {
		signals = append(signals, model.Signal{Name: "cred_velocity", Score: cv, Details: cvd})
	}
	evd := buildEBPFEvidence(evs, rps, connects)
	return signals, evd
}

func buildEBPFEvidence(evs []model.Event, rps float64, connects int) *model.EvidenceData {
	const capEvents = 200
	ke := make([]model.KernelEvent, 0, len(evs))
	for i, x := range evs {
		if i >= capEvents {
			break
		}
		et := x.EventType
		if et == "" {
			et = "connect"
		}
		res := x.Result
		if res == "" {
			res = "attempt"
		}
		ke = append(ke, model.KernelEvent{
			TS: x.Timestamp.UTC().Format(time.RFC3339Nano), DstIP: x.DestIP, DstPort: x.DestPort,
			Result: res, EventType: et, Comm: x.Comm,
		})
	}
	return &model.EvidenceData{Events: ke, RPS: round3(rps)}
}

// BuildEvidenceRecord combines an alert with evidence data.
func BuildEvidenceRecord(alert model.Alert, ed *model.EvidenceData) model.EvidenceRecord {
	resp := alert.Response
	if resp == nil {
		resp = []model.ActionResult{}
	}
	rec := model.EvidenceRecord{
		Schema: "hound.evidence.v1", AlertID: alert.ID, Source: alert.Source,
		Timestamp: alert.Timestamp, Actor: alert.Actor, Signals: alert.Signals,
		Score: alert.Score, Window: alert.Window, Response: resp,
	}
	if ed == nil {
		ed = alert.Evidence
	}
	if ed != nil {
		if alert.Source == "http" {
			he := &model.HTTPEvidence{
				Samples: ed.Samples, DistinctPaths: ed.DistinctPaths, DistinctQueryKeys: ed.DistinctQueryKeys,
				RPS: ed.RPS, InterArrival: ed.InterArrival, StatusCounts: ed.StatusCounts, RawPathLine: ed.RawPathLine,
			}
			rec.HTTP = he
		} else {
			evs := ed.Events
			if evs == nil {
				evs = []model.KernelEvent{}
			}
			rec.EBPF = &model.EBPFEvidence{
				PID: alert.Actor.PID, Comm: alert.Actor.Comm, Starttime: alert.Actor.Starttime, Events: evs,
			}
		}
	}
	return rec
}
