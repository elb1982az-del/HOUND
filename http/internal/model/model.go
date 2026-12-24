package model

import "time"

// Shared alert vocabulary and evidence types for hound.alert.v1 / hound.evidence.v1.

type Event struct {
	Timestamp    time.Time
	Source       string
	IP           string
	UA           string
	UAFamily     string
	PID          int
	Comm         string
	Starttime    uint64
	Method       string
	Path         string
	QueryKeys    []string
	UsernameHash string
	PasswordHash string
	Status       int
	RawLine      string
	DestIP       string
	DestPort     int
	EventType    string
	Result       string
}

type Actor struct {
	Type      string `json:"type"`
	IP        string `json:"ip,omitempty"`
	UA        string `json:"ua,omitempty"`
	UAFamily  string `json:"ua_family,omitempty"`
	PID       int    `json:"pid,omitempty"`
	Comm      string `json:"comm,omitempty"`
	Starttime uint64 `json:"starttime,omitempty"`
}

type Signal struct {
	Name    string         `json:"name"`
	Score   int            `json:"score"`
	Details map[string]any `json:"details"`
}

type Window struct {
	Start   string  `json:"start"`
	End     string  `json:"end"`
	Seconds float64 `json:"seconds"`
}

type ActionResult struct {
	Action     string         `json:"action"`
	Status     string         `json:"status"`
	Backend    string         `json:"backend,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	Target     string         `json:"target,omitempty"`
	Command    []string       `json:"command,omitempty"`
	Args       []string       `json:"args,omitempty"`
	TTLSeconds int            `json:"ttl_seconds,omitempty"`
	UnbanAt    string         `json:"unban_at,omitempty"`
	Timestamp  string         `json:"timestamp"`
	Details    map[string]any `json:"details,omitempty"`
}

type Alert struct {
	Schema             string         `json:"schema"`
	ID                 string         `json:"id"`
	Timestamp          string         `json:"timestamp"`
	Source             string         `json:"source"`
	Actor              Actor          `json:"actor"`
	Signals            []Signal       `json:"signals"`
	Score              int            `json:"score"`
	Threshold          int            `json:"threshold"`
	Window             Window         `json:"window"`
	EvidenceRef        string         `json:"evidence_ref"`
	RecommendedActions []string       `json:"recommended_actions"`
	Response           []ActionResult `json:"response,omitempty"`
	Evidence           *EvidenceData  `json:"-"`
}

type RequestSample struct {
	TS        string   `json:"ts"`
	Method    string   `json:"method"`
	Path      string   `json:"path"`
	QueryKeys []string `json:"query_keys"`
	Status    int      `json:"status"`
	UA        string   `json:"ua"`
	Line      string   `json:"line"`
}

type InterArrival struct {
	Count int     `json:"count"`
	MinMS float64 `json:"min_ms"`
	MaxMS float64 `json:"max_ms"`
	AvgMS float64 `json:"avg_ms"`
}

type KernelEvent struct {
	TS       string `json:"ts"`
	DstIP    string `json:"dst_ip"`
	DstPort  int    `json:"dst_port,omitempty"`
	Result   string `json:"result"`
	EventType string `json:"event_type,omitempty"`
	Comm     string `json:"comm,omitempty"`
}

type EvidenceData struct {
	Samples           []RequestSample `json:"samples,omitempty"`
	DistinctPaths     int             `json:"distinct_paths,omitempty"`
	DistinctQueryKeys int             `json:"distinct_query_keys,omitempty"`
	RPS               float64         `json:"rps,omitempty"`
	InterArrival      InterArrival    `json:"inter_arrival,omitempty"`
	StatusCounts      map[string]int  `json:"status_counts,omitempty"`
	Events            []KernelEvent   `json:"events,omitempty"`
	RawPathLine       string          `json:"raw_path_line,omitempty"`
}

type HTTPEvidence struct {
	Samples           []RequestSample `json:"samples"`
	DistinctPaths     int             `json:"distinct_paths"`
	DistinctQueryKeys int             `json:"distinct_query_keys"`
	RPS               float64         `json:"rps"`
	InterArrival      InterArrival    `json:"inter_arrival"`
	StatusCounts      map[string]int  `json:"status_counts"`
	RawPathLine       string          `json:"raw_path_line,omitempty"`
}

type EBPFEvidence struct {
	PID       int           `json:"pid"`
	Comm      string        `json:"comm"`
	Starttime uint64        `json:"starttime"`
	Events    []KernelEvent `json:"events"`
}

type EvidenceRecord struct {
	Schema    string         `json:"schema"`
	AlertID   string         `json:"alert_id"`
	Source    string         `json:"source"`
	Timestamp string         `json:"timestamp"`
	Actor     Actor          `json:"actor"`
	Signals   []Signal       `json:"signals"`
	Score     int            `json:"score"`
	Window    Window         `json:"window"`
	HTTP      *HTTPEvidence  `json:"http,omitempty"`
	EBPF      *EBPFEvidence  `json:"ebpf,omitempty"`
	Response  []ActionResult `json:"response"`
}

type IncidentLine struct {
	Timestamp    string `json:"timestamp"`
	AlertID      string `json:"alert_id"`
	EvidenceFile string `json:"evidence_file"`
	SHA256       string `json:"sha256"`
	PrevHash     string `json:"prev_hash"`
}
