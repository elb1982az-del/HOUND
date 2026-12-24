package ingest

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"hound/internal/model"
)

type Parsed struct {
	Timestamp    time.Time
	IP           string
	Method       string
	Path         string
	QueryKeys    []string
	UserHash     string
	PassHash     string
	Status       int
	UA           string
	UAFamily     string
	RawLine      string
}

var combinedRe = regexp.MustCompile(`^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?`)
var methodRe = regexp.MustCompile(`^[A-Z]+$`)

func HashSecret(s string) string {
	if s == "" {
		return ""
	}
	h := sha256.Sum256([]byte("hound-cred-v1:" + s))
	return hex.EncodeToString(h[:16])
}

func UAFamily(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case l == "":
		return "none"
	case strings.Contains(l, "sqlmap"):
		return "sqlmap"
	case strings.Contains(l, "nikto"):
		return "nikto"
	case strings.Contains(l, "nmap"):
		return "nmap"
	case strings.Contains(l, "masscan"):
		return "masscan"
	case strings.Contains(l, "curl"):
		return "curl"
	case strings.Contains(l, "wget"):
		return "wget"
	case strings.Contains(l, "python-requests"), strings.Contains(l, "python-urllib"), strings.Contains(l, "aiohttp"), strings.Contains(l, "httpx"):
		return "python"
	case strings.Contains(l, "go-http-client"):
		return "go"
	case strings.Contains(l, "powershell"):
		return "powershell"
	case strings.Contains(l, "scrapy"):
		return "scrapy"
	case strings.Contains(l, "headlesschrome"), strings.Contains(l, "chrome"):
		return "chrome"
	case strings.Contains(l, "firefox"):
		return "firefox"
	case strings.Contains(l, "safari"):
		return "safari"
	case strings.Contains(l, "mozilla"):
		return "browser"
	default:
		return "other"
	}
}

func sanitizeRaw(method, path string, keys []string, status int) string {
	k := strings.Join(keys, "&")
	if k != "" {
		return fmt.Sprintf("%s %s?%s %d", method, path, k, status)
	}
	return fmt.Sprintf("%s %s %d", method, path, status)
}

func splitPathQuery(raw string) (string, []string, string, string) {
	u, err := url.Parse(raw)
	if err != nil {
		// Fallback manual split.
		p := raw
		q := ""
		if i := strings.IndexByte(raw, '?'); i >= 0 {
			p = raw[:i]
			q = raw[i+1:]
		}
		var keys []string
		for _, kv := range strings.Split(q, "&") {
			if kv == "" {
				continue
			}
			if i := strings.IndexByte(kv, '='); i >= 0 {
				keys = append(keys, kv[:i])
			} else {
				keys = append(keys, kv)
			}
		}
		return p, keys, "", ""
	}
	vals := u.Query()
	var keys []string
	var user, pass string
	for k, vs := range vals {
		keys = append(keys, k)
		lk := strings.ToLower(k)
		v := ""
		if len(vs) > 0 {
			v = vs[0]
		}
		if isUserKey(lk) && user == "" {
			user = v
		}
		if isPassKey(lk) && pass == "" {
			pass = v
		}
	}
	return u.Path, keys, user, pass
}

func isUserKey(k string) bool {
	switch k {
	case "user", "username", "user_name", "login", "email", "account", "uid":
		return true
	}
	return false
}

func isPassKey(k string) bool {
	switch k {
	case "pass", "password", "passwd", "pwd", "pass_word", "secret":
		return true
	}
	return false
}

func parseQueryString(q string) ([]string, string, string) {
	vals, err := url.ParseQuery(strings.TrimPrefix(q, "?"))
	if err != nil {
		return nil, "", ""
	}
	var keys []string
	var user, pass string
	for k, vs := range vals {
		keys = append(keys, k)
		lk := strings.ToLower(k)
		v := ""
		if len(vs) > 0 {
			v = vs[0]
		}
		if isUserKey(lk) && user == "" {
			user = v
		}
		if isPassKey(lk) && pass == "" {
			pass = v
		}
	}
	return keys, user, pass
}

func parseTimestamp(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		if n > 1e12 {
			return time.UnixMilli(int64(n)), true
		}
		if n > 1e9 {
			return time.Unix(int64(n), int64((n-float64(int64(n)))*1e9)), true
		}
	}
	layouts := []string{
		time.RFC3339Nano, time.RFC3339,
		"02/Jan/2006:15:04:05 -0700",
		"02/Jan/2006:15:04:05",
		"2006-01-02 15:04:05.000", "2006-01-02 15:04:05",
		"Jan _2 15:04:05",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func ParseLine(line string) (Parsed, bool) {
	line = strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(line) == "" {
		return Parsed{}, false
	}
	if strings.HasPrefix(strings.TrimSpace(line), "{") {
		if p, ok := parseJSONLine(line); ok {
			return p, true
		}
	}
	if m := combinedRe.FindStringSubmatch(line); m != nil {
		ts, ok := parseTimestamp(m[2])
		if !ok {
			ts = time.Now().UTC()
		}
		req := strings.Split(m[3], " ")
		method, target := "GET", m[3]
		if len(req) >= 2 {
			method, target = req[0], req[1]
		}
		st, _ := strconv.Atoi(m[4])
		ua := m[7]
		path, keys, user, pass := splitPathQuery(target)
		return Parsed{
			Timestamp: ts, IP: m[1], Method: method, Path: path,
			QueryKeys: keys, UserHash: HashSecret(user), PassHash: HashSecret(pass),
			Status: st, UA: ua, UAFamily: UAFamily(ua),
			RawLine: sanitizeRaw(method, path, keys, st),
		}, true
	}
	return parseFallback(line)
}

func parseJSONLine(line string) (Parsed, bool) {
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		return Parsed{}, false
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k]; ok {
				switch x := v.(type) {
				case string:
					return x
				case float64:
					return strconv.FormatFloat(x, 'f', -1, 64)
				}
			}
		}
		return ""
	}
	p := Parsed{
		IP:      str("ip", "src", "source", "client", "remote_addr", "remote_ip"),
		Method:  strings.ToUpper(str("method")),
		Path:    str("path", "uri", "route"),
		UA:      str("ua", "user_agent", "agent"),
		RawLine: "",
	}
	if p.IP == "" {
		p.IP = str("remote")
	}
	if ts, ok := parseTimestamp(str("timestamp", "time", "ts", "@timestamp")); ok {
		p.Timestamp = ts
	} else {
		p.Timestamp = time.Now().UTC()
	}
	if s := str("status", "code", "status_code"); s != "" {
		p.Status, _ = strconv.Atoi(s)
	}
	req := str("request")
	if req != "" {
		parts := strings.Split(req, " ")
		if len(parts) >= 2 {
			if p.Method == "" || p.Method == "GET" {
				if methodRe.MatchString(parts[0]) {
					p.Method = parts[0]
				}
			}
			if p.Path == "" {
				p.Path = parts[1]
			}
		}
	}
	if p.Path == "" {
		p.Path = "/"
	}
	user := str("username", "user", "email")
	pass := str("password", "passwd", "pwd")
	path, keys, qu, qp := splitPathQuery(p.Path)
	if q := str("query"); q != "" {
		qk, u2, p2 := parseQueryString(q)
		keys = append(keys, qk...)
		if user == "" {
			user = u2
		}
		if pass == "" {
			pass = p2
		}
	}
	if user == "" {
		user = qu
	}
	if pass == "" {
		pass = qp
	}
	if p.Method == "" {
		p.Method = "GET"
	}
	p.Path = path
	p.QueryKeys = keys
	p.UserHash = HashSecret(user)
	p.PassHash = HashSecret(pass)
	p.UAFamily = UAFamily(p.UA)
	p.RawLine = sanitizeRaw(p.Method, p.Path, p.QueryKeys, p.Status)
	return p, true
}

func parseFallback(line string) (Parsed, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return Parsed{}, false
	}
	p := Parsed{Method: "GET", UAFamily: "none", Timestamp: time.Now().UTC()}
	hasPath := false
	hasStatus := false
	ip := ""
	// Common fallback: optional IP, optional METHOD, /path[?query], status, maybe UA.
	for i, f := range fields {
		if strings.HasPrefix(f, "/") {
			p.Path = f
			hasPath = true
			if i > 0 && methodRe.MatchString(fields[i-1]) {
				p.Method = fields[i-1]
			}
			if i > 0 && !methodRe.MatchString(fields[i-1]) && isIP(fields[i-1]) && ip == "" {
				ip = fields[i-1]
			}
			// status token after path
			if i+1 < len(fields) {
				if st, err := strconv.Atoi(fields[i+1]); err == nil && st >= 100 && st < 600 {
					p.Status = st
					hasStatus = true
					if i+2 < len(fields) && fields[i+2] != "-" {
						p.UA = fields[i+2]
						p.UAFamily = UAFamily(p.UA)
					}
				}
			}
			break
		}
		if methodRe.MatchString(f) {
			p.Method = f
		}
		if isIP(f) && ip == "" {
			ip = f
		}
	}
	if !hasPath {
		return Parsed{}, false
	}
	if !hasStatus {
		for _, f := range fields {
			if st, err := strconv.Atoi(f); err == nil && st >= 100 && st < 600 {
				p.Status = st
				hasStatus = true
				break
			}
		}
	}
	path, keys, user, pass := splitPathQuery(p.Path)
	p.Path = path
	p.QueryKeys = keys
	p.UserHash = HashSecret(user)
	p.PassHash = HashSecret(pass)
	if ip == "" {
		ip = "0.0.0.0"
	}
	p.IP = ip
	if p.Status == 0 {
		p.Status = 200
	}
	p.RawLine = sanitizeRaw(p.Method, p.Path, p.QueryKeys, p.Status)
	return p, true
}

func isIP(s string) bool {
	if strings.Contains(s, ":") {
		return true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func ParseReader(scn *bufio.Scanner, fn func(Parsed)) error {
	for scn.Scan() {
		if p, ok := ParseLine(scn.Text()); ok {
			fn(p)
		}
	}
	return scn.Err()
}

func EventFromParsed(p Parsed) model.Event {
	return model.Event{
		Timestamp:    p.Timestamp,
		Source:       "http",
		IP:           p.IP,
		UA:           p.UA,
		UAFamily:     p.UAFamily,
		Method:       p.Method,
		Path:         p.Path,
		QueryKeys:    p.QueryKeys,
		UsernameHash: p.UserHash,
		PasswordHash: p.PassHash,
		Status:       p.Status,
		RawLine:      p.RawLine,
	}
}
