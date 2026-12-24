package proxy

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"hound/internal/config"
	"hound/internal/engine"
	"hound/internal/ingest"
	"hound/internal/model"
	"hound/internal/pipeline"
	"hound/internal/respond"
)

type sessionTracker struct {
	mu    sync.Mutex
	conns map[net.Conn]string
	byIP  map[string]map[net.Conn]bool
}

func newSessionTracker() *sessionTracker {
	return &sessionTracker{conns: map[net.Conn]string{}, byIP: map[string]map[net.Conn]bool{}}
}

func remoteIP(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

func (s *sessionTracker) add(c net.Conn) {
	ip := remoteIP(c.RemoteAddr().String())
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns[c] = ip
	if s.byIP[ip] == nil {
		s.byIP[ip] = map[net.Conn]bool{}
	}
	s.byIP[ip][c] = true
}

func (s *sessionTracker) remove(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ip, ok := s.conns[c]
	if !ok {
		return
	}
	delete(s.conns, c)
	if m := s.byIP[ip]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(s.byIP, ip)
		}
	}
}

func (s *sessionTracker) closeIP(ip string) []string {
	s.mu.Lock()
	var conns []net.Conn
	for c := range s.byIP[ip] {
		conns = append(conns, c)
	}
	delete(s.byIP, ip)
	for _, c := range conns {
		delete(s.conns, c)
	}
	s.mu.Unlock()
	var closed []string
	for _, c := range conns {
		closed = append(closed, fmt.Sprintf("remote=%s local=%s", c.RemoteAddr(), c.LocalAddr()))
		_ = c.Close()
	}
	return closed
}

func (s *sessionTracker) closeAll() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = map[net.Conn]string{}
	s.byIP = map[string]map[net.Conn]bool{}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

type Server struct {
	cfg       config.Config
	upstream  *url.URL
	eng       *engine.Engine
	proc      *pipeline.Processor
	resp      *respond.Manager
	logger    *log.Logger
	tracker   *sessionTracker
	srv       *http.Server
	proxy     *httputil.ReverseProxy
	startedAt time.Time
}

type captureWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *captureWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *captureWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.status = 200
		w.wrote = true
	}
	return w.ResponseWriter.Write(b)
}

func New(cfg config.Config, eng *engine.Engine, proc *pipeline.Processor, resp *respond.Manager, upstream string, logger *log.Logger) (*Server, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", upstream)
	}
	if logger == nil {
		logger = log.New(os.Stderr, "hound-proxy: ", log.LstdFlags)
	}
	s := &Server{cfg: cfg, upstream: u, eng: eng, proc: proc, resp: resp, logger: logger, tracker: newSessionTracker(), startedAt: time.Now()}
	rp := httputil.NewSingleHostReverseProxy(u)
	origDirector := rp.Director
	rp.Director = func(r *http.Request) {
		origDirector(r)
		r.Host = u.Host
		if ip := remoteIP(r.RemoteAddr); ip != "" {
			if prior := r.Header.Get("X-Forwarded-For"); prior != "" {
				r.Header.Set("X-Forwarded-For", prior+", "+ip)
			} else {
				r.Header.Set("X-Forwarded-For", ip)
			}
		}
		r.Header.Set("X-Hound-Proxy", "1")
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("hound upstream error\n"))
	}
	s.proxy = rp
	if resp != nil {
		resp.OnDropSession = func(ip string) []string {
			return s.tracker.closeIP(ip)
		}
	}
	return s, nil
}

func parseCreds(rawQuery string) (map[string]string, []string) {
	vals, _ := url.ParseQuery(rawQuery)
	var keys []string
	creds := map[string]string{}
	for k, vs := range vals {
		keys = append(keys, k)
		lk := strings.ToLower(k)
		v := ""
		if len(vs) > 0 {
			v = vs[0]
		}
		switch lk {
		case "user", "username", "user_name", "login", "email", "account", "uid":
			if _, ok := creds["user"]; !ok {
				creds["user"] = ingest.HashSecret(v)
			}
		case "pass", "password", "passwd", "pwd", "pass_word", "secret":
			if _, ok := creds["pass"]; !ok {
				creds["pass"] = ingest.HashSecret(v)
			}
		}
	}
	sort.Strings(keys)
	return creds, keys
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now().UTC()
	ip := remoteIP(r.RemoteAddr)
	if ip == "" {
		ip = "0.0.0.0"
	}
	ua := r.UserAgent()
	creds, keys := parseCreds(r.URL.RawQuery)
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	method := r.Method
	if method == "" {
		method = "GET"
	}

	record := func(status int) {
		raw := fmt.Sprintf("%s %s", method, path)
		if len(keys) > 0 {
			raw += "?" + strings.Join(keys, "&")
		}
		raw += fmt.Sprintf(" %d", status)
		ev := model.Event{
			Timestamp: start, Source: "http", IP: ip, UA: ua, UAFamily: ingest.UAFamily(ua),
			Method: method, Path: path, QueryKeys: keys,
			UsernameHash: creds["user"], PasswordHash: creds["pass"], Status: status, RawLine: raw,
		}
		det := s.eng.Observe(ev)
		if det != nil {
			s.proc.Handle(&det.Alert, det.Evidence)
		}
	}

	if s.resp != nil && s.resp.Enabled() {
		if s.resp.IsBlocked(ip) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("blocked by hound response policy\n"))
			record(http.StatusForbidden)
			return
		}
		if s.resp.IsThrottled(ip) {
			time.Sleep(50 * time.Millisecond)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("throttled by hound response policy\n"))
			record(http.StatusTooManyRequests)
			return
		}
	}

	cw := &captureWriter{ResponseWriter: w}
	s.proxy.ServeHTTP(cw, r)
	status := cw.status
	if status == 0 {
		status = http.StatusOK
	}
	record(status)
}

func (s *Server) Handler() http.Handler { return s }

func (s *Server) Run(addr string, ctx context.Context) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ln, ctx)
}

func (s *Server) Serve(ln net.Listener, ctx context.Context) error {
	s.srv = &http.Server{
		Handler: s,
		ConnState: func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				s.tracker.add(c)
			case http.StateClosed, http.StateHijacked:
				s.tracker.remove(c)
			}
		},
	}
	errCh := make(chan error, 1)
	go func() {
		err := s.srv.Serve(ln)
		if err == http.ErrServerClosed {
			err = nil
		}
		errCh <- err
	}()
	select {
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shCtx)
		s.tracker.closeAll()
		return <-errCh
	case err := <-errCh:
		s.tracker.closeAll()
		return err
	}
}

func (s *Server) Addr() net.Addr {
	if s.srv == nil {
		return nil
	}
	return nil
}

func (s *Server) CloseSessions(ip string) []string {
	return s.tracker.closeIP(ip)
}
