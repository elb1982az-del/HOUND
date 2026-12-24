package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"hound/internal/config"
	"hound/internal/evidence"
	"hound/internal/export"
	"hound/internal/model"
	"hound/internal/pipeline"
	"hound/internal/respond"
	"hound/internal/sockclient"
)

func main() {
	var (
		configFile  = flag.String("config", "", "config JSON file")
		socketPath  = flag.String("socket", "", "listen on unix stream socket for JSONL alerts")
		stateFile   = flag.String("state-file", "", "response state file override")
		evidenceDir = flag.String("evidence-dir", "", "evidence directory override")
		dryRun      = flag.Bool("dry-run", false, "dry-run: plan actions without applying")
		killProcess = flag.Bool("kill-process", false, "enable kill_process for ebpf alerts")
		alertFile   = flag.String("alert-file", "", "append processed alerts JSONL")
		stdout      = flag.Bool("stdout", false, "write processed alerts JSONL to stdout")
	)
	flag.Parse()
	cfg, err := config.Load(*configFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		os.Exit(2)
	}
	if *stateFile != "" {
		cfg.Response.StateFile = *stateFile
	}
	if *evidenceDir != "" {
		cfg.Export.EvidenceDir = *evidenceDir
	}
	logger := log.New(os.Stderr, "hound-respond: ", log.LstdFlags)
	enabled := cfg.Response.Enabled
	if !enabled {
		logger.Printf("warning: response.enabled is false; actions will not be applied")
	}
	respMgr, err := respond.New(cfg.Response, enabled, *dryRun, *killProcess, logger)
	if err != nil {
		logger.Printf("responder init warning: %v", err)
	}
	ev := evidence.NewWriter(cfg.Export.EvidenceDir)
	exp := export.New(cfg.Export, logger)
	proc := &pipeline.Processor{
		Cfg: cfg, Ev: ev, Resp: respMgr, Exp: exp,
		Stdout: *stdout, StdoutW: os.Stdout, AlertFile: *alertFile, Logger: logger,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *socketPath != "" {
		err = runSocket(ctx, *socketPath, proc, logger)
	} else {
		err = runStdin(ctx, proc, logger)
	}
	proc.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func processAlertLine(proc *pipeline.Processor, line []byte) (model.Alert, error) {
	var alert model.Alert
	if err := json.Unmarshal(line, &alert); err != nil {
		return alert, err
	}
	if alert.Schema == "" {
		alert.Schema = "hound.alert.v1"
	}
	return proc.ProcessExternal(&alert), nil
}

func runStdin(ctx context.Context, proc *pipeline.Processor, logger *log.Logger) error {
	done := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			if _, err := processAlertLine(proc, line); err != nil {
				logger.Printf("invalid alert line: %v", err)
			}
		}
		done <- sc.Err()
	}()
	select {
	case <-ctx.Done():
		logger.Printf("signal received; exiting cleanly")
		return nil
	case err := <-done:
		return err
	}
}

func runSocket(ctx context.Context, path string, proc *pipeline.Processor, logger *log.Logger) error {
	if st, err := os.Stat(path); err == nil {
		if st.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(path)
		} else {
			return fmt.Errorf("socket path exists and is not a socket: %s", path)
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	_ = os.Chmod(path, 0660)
	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-ctx.Done():
					errCh <- nil
				default:
					errCh <- err
				}
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
				for sc.Scan() {
					line := sc.Bytes()
					if len(line) == 0 {
						continue
					}
					final, err := processAlertLine(proc, line)
					ack := sockclient.Ack{OK: err == nil, Alert: &final}
					if err != nil {
						ack.Error = err.Error()
						logger.Printf("invalid socket alert: %v", err)
					}
					b, _ := json.Marshal(ack)
					_, _ = c.Write(append(b, '\n'))
				}
			}(conn)
		}
	}()
	logger.Printf("listening on unix socket %s", path)
	select {
	case <-ctx.Done():
		logger.Printf("signal received; closing socket")
		_ = ln.Close()
		wg.Wait()
		return nil
	case err := <-errCh:
		_ = ln.Close()
		wg.Wait()
		return err
	}
}
