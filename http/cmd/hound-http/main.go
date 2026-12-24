package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"hound/internal/config"
	"hound/internal/engine"
	"hound/internal/evidence"
	"hound/internal/export"
	"hound/internal/model"
	"hound/internal/pipeline"
	"hound/internal/proxy"
	"hound/internal/replay"
	"hound/internal/respond"
	"hound/internal/tail"
)

type common struct {
	configFile    string
	alertFile     string
	stdout        bool
	respond       bool
	respondSocket string
	threshold     int
	window        float64
	dryRun        bool
	killProcess   bool
	stateFile     string
	evidenceDir   string
}

func addCommon(fs *flag.FlagSet, c *common) {
	fs.StringVar(&c.configFile, "config", "", "config JSON file")
	fs.StringVar(&c.alertFile, "alert-file", "", "append alerts JSONL to file")
	fs.BoolVar(&c.stdout, "stdout", false, "write alerts JSONL to stdout")
	fs.BoolVar(&c.respond, "respond", false, "run responder in-process using config response block")
	fs.StringVar(&c.respondSocket, "respond-socket", "", "send alerts to hound-respond unix socket")
	fs.IntVar(&c.threshold, "threshold", 0, "score threshold (default from config, 70)")
	fs.Float64Var(&c.window, "window", 0, "sliding window seconds (default from config, 10)")
	fs.BoolVar(&c.dryRun, "dry-run", false, "dry-run response actions")
	fs.BoolVar(&c.killProcess, "kill-process", false, "enable kill_process guard checks for ebpf alerts")
	fs.StringVar(&c.stateFile, "state-file", "", "response state file override")
	fs.StringVar(&c.evidenceDir, "evidence-dir", "", "evidence directory override")
}

func buildProcessor(c common) (config.Config, *engine.Engine, *pipeline.Processor, error) {
	cfg, err := config.Load(c.configFile)
	if err != nil {
		return cfg, nil, nil, fmt.Errorf("load config: %w", err)
	}
	if c.threshold > 0 {
		cfg.Threshold = c.threshold
	}
	if c.window > 0 {
		cfg.WindowSeconds = c.window
	}
	if c.alertFile != "" {
		cfg.AlertFile = c.alertFile
	}
	if c.stateFile != "" {
		cfg.Response.StateFile = c.stateFile
	}
	if c.evidenceDir != "" {
		cfg.Export.EvidenceDir = c.evidenceDir
	}
	logger := log.New(os.Stderr, "hound-http: ", log.LstdFlags)
	eng := engine.New(cfg.Threshold, cfg.WindowSeconds, cfg.WarmupRequests)
	ev := evidence.NewWriter(cfg.Export.EvidenceDir)
	exp := export.New(cfg.Export, logger)

	respondEnabled := c.respond || cfg.Response.Enabled
	var respMgr *respond.Manager
	if respondEnabled || c.killProcess {
		respMgr, err = respond.New(cfg.Response, respondEnabled, c.dryRun, c.killProcess, logger)
		if err != nil {
			logger.Printf("responder init warning: %v", err)
		}
	}

	stdout := c.stdout
	if !stdout && cfg.AlertFile == "" && c.alertFile == "" {
		stdout = true
	}
	proc := &pipeline.Processor{
		Cfg: cfg, Ev: ev, Resp: respMgr, Exp: exp,
		RespondSocket: c.respondSocket, Stdout: stdout, StdoutW: os.Stdout,
		AlertFile: cfg.AlertFile, Logger: logger,
	}
	return cfg, eng, proc, nil
}

func handleEvent(eng *engine.Engine, proc *pipeline.Processor, ev model.Event) {
	det := eng.Observe(ev)
	if det != nil {
		proc.Handle(&det.Alert, det.Evidence)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `HOUND HTTP/log detector

Usage:
  hound-http proxy --proxy-listen :8080 --upstream http://127.0.0.1:9000 [flags]
  hound-http tail [--file LOG] [--follow] [flags]
  hound-http replay --file LOG [flags]

Modes read alerts from config-driven detector and write JSONL to --stdout/--alert-file.
Common flags:
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	mode := ""
	args := os.Args[1:]
	switch args[0] {
	case "proxy", "tail", "replay":
		mode = args[0]
		args = args[1:]
	case "-h", "--help", "help":
		usage()
		return
	default:
		// Also allow flag-only invocation: detect by flags.
		mode = ""
	}
	if mode == "" {
		fs := flag.NewFlagSet("hound-http", flag.ContinueOnError)
		var c common
		addCommon(fs, &c)
		proxyListen := fs.String("proxy-listen", "", "listen address for proxy mode")
		upstream := fs.String("upstream", "", "upstream URL for proxy mode")
		file := fs.String("file", "", "log file for tail/replay")
		follow := fs.Bool("follow", false, "follow log file (tail mode)")
		replayFile := fs.String("replay", "", "replay log file once and exit")
		tailFile := fs.String("tail", "", "tail log file/stdin")
		if err := fs.Parse(args); err != nil {
			os.Exit(2)
		}
		if *replayFile != "" {
			*file = *replayFile
			mode = "replay"
		} else if *proxyListen != "" || *upstream != "" {
			mode = "proxy"
		} else if *tailFile != "" || *follow || *file != "" {
			if *tailFile != "" {
				*file = *tailFile
			}
			mode = "tail"
		}
		if mode == "proxy" {
			if err := runProxy(c, *proxyListen, *upstream); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		}
		if mode == "tail" {
			if err := runTail(c, *file, *follow); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		}
		if mode == "replay" {
			if err := runReplay(c, *file); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		}
		usage()
		os.Exit(2)
	}

	fs := flag.NewFlagSet("hound-http "+mode, flag.ContinueOnError)
	var c common
	addCommon(fs, &c)
	switch mode {
	case "proxy":
		proxyListen := fs.String("proxy-listen", ":8080", "listen address")
		upstream := fs.String("upstream", "", "upstream URL")
		if err := fs.Parse(args); err != nil {
			os.Exit(2)
		}
		if err := runProxy(c, *proxyListen, *upstream); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "tail":
		file := fs.String("file", "", "log file (default stdin)")
		follow := fs.Bool("follow", false, "follow log file")
		if err := fs.Parse(args); err != nil {
			os.Exit(2)
		}
		if err := runTail(c, *file, *follow); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "replay":
		file := fs.String("file", "", "log file to replay once")
		if err := fs.Parse(args); err != nil {
			os.Exit(2)
		}
		if *file == "" {
			fmt.Fprintln(os.Stderr, "replay requires --file LOG")
			os.Exit(2)
		}
		if err := runReplay(c, *file); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	}
}

func runProxy(c common, listen, upstream string) error {
	if upstream == "" {
		return fmt.Errorf("proxy mode requires --upstream URL")
	}
	cfg, eng, proc, err := buildProcessor(c)
	if err != nil {
		return err
	}
	defer proc.Close()
	p, err := proxy.New(cfg, eng, proc, proc.Resp, upstream, proc.Logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	proc.Logger.Printf("proxy listening on %s upstream=%s threshold=%d window=%.1fs", listen, upstream, cfg.Threshold, cfg.WindowSeconds)
	return p.Run(listen, ctx)
}

func runTail(c common, file string, follow bool) error {
	_, eng, proc, err := buildProcessor(c)
	if err != nil {
		return err
	}
	defer proc.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var in io.Reader = os.Stdin
	if file != "" && file != "-" {
		in = nil
	}
	return tail.Run(ctx, tail.Options{File: file, Follow: follow, Stdin: in}, func(ev model.Event) {
		handleEvent(eng, proc, ev)
	})
}

func runReplay(c common, file string) error {
	_, eng, proc, err := buildProcessor(c)
	if err != nil {
		return err
	}
	defer proc.Close()
	return replay.Run(file, func(ev model.Event) {
		handleEvent(eng, proc, ev)
	})
}
