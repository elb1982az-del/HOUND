package pipeline

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"hound/internal/config"
	"hound/internal/engine"
	"hound/internal/evidence"
	"hound/internal/export"
	"hound/internal/model"
	"hound/internal/respond"
	"hound/internal/sockclient"
)

type Processor struct {
	Cfg           config.Config
	Ev            *evidence.Writer
	Resp          *respond.Manager
	Exp           *export.Manager
	RespondSocket string
	Stdout        bool
	StdoutW       io.Writer
	AlertFile     string
	Logger        *log.Logger

	mu sync.Mutex
}

func (p *Processor) initLog() {
	if p.Logger == nil {
		p.Logger = log.New(os.Stderr, "hound: ", log.LstdFlags)
	}
}

func (p *Processor) writeAlert(alert model.Alert) error {
	if !p.Stdout && p.AlertFile == "" {
		return nil
	}
	b, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Stdout || p.AlertFile == "" {
		w := p.StdoutW
		if w == nil {
			w = os.Stdout
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	if p.AlertFile != "" {
		if err := os.MkdirAll(filepath.Dir(p.AlertFile), 0755); err != nil && filepath.Dir(p.AlertFile) != "." {
			return err
		}
		f, err := os.OpenFile(p.AlertFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			return err
		}
		_, werr := f.Write(b)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
	}
	return nil
}

// Handle is the local detector flow: save evidence BEFORE response actions,
// run response (local or via unix socket), finalize evidence/incident hash,
// run exporters, then emit alert JSONL.
func (p *Processor) Handle(alert *model.Alert, ed *model.EvidenceData) model.Alert {
	p.initLog()
	if alert.Schema == "" {
		alert.Schema = "hound.alert.v1"
	}
	if alert.Timestamp == "" {
		alert.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if alert.ID == "" {
		alert.ID = engine.NewID()
	}
	if p.Ev == nil {
		p.Ev = evidence.NewWriter(p.Cfg.Export.EvidenceDir)
	}
	if _, err := p.Ev.SaveRecord(alert, ed); err != nil {
		p.Logger.Printf("evidence save failed alert=%s: %v", alert.ID, err)
	}
	if p.RespondSocket != "" {
		// Finalize pre-response record + incident, then let hound-respond apply
		// actions, amend evidence, and export.
		if err := p.Ev.Finalize(alert); err != nil {
			p.Logger.Printf("evidence finalize failed alert=%s: %v", alert.ID, err)
		}
		final, err := sockclient.SendAlert(p.RespondSocket, *alert)
		if err != nil {
			p.Logger.Printf("respond socket %s failed alert=%s: %v", p.RespondSocket, alert.ID, err)
		} else {
			*alert = final
		}
	} else {
		if p.Resp != nil && p.Resp.Enabled() {
			p.Resp.Apply(alert)
		}
		if err := p.Ev.Finalize(alert); err != nil {
			p.Logger.Printf("evidence finalize failed alert=%s: %v", alert.ID, err)
		}
		if p.Exp != nil && p.Exp.HasTargets() {
			rec, err := evidence.ReadRecord(alert.EvidenceRef)
			if err != nil {
				rec = engine.BuildEvidenceRecord(*alert, ed)
				rec.Response = alert.Response
			}
			p.Exp.Dispatch(*alert, rec)
		}
	}
	if err := p.writeAlert(*alert); err != nil {
		p.Logger.Printf("alert output failed alert=%s: %v", alert.ID, err)
	}
	return *alert
}

// ProcessExternal handles an alert received by hound-respond (stdin or unix
// socket). Evidence is created/verified before response actions, amended with
// results, and exports are dispatched.
func (p *Processor) ProcessExternal(alert *model.Alert) model.Alert {
	p.initLog()
	if p.Ev == nil {
		p.Ev = evidence.NewWriter(p.Cfg.Export.EvidenceDir)
	}
	// Ensure evidence exists before response actions.
	if alert.EvidenceRef == "" {
		if _, err := p.Ev.SaveRecord(alert, alert.Evidence); err != nil {
			p.Logger.Printf("evidence save failed alert=%s: %v", alert.ID, err)
		}
	} else if _, err := os.Stat(alert.EvidenceRef); err != nil {
		if alert.EvidenceRef != "" {
			// Keep requested path? Recreate under configured dir instead.
			alert.EvidenceRef = ""
		}
		if _, serr := p.Ev.SaveRecord(alert, alert.Evidence); serr != nil {
			p.Logger.Printf("evidence save failed alert=%s: %v", alert.ID, serr)
		}
	}
	if p.Resp != nil && p.Resp.Enabled() {
		p.Resp.Apply(alert)
	}
	if err := p.Ev.AmendExternal(alert); err != nil {
		p.Logger.Printf("evidence amend failed alert=%s: %v", alert.ID, err)
	}
	if p.Exp != nil && p.Exp.HasTargets() {
		rec, err := evidence.ReadRecord(alert.EvidenceRef)
		if err != nil {
			rec = engine.BuildEvidenceRecord(*alert, alert.Evidence)
			rec.Response = alert.Response
		}
		p.Exp.Dispatch(*alert, rec)
	}
	if err := p.writeAlert(*alert); err != nil {
		p.Logger.Printf("alert output failed alert=%s: %v", alert.ID, err)
	}
	return *alert
}

func (p *Processor) Close() {
	if p.Exp != nil {
		p.Exp.Close()
	}
	if p.Resp != nil {
		p.Resp.Close()
	}
}

func JSONLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func DescribeAlert(a model.Alert) string {
	sigs := make([]string, 0, len(a.Signals))
	for _, s := range a.Signals {
		sigs = append(sigs, fmt.Sprintf("%s:%d", s.Name, s.Score))
	}
	return fmt.Sprintf("alert id=%s source=%s score=%d signals=%v evidence_ref=%s", a.ID, a.Source, a.Score, sigs, a.EvidenceRef)
}
