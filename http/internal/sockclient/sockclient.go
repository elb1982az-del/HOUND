package sockclient

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"hound/internal/model"
)

type Ack struct {
	OK    bool         `json:"ok"`
	Error string       `json:"error,omitempty"`
	Alert *model.Alert `json:"alert,omitempty"`
}

func SendAlert(path string, alert model.Alert) (model.Alert, error) {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return alert, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := json.Marshal(alert)
	if err != nil {
		return alert, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return alert, err
	}
	// Half-close write side so server knows the single alert is complete.
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	br := bufio.NewReaderSize(conn, 1024*1024)
	line, err := br.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return alert, fmt.Errorf("no ack: %w", err)
	}
	var ack Ack
	if err := json.Unmarshal(line, &ack); err != nil {
		return alert, err
	}
	if !ack.OK {
		return alert, fmt.Errorf("responder refused: %s", ack.Error)
	}
	if ack.Alert != nil {
		return *ack.Alert, nil
	}
	return alert, nil
}
