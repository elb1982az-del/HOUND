package tail

import (
	"bufio"
	"context"
	"io"
	"os"
	"time"

	"hound/internal/ingest"
	"hound/internal/model"
)

type Options struct {
	File   string
	Follow bool
	Stdin  io.Reader
}

// Run reads log lines from file or stdin, calling fn for each parsed event.
// Stdin mode exits on EOF. Follow mode waits cleanly until ctx is cancelled.
func Run(ctx context.Context, opt Options, fn func(model.Event)) error {
	if opt.File == "" || opt.File == "-" {
		in := opt.Stdin
		if in == nil {
			in = os.Stdin
		}
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			if p, ok := ingest.ParseLine(sc.Text()); ok {
				fn(ingest.EventFromParsed(p))
			}
		}
		return sc.Err()
	}
	f, err := os.Open(opt.File)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if p, ok := ingest.ParseLine(sc.Text()); ok {
			fn(ingest.EventFromParsed(p))
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if !opt.Follow {
		return nil
	}
	// Follow: poll with a small interval (no busy loop). Handle truncation.
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	var offset int64
	if pos, err := f.Seek(0, io.SeekCurrent); err == nil {
		offset = pos
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			// Read any newly appended bytes.
			for {
				line, err := readLine(f)
				if len(line) > 0 {
					offset += int64(len(line))
					if p, ok := ingest.ParseLine(line); ok {
						fn(ingest.EventFromParsed(p))
					}
				}
				if err != nil {
					break
				}
				if len(line) == 0 {
					break
				}
			}
			if st, err := f.Stat(); err == nil && st.Size() < offset {
				// Truncated/rotated: rewind.
				_, _ = f.Seek(0, io.SeekStart)
				offset = 0
			}
		}
	}
}

func readLine(f *os.File) (string, error) {
	var buf []byte
	b := make([]byte, 1)
	for {
		n, err := f.Read(b)
		if n > 0 {
			if b[0] == '\n' {
				return string(buf), nil
			}
			buf = append(buf, b[0])
		}
		if err != nil {
			return string(buf), err
		}
	}
}

func RunReader(r io.Reader, fn func(model.Event)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if p, ok := ingest.ParseLine(sc.Text()); ok {
			fn(ingest.EventFromParsed(p))
		}
	}
	return sc.Err()
}
