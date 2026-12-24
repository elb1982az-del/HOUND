package replay

import (
	"bufio"
	"io"
	"os"

	"hound/internal/ingest"
	"hound/internal/model"
)

// Run parses a log file once and calls fn for each event in file order.
func Run(path string, fn func(model.Event)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return ParseStream(f, fn)
}

func ParseStream(r io.Reader, fn func(model.Event)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if p, ok := ingest.ParseLine(sc.Text()); ok {
			fn(ingest.EventFromParsed(p))
		}
	}
	return sc.Err()
}
