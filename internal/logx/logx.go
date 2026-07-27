// Package logx provides dual-format logging and console output.
//
// Every event is written to a machine-readable .jsonl (consumed by the report
// command); lines meant for a person to scan are also written to an aligned,
// Chinese-annotated .log beside it.
package logx

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Logger writes two files side by side: a machine-readable .jsonl and a
// human-readable .log. The .jsonl keeps every event; the .log only gets lines
// meant for a person to scan.
type Logger struct {
	mu sync.Mutex
	f  *os.File // .jsonl
	h  *os.File // .log (human-readable)
}

// New opens (or creates and appends to) today's .jsonl and .log in dir. It
// returns the logger and the path of the .jsonl file.
func New(dir string) (*Logger, string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, "", err
	}
	day := time.Now().UTC().Format("2006-01-02")
	jp := filepath.Join(dir, fmt.Sprintf("ccwatcher-%s.jsonl", day))
	f, err := os.OpenFile(jp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, "", err
	}
	hp := filepath.Join(dir, fmt.Sprintf("ccwatcher-%s.log", day))
	h, err := os.OpenFile(hp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		f.Close()
		return nil, "", err
	}
	return &Logger{f: f, h: h}, jp, nil
}

// Event records the machine-readable JSONL line.
func (l *Logger) Event(m map[string]any) {
	m["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(m)
	l.mu.Lock()
	l.f.Write(append(b, '\n'))
	l.mu.Unlock()
}

// Human appends one already-formatted, timestamped line to the .log file.
func (l *Logger) Human(line string) {
	l.mu.Lock()
	fmt.Fprintf(l.h, "[%s] %s\n", stamp(), line)
	l.mu.Unlock()
}

// Sync flushes the .jsonl file to disk (used by tests that read it back).
func (l *Logger) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Sync()
}

// Close closes both files.
func (l *Logger) Close() {
	l.f.Close()
	l.h.Close()
}

func stamp() string { return time.Now().Format("15:04:05.000") }

// Say prints one timestamped line to stdout (the live console view).
func Say(format string, a ...any) {
	fmt.Fprintf(os.Stdout, "[%s] %s\n", stamp(), fmt.Sprintf(format, a...))
}
