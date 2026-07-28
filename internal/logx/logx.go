// Package logx provides dual-format logging and console output.
//
// Every event is written to a machine-readable .jsonl (consumed by the report
// command); lines meant for a person to scan are also written to an aligned,
// Chinese-annotated .log beside it.
//
// Both files are size-rotated and date-rolled so a long-running watch cannot
// grow one file without bound: when the active file passes MaxBytes it is closed
// and renamed to the next free ".<n>" archive slot, and when the UTC date changes
// the logger moves to that day's file on its own. Archives older than KeepDays
// are deleted at startup.
package logx

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Options tunes rotation and retention. A zero value in either field disables
// that behavior, which keeps "no rotation, no cleanup" expressible.
type Options struct {
	MaxBytes int64 // rotate the active file once it exceeds this; 0 = never rotate
	KeepDays int   // delete logs older than this many days at startup; 0 = keep all
}

// Logger writes two files side by side: a machine-readable .jsonl and a
// human-readable .log. The .jsonl keeps every event; the .log only gets lines
// meant for a person to scan. Both are rotated by size and by date.
type Logger struct {
	mu  sync.Mutex
	dir string
	opt Options

	day string // UTC date of the currently open files, "2006-01-02"

	f *os.File // .jsonl
	h *os.File // .log (human-readable)

	// Bytes written to each active file, tracked in memory so a write never
	// needs to stat the file to decide whether it is time to rotate.
	fn int64
	hn int64
}

// New opens today's .jsonl and .log in dir with rotation and retention off. It
// returns the logger and the path of the .jsonl file.
func New(dir string) (*Logger, string, error) {
	return NewWithOptions(dir, Options{})
}

// NewWithOptions is New with explicit rotation and retention settings. Existing
// files are appended to, and their current size counts toward the rotation
// threshold so restarts cannot sidestep the limit.
func NewWithOptions(dir string, opt Options) (*Logger, string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, "", err
	}
	l := &Logger{dir: dir, opt: opt}
	if opt.KeepDays > 0 {
		// Best-effort: a cleanup failure must not stop the watch from starting.
		_ = Cleanup(dir, opt.KeepDays, time.Now().UTC())
	}
	if err := l.open(time.Now().UTC().Format("2006-01-02")); err != nil {
		return nil, "", err
	}
	return l, l.path("jsonl"), nil
}

// path returns the active (non-archive) file path for an extension.
func (l *Logger) path(ext string) string {
	return filepath.Join(l.dir, fmt.Sprintf("ccwatcher-%s.%s", l.day, ext))
}

// open opens both files for the given day and seeds the byte counters from
// whatever is already on disk. State is only committed once both files are open,
// so a failure leaves the logger pointing at whatever it had before.
func (l *Logger) open(day string) error {
	name := func(ext string) string {
		return filepath.Join(l.dir, fmt.Sprintf("ccwatcher-%s.%s", day, ext))
	}
	f, err := os.OpenFile(name("jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	h, err := os.OpenFile(name("log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		f.Close()
		return err
	}
	l.day = day
	l.f, l.h = f, h
	l.fn, l.hn = size(f), size(h)
	return nil
}

func size(f *os.File) int64 {
	if st, err := f.Stat(); err == nil {
		return st.Size()
	}
	return 0
}

// rollDate switches to the current UTC day's files if the date changed. Called
// with l.mu held.
func (l *Logger) rollDate() {
	today := time.Now().UTC().Format("2006-01-02")
	if today == l.day {
		return
	}
	prev := l.day
	l.f.Close()
	l.h.Close()
	if err := l.open(today); err != nil {
		// Reopening for the new day failed; fall back to the previous day's files
		// so logging keeps working rather than writing to a closed handle.
		_ = l.open(prev)
	}
}

// rotate archives the active file for one extension if it has passed MaxBytes.
// Called with l.mu held.
func (l *Logger) rotate(ext string, n *int64, fp **os.File) {
	if l.opt.MaxBytes <= 0 || *n < l.opt.MaxBytes {
		return
	}
	(*fp).Close()
	active := l.path(ext)
	if err := os.Rename(active, l.nextArchive(ext)); err != nil {
		// If the rename fails the active file is still intact; reopen and keep
		// writing to it rather than losing events.
		if f, e := os.OpenFile(active, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); e == nil {
			*fp = f
			*n = size(f)
		}
		return
	}
	f, err := os.OpenFile(active, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	*fp = f
	*n = 0
}

// nextArchive finds the lowest unused "ccwatcher-<day>.<n>.<ext>" slot, so
// archives accumulate in write order and an existing one is never clobbered.
func (l *Logger) nextArchive(ext string) string {
	for i := 1; ; i++ {
		p := filepath.Join(l.dir, fmt.Sprintf("ccwatcher-%s.%d.%s", l.day, i, ext))
		if _, err := os.Stat(p); os.IsNotExist(err) {
			return p
		}
	}
}

// Event records the machine-readable JSONL line.
func (l *Logger) Event(m map[string]any) {
	m["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(m)
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDate()
	l.rotate("jsonl", &l.fn, &l.f)
	n, _ := l.f.Write(b)
	l.fn += int64(n)
}

// Human appends one already-formatted, timestamped line to the .log file.
func (l *Logger) Human(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDate()
	l.rotate("log", &l.hn, &l.h)
	n, _ := fmt.Fprintf(l.h, "[%s] %s\n", stamp(), line)
	l.hn += int64(n)
}

// Sync flushes the .jsonl file to disk (used by tests that read it back).
func (l *Logger) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Sync()
}

// Close closes both files.
func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.f.Close()
	l.h.Close()
}

// logName matches both active and archived log files, capturing the date and the
// optional archive index: ccwatcher-2026-07-28.jsonl, ccwatcher-2026-07-28.2.log.
var logName = regexp.MustCompile(`^ccwatcher-(\d{4}-\d{2}-\d{2})(?:\.(\d+))?\.(jsonl|log)$`)

// Cleanup deletes ccwatcher log files whose date is more than keepDays before
// now. keepDays <= 0 deletes nothing. Files that do not match the naming scheme
// are left alone, so an unrelated file in the log dir is never removed.
func Cleanup(dir string, keepDays int, now time.Time) error {
	if keepDays <= 0 {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	cutoff := now.AddDate(0, 0, -keepDays)
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		m := logName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		day, err := time.Parse("2006-01-02", m[1])
		if err != nil {
			continue
		}
		if day.Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

// SeriesFor returns every .jsonl file for one day in write order: the numbered
// archives first (1, 2, 3 ...) followed by the still-active file. The report
// command reads the whole series so rotation never hides part of a day.
func SeriesFor(dir, day string) []string {
	type arch struct {
		n int
		p string
	}
	var archives []arch
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	active := ""
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		m := logName.FindStringSubmatch(e.Name())
		if m == nil || m[1] != day || m[3] != "jsonl" {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if m[2] == "" {
			active = p
			continue
		}
		n, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		archives = append(archives, arch{n, p})
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].n < archives[j].n })
	out := make([]string, 0, len(archives)+1)
	for _, a := range archives {
		out = append(out, a.p)
	}
	if active != "" {
		out = append(out, active)
	}
	return out
}

func stamp() string { return time.Now().Format("15:04:05.000") }

// Say prints one timestamped line to stdout (the live console view).
func Say(format string, a ...any) {
	fmt.Fprintf(os.Stdout, "[%s] %s\n", stamp(), fmt.Sprintf(format, a...))
}
