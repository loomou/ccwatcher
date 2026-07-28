package logx

// Tests for log rotation, retention, and series discovery — the guarantees that
// keep a long-running watch from growing one file without bound.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// jsonlFiles lists the .jsonl files in dir, sorted, for assertions.
func jsonlFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".jsonl") {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestRotate_SplitsBySize(t *testing.T) {
	dir := t.TempDir()
	// A tiny threshold so a handful of events is enough to trip it repeatedly.
	lg, path, err := NewWithOptions(dir, Options{MaxBytes: 300})
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	if !strings.HasSuffix(path, ".jsonl") {
		t.Fatalf("expected a .jsonl path, got %q", path)
	}
	for i := 0; i < 20; i++ {
		lg.Event(map[string]any{"event": "conn_close", "id": i, "pad": strings.Repeat("x", 60)})
	}
	files := jsonlFiles(t, dir)
	if len(files) < 3 {
		t.Fatalf("expected the active file plus several archives, got %v", files)
	}
	// Every archive must be a distinct numbered slot; nothing may be clobbered.
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f] {
			t.Fatalf("duplicate file %q", f)
		}
		seen[f] = true
	}
}

func TestRotate_DisabledWhenMaxBytesZero(t *testing.T) {
	dir := t.TempDir()
	lg, _, err := NewWithOptions(dir, Options{MaxBytes: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	for i := 0; i < 50; i++ {
		lg.Event(map[string]any{"event": "conn_close", "pad": strings.Repeat("y", 200)})
	}
	if files := jsonlFiles(t, dir); len(files) != 1 {
		t.Fatalf("MaxBytes=0 must never rotate, got %v", files)
	}
}

// A restart must not reset the size budget: the existing file's size counts
// toward the threshold, otherwise repeated restarts could grow it unbounded.
func TestRotate_ExistingSizeCountsAfterRestart(t *testing.T) {
	dir := t.TempDir()
	day := time.Now().UTC().Format("2006-01-02")
	active := filepath.Join(dir, fmt.Sprintf("ccwatcher-%s.jsonl", day))
	if err := os.WriteFile(active, []byte(strings.Repeat("z", 500)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lg, _, err := NewWithOptions(dir, Options{MaxBytes: 300})
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	lg.Event(map[string]any{"event": "conn_close"})
	// The pre-existing 500 bytes already exceed the 300-byte cap, so the first
	// write must have rotated the old content into an archive.
	if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("ccwatcher-%s.1.jsonl", day))); err != nil {
		t.Fatalf("expected the pre-existing file to be archived: %v", err)
	}
}

func TestCleanup_DeletesOldKeepsRecent(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	names := []string{
		"ccwatcher-2026-07-29.jsonl", // today
		"ccwatcher-2026-07-28.log",   // yesterday
		"ccwatcher-2026-07-20.jsonl", // 9 days old
		"ccwatcher-2026-07-20.2.log", // 9 days old archive
		"notes.txt",                  // unrelated, must survive
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := Cleanup(dir, 7, now); err != nil {
		t.Fatal(err)
	}
	exists := func(n string) bool {
		_, err := os.Stat(filepath.Join(dir, n))
		return err == nil
	}
	for _, keep := range []string{"ccwatcher-2026-07-29.jsonl", "ccwatcher-2026-07-28.log", "notes.txt"} {
		if !exists(keep) {
			t.Errorf("%s should have been kept", keep)
		}
	}
	for _, gone := range []string{"ccwatcher-2026-07-20.jsonl", "ccwatcher-2026-07-20.2.log"} {
		if exists(gone) {
			t.Errorf("%s should have been deleted", gone)
		}
	}
}

func TestCleanup_ZeroKeepsEverything(t *testing.T) {
	dir := t.TempDir()
	old := "ccwatcher-2020-01-01.jsonl"
	if err := os.WriteFile(filepath.Join(dir, old), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Cleanup(dir, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, old)); err != nil {
		t.Errorf("keepDays=0 must delete nothing, but %s is gone", old)
	}
}

// SeriesFor must return archives in numeric order followed by the active file,
// so the report reads a rotated day in the order it was written.
func TestSeriesFor_OrdersArchivesThenActive(t *testing.T) {
	dir := t.TempDir()
	day := "2026-07-28"
	for _, n := range []string{
		"ccwatcher-2026-07-28.jsonl",
		"ccwatcher-2026-07-28.1.jsonl",
		"ccwatcher-2026-07-28.2.jsonl",
		"ccwatcher-2026-07-28.10.jsonl", // must sort after 2, not between 1 and 2
		"ccwatcher-2026-07-28.log",      // wrong extension
		"ccwatcher-2026-07-27.jsonl",    // wrong day
	} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := SeriesFor(dir, day)
	want := []string{
		"ccwatcher-2026-07-28.1.jsonl",
		"ccwatcher-2026-07-28.2.jsonl",
		"ccwatcher-2026-07-28.10.jsonl",
		"ccwatcher-2026-07-28.jsonl",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if filepath.Base(got[i]) != want[i] {
			t.Errorf("position %d: got %s, want %s", i, filepath.Base(got[i]), want[i])
		}
	}
}

func TestSeriesFor_EmptyDirReturnsNothing(t *testing.T) {
	if got := SeriesFor(t.TempDir(), "2026-07-28"); len(got) != 0 {
		t.Errorf("expected no files, got %v", got)
	}
}

// The human-readable .log rotates on its own budget, independently of the .jsonl.
func TestRotate_HumanLogRotatesToo(t *testing.T) {
	dir := t.TempDir()
	lg, _, err := NewWithOptions(dir, Options{MaxBytes: 200})
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	for i := 0; i < 15; i++ {
		lg.Human(strings.Repeat("h", 50))
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".log") {
			n++
		}
	}
	if n < 3 {
		t.Fatalf("expected the .log to rotate into archives, found %d .log file(s)", n)
	}
}
