package proxy

// Unit tests for body-sample truncation. These pin the two properties that make a
// truncated sample trustworthy: it never splits a multibyte character, and it
// says exactly how much it dropped so a reader never mistakes a slice for a whole
// body.

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// A body that fits within head+tail is returned whole, with no marker — the
// absence of the marker is the signal that nothing was dropped.
func TestSampleHeadTail_ShortReturnedWhole(t *testing.T) {
	s := "the whole body, untouched"
	if got := sampleHeadTail(s, 100, 100); got != s {
		t.Errorf("sampleHeadTail returned %q, want the input unchanged", got)
	}
	if strings.Contains(sampleHeadTail(s, 100, 100), "省略") {
		t.Errorf("a body that fits must carry no omitted-bytes marker")
	}
}

// A body longer than head+tail keeps both ends and states the exact byte count
// dropped in between, so head + omitted + tail accounts for every byte.
func TestSampleHeadTail_KeepsBothEndsAndCounts(t *testing.T) {
	s := strings.Repeat("A", 100) + strings.Repeat("B", 500) + strings.Repeat("C", 100)
	got := sampleHeadTail(s, 100, 100)
	if !strings.HasPrefix(got, strings.Repeat("A", 100)) {
		t.Errorf("sample lost its head")
	}
	if !strings.HasSuffix(got, strings.Repeat("C", 100)) {
		t.Errorf("sample lost its tail")
	}
	// 700 total - 100 head - 100 tail = 500 omitted.
	if !strings.Contains(got, "省略 500 字节") {
		t.Errorf("sample must state 500 bytes omitted, got %q", got)
	}
}

// Slicing must land on rune boundaries: a multibyte body cut mid-character would
// produce invalid UTF-8 that breaks JSON encoding of the log line.
func TestSampleHeadTail_NeverSplitsRune(t *testing.T) {
	// Each 世 is 3 bytes; a naive byte slice at 5000/3000 would land mid-rune.
	s := strings.Repeat("世", 4000) // 12000 bytes
	got := sampleHeadTail(s, 5000, 3000)
	if !utf8.ValidString(got) {
		t.Fatalf("sample is not valid UTF-8 — a multibyte rune was split")
	}
}

// headBytes never exceeds the cap and never splits a rune.
func TestHeadBytes_RuneSafe(t *testing.T) {
	s := strings.Repeat("世", 100) // 300 bytes
	got := headBytes(s, 200)
	if len(got) > 200 {
		t.Errorf("headBytes returned %d bytes, want <= 200", len(got))
	}
	if !utf8.ValidString(got) {
		t.Errorf("headBytes split a rune")
	}
}

// tailBytes never exceeds the cap and never splits a rune.
func TestTailBytes_RuneSafe(t *testing.T) {
	s := strings.Repeat("世", 100) // 300 bytes
	got := tailBytes(s, 200)
	if len(got) > 200 {
		t.Errorf("tailBytes returned %d bytes, want <= 200", len(got))
	}
	if !utf8.ValidString(got) {
		t.Errorf("tailBytes split a rune")
	}
}
