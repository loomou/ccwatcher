package config

import (
	"os"
	"path/filepath"
	"testing"
)

// clearEnv unsets every variable this package reads so each test starts from a
// known state regardless of the developer's shell. t.Setenv registers cleanup to
// restore the original value; we then unset it for the duration of the test.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"MON_PORT", "MON_TARGET", "MON_TARGET_PORT", "MON_STALL_MS",
		"MON_PROBE_MS", "MON_PROBE", "MON_BODY", "MON_LOG_DIR",
		"MON_LOG_MAX_MB", "MON_LOG_KEEP_DAYS", "ANTHROPIC_BASE_URL",
	} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func TestLoadDotEnv_SetsMissingKeys(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := `# a comment
export MON_PORT=9999
MON_TARGET = relay.example.com
MON_BODY="meta"
ANTHROPIC_BASE_URL='https://api.example.com'

IGNORED_LINE_WITHOUT_EQUALS
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LoadDotEnv(envPath); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := os.Getenv("MON_PORT"); got != "9999" {
		t.Errorf("MON_PORT = %q, want 9999", got)
	}
	if got := os.Getenv("MON_TARGET"); got != "relay.example.com" {
		t.Errorf("MON_TARGET = %q, want relay.example.com (surrounding spaces trimmed)", got)
	}
	if got := os.Getenv("MON_BODY"); got != "meta" {
		t.Errorf("MON_BODY = %q, want meta (quotes stripped)", got)
	}
	if got := os.Getenv("ANTHROPIC_BASE_URL"); got != "https://api.example.com" {
		t.Errorf("ANTHROPIC_BASE_URL = %q, want https://api.example.com", got)
	}
}

func TestLoadDotEnv_RealEnvWins(t *testing.T) {
	clearEnv(t)
	t.Setenv("MON_PORT", "1111")
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("MON_PORT=2222\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LoadDotEnv(envPath); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := os.Getenv("MON_PORT"); got != "1111" {
		t.Errorf("MON_PORT = %q, want 1111 (real env must win over .env)", got)
	}
}

func TestLoadDotEnv_MissingFileIsOK(t *testing.T) {
	if err := LoadDotEnv(filepath.Join(t.TempDir(), "does-not-exist")); err != nil {
		t.Errorf("missing .env should be nil error, got %v", err)
	}
}

func TestLoad_FlagBeatsEnv(t *testing.T) {
	clearEnv(t)
	t.Setenv("MON_TARGET", "env-host.example.com")
	t.Setenv("MON_PORT", "3333")
	f := Flags{Target: "flag-host.example.com", Port: "4444"}
	cfg, src, err := Load(f)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Target != "flag-host.example.com" {
		t.Errorf("Target = %q, want flag-host.example.com (flag must win)", cfg.Target)
	}
	if src != "--target" {
		t.Errorf("src = %q, want --target", src)
	}
	if cfg.Port != 4444 {
		t.Errorf("Port = %d, want 4444 (flag must win)", cfg.Port)
	}
}

func TestLoad_EnvBacksDefaults(t *testing.T) {
	clearEnv(t)
	t.Setenv("ANTHROPIC_BASE_URL", "https://relay.example.com:8443")
	cfg, src, err := Load(Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Target != "relay.example.com" {
		t.Errorf("Target = %q, want relay.example.com", cfg.Target)
	}
	if cfg.TargetPrt != 8443 {
		t.Errorf("TargetPrt = %d, want 8443", cfg.TargetPrt)
	}
	if src != "ANTHROPIC_BASE_URL" {
		t.Errorf("src = %q, want ANTHROPIC_BASE_URL", src)
	}
	if cfg.Port != 8888 {
		t.Errorf("Port = %d, want 8888 (default)", cfg.Port)
	}
	if cfg.BodyMode != "full" {
		t.Errorf("BodyMode = %q, want full (default)", cfg.BodyMode)
	}
}

func TestLoad_TargetPortFlagOverrides(t *testing.T) {
	clearEnv(t)
	f := Flags{Target: "relay.example.com:443", TargetPrt: "9443"}
	cfg, _, err := Load(f)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.TargetPrt != 9443 {
		t.Errorf("TargetPrt = %d, want 9443 (--target-port must override)", cfg.TargetPrt)
	}
}

func TestLoad_NoTargetErrors(t *testing.T) {
	clearEnv(t)
	if _, _, err := Load(Flags{}); err == nil {
		t.Error("Load with no target should error")
	}
}

func TestLoad_ProbeDefaultsOff(t *testing.T) {
	clearEnv(t)
	t.Setenv("MON_TARGET", "relay.example.com")
	cfg, _, err := Load(Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Probe {
		t.Error("Probe = true, want false (probe must default off)")
	}
}

func TestLoad_ProbeEnvEnables(t *testing.T) {
	clearEnv(t)
	t.Setenv("MON_TARGET", "relay.example.com")
	t.Setenv("MON_PROBE", "true")
	cfg, _, err := Load(Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Probe {
		t.Error("Probe = false, want true (MON_PROBE=true must enable)")
	}
}

func TestLoad_ProbeFlagBeatsEnv(t *testing.T) {
	clearEnv(t)
	t.Setenv("MON_TARGET", "relay.example.com")
	t.Setenv("MON_PROBE", "true")
	cfg, _, err := Load(Flags{Probe: "false"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Probe {
		t.Error("Probe = true, want false (--probe=false flag must win over env)")
	}
}

func TestLoad_LogRotationDefaults(t *testing.T) {
	clearEnv(t)
	t.Setenv("MON_TARGET", "relay.example.com")
	cfg, _, err := Load(Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LogMaxMB != 32 {
		t.Errorf("LogMaxMB = %d, want 32 (default)", cfg.LogMaxMB)
	}
	if cfg.LogKeepDays != 7 {
		t.Errorf("LogKeepDays = %d, want 7 (default)", cfg.LogKeepDays)
	}
}

func TestLoad_LogRotationFlagBeatsEnv(t *testing.T) {
	clearEnv(t)
	t.Setenv("MON_TARGET", "relay.example.com")
	t.Setenv("MON_LOG_MAX_MB", "10")
	t.Setenv("MON_LOG_KEEP_DAYS", "3")
	cfg, _, err := Load(Flags{LogMaxMB: "64", LogKeepDays: "14"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LogMaxMB != 64 {
		t.Errorf("LogMaxMB = %d, want 64 (flag must win)", cfg.LogMaxMB)
	}
	if cfg.LogKeepDays != 14 {
		t.Errorf("LogKeepDays = %d, want 14 (flag must win)", cfg.LogKeepDays)
	}
}

// 0 must survive as 0 (meaning "disabled"), not fall back to the default.
func TestLoad_LogRotationZeroDisables(t *testing.T) {
	clearEnv(t)
	t.Setenv("MON_TARGET", "relay.example.com")
	cfg, _, err := Load(Flags{LogMaxMB: "0", LogKeepDays: "0"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LogMaxMB != 0 {
		t.Errorf("LogMaxMB = %d, want 0 (explicit 0 disables rotation)", cfg.LogMaxMB)
	}
	if cfg.LogKeepDays != 0 {
		t.Errorf("LogKeepDays = %d, want 0 (explicit 0 disables cleanup)", cfg.LogKeepDays)
	}
}
