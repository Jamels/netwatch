package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/storage"
)

func TestExitCodeMapping(t *testing.T) {
	if got := ExitCode(nil); got != ExitOK {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := ExitCode(withCode(ExitUsage, errors.New("bad"))); got != ExitUsage {
		t.Fatalf("expected 2, got %d", got)
	}
	if got := ExitCode(storage.ErrSessionNotFound); got != ExitNotFound {
		t.Fatalf("expected 3, got %d", got)
	}
	if got := ExitCode(os.ErrPermission); got != ExitPermission {
		t.Fatalf("expected 4, got %d", got)
	}
	if got := ExitCode(privacy.ErrFileExists); got != ExitFileExists {
		t.Fatalf("expected 5, got %d", got)
	}
}

func TestParseRetentionDays(t *testing.T) {
	if d, err := parseRetentionDays("90d"); err != nil || d != 90 {
		t.Fatalf("expected 90, got %d err=%v", d, err)
	}
	if d, err := parseRetentionDays("30"); err != nil || d != 30 {
		t.Fatalf("expected 30, got %d err=%v", d, err)
	}
	if _, err := parseRetentionDays("0d"); err == nil {
		t.Fatal("expected error for 0d")
	}
	if _, err := parseRetentionDays("invalid"); err == nil {
		t.Fatal("expected error for invalid")
	}
}

func TestRedactCIDR(t *testing.T) {
	pseudo := privacy.NewPseudonymizer(false)
	if got := redactCIDR("127.0.0.1/8", pseudo); got != "127.0.0.1/8" {
		t.Fatalf("expected loopback preserved, got %q", got)
	}
	if got := redactCIDR("192.168.1.42/24", pseudo); got != "LOCAL-IP-01/24" {
		t.Fatalf("expected LOCAL-IP-01/24, got %q", got)
	}
	if got := redactCIDR("203.0.113.5/32", pseudo); got != "PUB-IP-01/32" {
		t.Fatalf("expected PUB-IP-01/32, got %q", got)
	}
	raw := privacy.NewPseudonymizer(true)
	if got := redactCIDR("192.168.1.42/24", raw); got != "192.168.1.42/24" {
		t.Fatalf("expected raw CIDR when enabled, got %q", got)
	}
}

func TestRootCommandHasAllRequiredSubcommands(t *testing.T) {
	root := NewRootCmd()
	want := []string{
		"diagnose", "audit", "policies", "survey", "monitor", "demo", "sessions", "inspect", "replay",
		"compare", "trends", "export", "delete", "alias", "interfaces", "doctor", "version", "completion",
	}
	seen := map[string]bool{}
	for _, c := range root.Commands() {
		seen[c.Name()] = true
	}
	for _, w := range want {
		if !seen[w] {
			t.Fatalf("missing required subcommand %q", w)
		}
	}
}

func TestAliasCommandCRUDAndPermissions(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "nested", "config.toml")

	run := func(args ...string) (string, error) {
		var buf bytes.Buffer
		cmd := NewRootCmd()
		cmd.SetOut(&buf)
		cmd.SetErr(&buf)
		cmd.SetArgs(append([]string{"--config", cfgPath}, args...))
		err := cmd.Execute()
		return buf.String(), err
	}

	if _, err := run("alias", "set-ap", "A4-2B-8C-01-02-0F", "Office AP"); err != nil {
		t.Fatalf("set-ap failed: %v", err)
	}
	if _, err := run("alias", "set-router", "192.168.1.1", "Main Router"); err != nil {
		t.Fatalf("set-router failed: %v", err)
	}

	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if info.Mode().Perm() != privacy.OwnerFilePerm {
		t.Fatalf("expected %o config file perms, got %o", privacy.OwnerFilePerm, info.Mode().Perm())
	}

	listOut, err := run("alias", "list", "--json")
	if err != nil {
		t.Fatalf("alias list --json failed: %v", err)
	}
	var decoded struct {
		AccessPoints map[string]string `json:"access_points"`
		Routers      map[string]string `json:"routers"`
	}
	if err := json.Unmarshal([]byte(listOut), &decoded); err != nil {
		t.Fatalf("unmarshal list --json: %v\noutput:\n%s", err, listOut)
	}
	if decoded.AccessPoints["a4:2b:8c:01:02:0f"] != "Office AP" {
		t.Fatalf("expected normalized AP alias, got %+v", decoded.AccessPoints)
	}
	if decoded.Routers["192.168.1.1"] != "Main Router" {
		t.Fatalf("expected router alias, got %+v", decoded.Routers)
	}

	if _, err := run("alias", "remove", "a4:2b:8c:01:02:0f"); err != nil {
		t.Fatalf("alias remove failed: %v", err)
	}
	_, err = run("alias", "remove", "a4:2b:8c:01:02:0f")
	if got := ExitCode(err); got != ExitNotFound {
		t.Fatalf("expected ExitNotFound (%d) on missing key removal, got %d (err=%v)", ExitNotFound, got, err)
	}
}

func TestDiagnoseEmbeddedRootLoopback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	for _, key := range []string{"ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		t.Setenv(key, "")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	run := func(args ...string) (string, error) {
		cmd := NewRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(t.Context())
		return out.String(), err
	}
	out, err := run("diagnose", "trace", srv.URL)
	if err != nil {
		t.Fatalf("trace: %v %s", err, out)
	}
	if !json.Valid([]byte(out)) || !strings.Contains(out, "204") {
		t.Fatalf("unexpected trace report: %s", out)
	}
	out, err = run("diagnose", "sessions", "list")
	if err != nil {
		t.Fatalf("sessions: %v %s", err, out)
	}
	if strings.TrimSpace(out) == "" {
		t.Fatal("empty session list")
	}
	if _, err = run("--privacy", "diagnose", "doctor"); err == nil {
		t.Fatal("unsupported privacy flag accepted")
	}
}
