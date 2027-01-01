package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
)

func TestProfileRunMatchesExpectedHTTP500(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_DATA_HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("ALL_PROXY", "")
	t.Setenv("all_proxy", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	path := filepath.Join(dir, "profile.json")
	data := fmt.Appendf(nil, `{"version":1,"name":"Fixture","timeout_seconds":1,"endpoints":[{"url":%q,"expected_http_status":500}]}`, server.URL)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := root()
	cmd.SetArgs([]string{"profile", "run", path})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("profile run returned %v (%T %#[1]v); want exit 0", err, err)
	}
	var s diagnostics.Session
	if err := json.Unmarshal(out.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	for _, p := range s.Probes {
		if p.Stage == "HTTP" && p.HTTPStatus == 500 && p.Status == diagnostics.Pass {
			return
		}
	}
	t.Fatalf("missing passing HTTP 500: %+v", s.Probes)
}
