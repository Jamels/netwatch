package diagnostics

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"
)

type Profile struct {
	Version     int    `json:"version"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Timeout     int    `json:"timeout_seconds"`
	Endpoints   []struct {
		URL      string `json:"url"`
		Expected int    `json:"expected_http_status,omitempty"`
	} `json:"endpoints"`
}

func LoadProfile(path string) (Plan, error) {
	f, err := os.Open(path)
	if err != nil {
		return Plan{}, errors.New("could not open profile")
	}
	defer f.Close()
	const max = 64 << 10
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > max {
		return Plan{}, errors.New("profile must be a regular file up to 64 KiB")
	}
	d := json.NewDecoder(io.LimitReader(f, max+1))
	d.DisallowUnknownFields()
	var p Profile
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || p.Version != 1 ||
		len(p.Endpoints) < 1 || len(p.Endpoints) > 8 || p.Timeout < 1 || p.Timeout > 30 || p.Name == "" {
		return Plan{}, errors.New("invalid v1 profile: require a name, 1–8 endpoints and a 1–30 second timeout")
	}
	plan := Plan{Mode: "Test application", Timeout: time.Duration(p.Timeout) * time.Second, Profile: Clean(p.Name, 80), Description: Clean(p.Description, 320)}
	for _, endpoint := range p.Endpoints {
		t, err := ParseTarget(endpoint.URL)
		if err != nil {
			return Plan{}, err
		}
		if endpoint.Expected != 0 && (endpoint.Expected < 200 || endpoint.Expected > 599) {
			return Plan{}, errors.New("expected HTTP status must be between 200 and 599")
		}
		t.Expected = endpoint.Expected
		plan.Targets = append(plan.Targets, t)
	}
	return plan, nil
}
