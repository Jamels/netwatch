package diagnostics

import "time"

func Demo(which int) Session {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	plans := []string{"Connected", "Access denied", "DNS unavailable", "Certificate expired", "Canceled trace"}
	which %= len(plans)
	s := Session{Schema: Version, ID: []string{"demo-01", "demo-02", "demo-03", "demo-04", "demo-05"}[which], Label: plans[which], Mode: "Trace connection", Started: start,
		Platform: "Demo fixture", Scope: "Synthetic HEAD request; no network traffic.", Targets: []string{"https://service.example:443"}, Protocols: []string{"https"}, Routes: []string{"Direct (demo)"}, ComparableKey: "demo-service", TimeoutSeconds: 5, Demo: true}
	for i, stage := range []string{"DNS", "TCP", "TLS", "HTTP"} {
		d := time.Duration([]int{12, 18, 42, 68}[i]) * time.Millisecond
		p := Probe{Endpoint: 1, Stage: stage, Status: Pass, Elapsed: &d, Source: "Synthetic fixture", Observation: []string{"System resolver returned 2 addresses", "Connected to destination", "TLS negotiated; trust and hostname validated", "HTTP 200 OK"}[i]}
		if stage == "TLS" {
			p.TLSVersion, p.ALPN, p.Trust, p.Hostname = "TLS 1.3", "h2", "validated", "validated"
			p.Chain = []Cert{{Subject: "CN=service.example", Issuer: "CN=Demo issuing authority", Names: []string{"service.example"}, NotBefore: start.AddDate(0, -2, 0), NotAfter: start.AddDate(0, 2, 0), Fingerprint: "Synthetic example (not a real certificate)"}}
		}
		if stage == "HTTP" {
			p.HTTPStatus = 200
			p.Limitation = "HEAD only; redirects are not followed."
		}
		switch {
		case which == 1 && stage == "HTTP":
			p.Status, p.HTTPStatus, p.Observation, p.Limitation = Denied, 403, "HTTP 403 Forbidden", "An origin server or intermediary may have produced this response; the source is unconfirmed."
		case which == 2:
			if i == 0 {
				p.Status, p.Observation = Fail, "System resolver did not return an address"
			} else {
				p = Probe{Endpoint: 1, Stage: stage, Status: Skipped, Observation: "An earlier stage did not complete", Source: "Synthetic fixture"}
			}
		case which == 3 && stage == "TLS":
			p.Status, p.Trust, p.Hostname, p.Observation = Fail, "failed", "not established", "Certificate is outside its validity dates"
			p.Chain[0].NotAfter = start.AddDate(0, 0, -1)
		case which == 3 && stage == "HTTP":
			p = Probe{Endpoint: 1, Stage: stage, Status: Skipped, Observation: "An earlier stage did not complete", Source: "Synthetic fixture"}
		case which == 4 && stage == "TCP":
			p.Status, p.Observation = Canceled, "Canceled before completion"
		}
		s.Probes = append(s.Probes, p)
		if which == 4 && i == 1 {
			break
		}
	}
	s.Partial = which == 4
	if !s.Partial {
		s.Completed = &start
	}
	s.Findings = Findings(s.Probes)
	return s
}
