package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/statistics"
	"github.com/Jamels/netwatch/internal/version"
)

// SessionExportJSON wraps complete session data and computed summary for JSON exports.
type SessionExportJSON struct {
	SchemaVersion int                       `json:"schema_version"`
	ExportedAt    time.Time                 `json:"exported_at"`
	Tool          version.BuildInfo         `json:"tool"`
	Session       network.Session           `json:"session"`
	Config        network.SessionConfig     `json:"config"`
	Capabilities  network.CapabilityReport  `json:"capabilities"`
	Summary       statistics.SessionSummary `json:"summary"`
	Markers       []network.LocationMarker  `json:"markers"`
	Events        []network.Event           `json:"events"`
	Samples       []network.Sample          `json:"samples"`
}

// MetadataExportJSON writes bundle metadata.json without repeating every raw sample.
type MetadataExportJSON struct {
	SchemaVersion int                       `json:"schema_version"`
	ExportedAt    time.Time                 `json:"exported_at"`
	Tool          version.BuildInfo         `json:"tool"`
	Session       network.Session           `json:"session"`
	Config        network.SessionConfig     `json:"config"`
	Capabilities  network.CapabilityReport  `json:"capabilities"`
	Markers       []network.LocationMarker  `json:"markers"`
	Summary       statistics.SessionSummary `json:"summary"`
}

func WriteSessionJSON(w io.Writer, data network.SessionData, sum statistics.SessionSummary) error {
	doc := SessionExportJSON{
		SchemaVersion: 1,
		ExportedAt:    time.Now().UTC(),
		Tool:          version.Info(),
		Session:       data.Session,
		Config:        data.Config,
		Capabilities:  data.Capabilities,
		Summary:       sum,
		Markers:       data.Markers,
		Events:        data.Events,
		Samples:       data.Samples,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func WriteEventsJSON(w io.Writer, events []network.Event) error {
	if events == nil {
		events = []network.Event{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(events)
}

func WriteMetadataJSON(w io.Writer, data network.SessionData, sum statistics.SessionSummary) error {
	doc := MetadataExportJSON{
		SchemaVersion: 1,
		ExportedAt:    time.Now().UTC(),
		Tool:          version.Info(),
		Session:       data.Session,
		Config:        data.Config,
		Capabilities:  data.Capabilities,
		Markers:       data.Markers,
		Summary:       sum,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
