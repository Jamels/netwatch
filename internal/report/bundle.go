package report

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/statistics"
)

// DefaultOutputPath generates a safe default filename/directory name for exporting a session.
func DefaultOutputPath(sess network.Session, format string) string {
	base := privacy.SanitizeFilename(sess.Name)
	if base == "" || base == "netwatch-export" {
		base = privacy.SanitizeFilename(sess.ID)
	} else {
		shortID := privacy.SanitizeFilename(sess.ID)
		if len(shortID) > 16 {
			shortID = shortID[len(shortID)-6:]
		}
		base = base + "-" + shortID
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "csv":
		return base + ".csv"
	case "json":
		return base + ".json"
	case "bundle":
		return base + "-bundle"
	default:
		return base + ".md"
	}
}

// Export writes a session in the requested format ("markdown", "csv", "json", or "bundle")
// enforcing overwrite protection unless force is true and owner-only permissions.
func Export(data network.SessionData, format, outputPath string, force bool) (string, error) {
	fmtNorm := strings.ToLower(strings.TrimSpace(format))
	if fmtNorm == "" || fmtNorm == "md" {
		fmtNorm = "markdown"
	}
	if strings.TrimSpace(outputPath) == "" {
		outputPath = DefaultOutputPath(data.Session, fmtNorm)
	}

	cleaned, err := privacy.ValidateOutputPath(outputPath, force)
	if err != nil {
		return "", err
	}

	sum := statistics.Summarize(data)

	switch fmtNorm {
	case "markdown":
		md := RenderMarkdown(data, sum, MarkdownOptions{BundleMode: false})
		if err := writeSecureFile(cleaned, []byte(md)); err != nil {
			return "", err
		}
		return cleaned, nil

	case "csv":
		var buf bytes.Buffer
		if err := WriteSamplesCSV(&buf, data.Samples); err != nil {
			return "", err
		}
		if err := writeSecureFile(cleaned, buf.Bytes()); err != nil {
			return "", err
		}
		return cleaned, nil

	case "json":
		var buf bytes.Buffer
		if err := WriteSessionJSON(&buf, data, sum); err != nil {
			return "", err
		}
		if err := writeSecureFile(cleaned, buf.Bytes()); err != nil {
			return "", err
		}
		return cleaned, nil

	case "bundle":
		if err := os.MkdirAll(cleaned, privacy.OwnerDirPerm); err != nil {
			return "", fmt.Errorf("create bundle directory %s: %w", cleaned, err)
		}
		_ = os.Chmod(cleaned, privacy.OwnerDirPerm)

		md := RenderMarkdown(data, sum, MarkdownOptions{BundleMode: true})
		if err := writeSecureFile(filepath.Join(cleaned, "report.md"), []byte(md)); err != nil {
			return "", err
		}

		var csvBuf bytes.Buffer
		if err := WriteSamplesCSV(&csvBuf, data.Samples); err != nil {
			return "", err
		}
		if err := writeSecureFile(filepath.Join(cleaned, "samples.csv"), csvBuf.Bytes()); err != nil {
			return "", err
		}

		var evBuf bytes.Buffer
		if err := WriteEventsJSON(&evBuf, data.Events); err != nil {
			return "", err
		}
		if err := writeSecureFile(filepath.Join(cleaned, "events.json"), evBuf.Bytes()); err != nil {
			return "", err
		}

		sigSVG := RenderSignalSVG(data, sum)
		if err := writeSecureFile(filepath.Join(cleaned, "signal-history.svg"), []byte(sigSVG)); err != nil {
			return "", err
		}

		latSVG := RenderLatencySVG(data, sum)
		if err := writeSecureFile(filepath.Join(cleaned, "latency-history.svg"), []byte(latSVG)); err != nil {
			return "", err
		}

		var metaBuf bytes.Buffer
		if err := WriteMetadataJSON(&metaBuf, data, sum); err != nil {
			return "", err
		}
		if err := writeSecureFile(filepath.Join(cleaned, "metadata.json"), metaBuf.Bytes()); err != nil {
			return "", err
		}
		return cleaned, nil

	default:
		return "", fmt.Errorf("unsupported export format %q (valid: markdown, csv, json, bundle)", format)
	}
}

func writeSecureFile(path string, content []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, privacy.OwnerDirPerm); err != nil {
			return err
		}
	}
	return os.WriteFile(path, content, privacy.OwnerFilePerm)
}
