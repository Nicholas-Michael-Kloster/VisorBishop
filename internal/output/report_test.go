package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Nicholas-Michael-Kloster/VisorBishop/internal/fingerprint"
	"github.com/Nicholas-Michael-Kloster/VisorBishop/internal/probe"
)

func TestShadowPortCountIs27(t *testing.T) {
	if got := len(probe.ShadowPorts); got != 27 {
		t.Fatalf("expected 27 shadow ports, got %d", got)
	}
}

func TestSortAndWriters(t *testing.T) {
	reports := []HostReport{
		{
			Target: "http://203.0.113.11:3000",
			Platform: fingerprint.Finding{
				Target:    "http://203.0.113.11:3000",
				Platform:  fingerprint.Langfuse,
				Confirmed: true,
				Version:   "3.10.0",
				Auth:      fingerprint.AuthProtected,
				Severity:  fingerprint.SevInfo,
			},
		},
		{
			Target: "http://203.0.113.10:6006",
			Platform: fingerprint.Finding{
				Target:    "http://203.0.113.10:6006",
				Platform:  fingerprint.PhoenixArize,
				Confirmed: true,
				Version:   "8.6.0",
				Auth:      fingerprint.AuthOpen,
				Severity:  fingerprint.SevCritical,
				Notes:     []string{"GraphQL /graphql returns project list without auth"},
			},
			ShadowFindings: []probe.ShadowFinding{
				{IP: "203.0.113.10", Port: 9090, Service: "prometheus", Open: true, Unauth: true, Confirmed: "Prometheus (unauth)"},
			},
		},
	}

	SortReports(reports)
	if reports[0].Platform.Severity != fingerprint.SevCritical {
		t.Fatalf("expected critical finding first, got %s", reports[0].Platform.Severity)
	}

	var jb bytes.Buffer
	if err := WriteJSON(&jb, reports); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded []HostReport
	if err := json.Unmarshal(jb.Bytes(), &decoded); err != nil || len(decoded) != 2 {
		t.Fatalf("JSON roundtrip failed: err=%v len=%d", err, len(decoded))
	}

	var cb bytes.Buffer
	if err := WriteCSV(&cb, reports); err != nil {
		t.Fatalf("WriteCSV: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(cb.String())).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("CSV rows failed: err=%v len=%d", err, len(rows))
	}
	if rows[1][8] != "1" {
		t.Fatalf("expected shadow_unauth_count=1, got %q", rows[1][8])
	}

	var tb bytes.Buffer
	WriteText(&tb, reports)
	if !strings.Contains(tb.String(), "[CRITICAL] http://203.0.113.10:6006 - arize-phoenix v8.6.0") {
		t.Fatalf("unexpected text output:\n%s", tb.String())
	}
}
