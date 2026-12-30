package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Nicholas-Michael-Kloster/VisorBishop/internal/fingerprint"
)

func TestParseTargetLine(t *testing.T) {
	cases := []struct {
		in       string
		wantURL  string
		wantHost string
	}{
		{"https://203.0.113.10:443", "https://203.0.113.10:443", ""},
		{"https://203.0.113.10:443\tobs.example.test", "https://203.0.113.10:443", "obs.example.test"},
		{"203.0.113.10:443", "https://203.0.113.10:443", ""},
		{"203.0.113.10:8443\tapp.example.test", "https://203.0.113.10:8443", "app.example.test"},
		{"203.0.113.10:6006", "http://203.0.113.10:6006", ""},
		{"example.test", "http://example.test", ""},
	}
	for _, tc := range cases {
		got := parseTargetLine(tc.in)
		if got.URL != tc.wantURL || got.Hostname != tc.wantHost {
			t.Errorf("parseTargetLine(%q) = %+v, want URL=%q Host=%q", tc.in, got, tc.wantURL, tc.wantHost)
		}
	}
}

func TestIsLikelyIP(t *testing.T) {
	if !isLikelyIP("203.0.113.10") {
		t.Fatal("expected IPv4 literal to match")
	}
	if isLikelyIP("example.test") || isLikelyIP("") || isLikelyIP("203.0.113") {
		t.Fatal("expected non-IPv4 inputs to return false")
	}
}

func TestProbeTargetMatchesFirstConfirmedProber(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/public/health":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"OK","version":"3.12.0"}`))
		case "/api/public/projects":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	probers := []fingerprint.Prober{
		fingerprint.PhoenixProber{},
		fingerprint.LangfuseProber{},
	}
	rep := probeTarget(context.Background(), srv.Client(), targetRef{URL: srv.URL}, probers, 2*time.Second, false, false)
	if !rep.Platform.Confirmed || rep.Platform.Platform != fingerprint.Langfuse {
		t.Fatalf("expected confirmed Langfuse, got %+v", rep.Platform)
	}
	if rep.Platform.Auth != fingerprint.AuthProtected || rep.Platform.Severity != fingerprint.SevInfo {
		t.Fatalf("unexpected auth/severity: %+v", rep.Platform)
	}
}
