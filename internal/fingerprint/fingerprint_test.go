package fingerprint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAllPlatformsUniqueAndNonEmpty(t *testing.T) {
	all := AllPlatforms()
	if len(all) < 20 {
		t.Fatalf("expected at least 20 platforms, got %d", len(all))
	}
	seen := map[Platform]bool{}
	for _, p := range all {
		if p == "" {
			t.Fatal("empty platform identifier")
		}
		if seen[p] {
			t.Fatalf("duplicate platform identifier %q", p)
		}
		seen[p] = true
	}
}

func TestVersionAtLeast(t *testing.T) {
	if !versionAtLeast("15.0.0", "15.0.0") {
		t.Fatal("expected 15.0.0 >= 15.0.0")
	}
	if !versionAtLeast("15.2.1", "15.0.0") {
		t.Fatal("expected 15.2.1 >= 15.0.0")
	}
	if versionAtLeast("8.6.0", "15.0.0") {
		t.Fatal("expected 8.6.0 < 15.0.0")
	}
}

func TestPhoenixProberUnauthAndProtected(t *testing.T) {
	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><script>window.Config={platformVersion:"8.6.0"}; // arize-phoenix</script></html>`))
		case "/graphql":
			_, _ = w.Write([]byte(`{"data":{"projects":{"edges":[{"node":{"id":"1","name":"default","recordCount":10,"traceCount":5,"tokenCountTotal":120}}]}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer unauthSrv.Close()

	f := (PhoenixProber{}).Probe(context.Background(), unauthSrv.Client(), unauthSrv.URL, "")
	if !f.Confirmed || f.Version != "8.6.0" || f.Auth != AuthOpen || f.Severity != SevCritical {
		t.Fatalf("unexpected unauth Phoenix finding: %+v", f)
	}

	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html>Arize Phoenix platformVersion: "10.1.0"</html>`))
		case "/graphql":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer authSrv.Close()

	f2 := (PhoenixProber{}).Probe(context.Background(), authSrv.Client(), authSrv.URL, "")
	if !f2.Confirmed || f2.Auth != AuthProtected || f2.Severity != SevInfo {
		t.Fatalf("unexpected auth Phoenix finding: %+v", f2)
	}
}

func TestLangfuseProberDetectsLegacyV2AndUnauth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/public/health":
			_, _ = w.Write([]byte(`{"status":"OK","version":"2.95.1"}`))
		case "/api/public/projects":
			_, _ = w.Write([]byte(`{"data":[{"id":"proj-1"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	f := (LangfuseProber{}).Probe(context.Background(), srv.Client(), srv.URL, "")
	if !f.Confirmed || f.Auth != AuthOpen || f.Severity != SevCritical {
		t.Fatalf("unexpected Langfuse finding: %+v", f)
	}
	if v, ok := f.Indicators["legacy_v2"].(bool); !ok || !v {
		t.Fatalf("expected legacy_v2 indicator, got %+v", f.Indicators)
	}
}
