package strict

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDirectHeadersOK(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		want   bool
	}{
		{"none", nil, true},
		{"ordinary fields", http.Header{"Connection": {"keep-alive", "close"}, "X-Lhm-Diagnostic": {"ok"}}, true},
		{"only complete connection tokens", http.Header{"Connection": {"not-upgrade"}}, true},
		{"nil upgrade values", http.Header{"uPGRADE": nil}, false},
		{"empty first upgrade value", http.Header{"Upgrade": {"", "websocket"}}, false},
		{"later mixed-case token", http.Header{"cOnNeCtIoN": {"keep-alive", "close,\t UpGrAdE \t"}}, false},
		{"multiple key spellings", http.Header{"Connection": {"close"}, "connection": {"upgrade"}}, false},
		{"HTTP2 setting token", http.Header{"Connection": {"HTTP2-Settings"}}, false},
		{"websocket field", http.Header{"Sec-Websocket-Version": {"13"}}, false},
		{"empty forwarded field", http.Header{"forwarded": {""}}, false},
		{"forwarded family", http.Header{"x-FORWARDED-proto": {"http"}}, false},
		{"real IP", http.Header{"x-real-ip": nil}, false},
		{"AppSec identity", http.Header{"X-Crowdsec-Appsec-Ip": {"127.0.0.1"}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DirectHeadersOK(tc.header); got != tc.want {
				t.Fatalf("DirectHeadersOK = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"protocol allow", 200, `{"action":"allow"}`, 200},
		{"v1.8.1 default allow", 200, `{"action":"allow","http_status":200}`, 200},
		{"protocol ban", 403, `{"action":"ban","http_status":403}`, 403},
		{"protocol captcha", 403, `{"action":"captcha","http_status":403}`, 403},
		{"challenge mapped to deny", 403, `{"action":"challenge","http_status":200,"user_body_content":"not relayed"}`, 403},
		{"empty", 200, "", 503},
		{"HTML", 200, `<p>ok</p>`, 503},
		{"null object", 200, `null`, 503},
		{"null action", 200, `{"action":null}`, 503},
		{"missing action", 200, `{"http_status":200}`, 503},
		{"unknown action", 200, `{"action":"log"}`, 503},
		{"wrong action case", 200, `{"ACTION":"allow"}`, 503},
		{"wrong status type", 200, `{"action":"allow","http_status":"200"}`, 503},
		{"explicit null status", 200, `{"action":"allow","http_status":null}`, 503},
		{"contradictory status", 200, `{"action":"allow","http_status":403}`, 503},
		{"contradictory action", 403, `{"action":"allow","http_status":200}`, 503},
		{"allow with challenge", 200, `{"action":"allow","user_body_content":"other"}`, 503},
		{"ban with missing status", 403, `{"action":"ban"}`, 503},
		{"malformed challenge", 403, `{"action":"challenge","user_headers":true}`, 503},
		{"unknown status", 202, `{"action":"allow"}`, 503},
		{"duplicate action", 200, `{"action":"ban","action":"allow"}`, 503},
		{"duplicate escaped key", 200, `{"action":"allow","ac\u0074ion":"allow"}`, 503},
		{"unknown field", 200, `{"action":"allow","other":200}`, 503},
		{"trailing JSON", 200, `{"action":"allow"} {}`, 503},
		{"trailing junk", 200, `{"action":"allow"} !`, 503},
		{"unauthenticated", 401, `null`, 503},
		{"404", 404, `{"action":"allow"}`, 503},
		{"upstream error", 500, `null`, 503},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := envelope(tc.status, []byte(tc.body)); got != tc.want {
				t.Fatalf("status = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTransportRejectsInvalidResponses(t *testing.T) {
	tests := []struct {
		name  string
		reply func(http.ResponseWriter, *http.Request)
	}{
		{"oversized", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"action":"allow"}`+strings.Repeat(" ", maxResponseBytes))
		}},
		{"encoded", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, `{"action":"allow"}`)
		}},
		{"truncated", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "99")
			_, _ = io.WriteString(w, `{"action":"allow"}`)
		}},
		{"timeout after apparent allow", func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"action":"allow"}`)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(tc.reply))
			defer server.Close()
			client := Client(400 * time.Millisecond)
			defer client.CloseIdleConnections()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := Status(client, req); got != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", got)
			}
		})
	}
}

func TestClientRefusesRedirectAndCancellation(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("redirect target was contacted")
		_, _ = fmt.Fprint(w, `{"action":"allow"}`)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer redirect.Close()
	client := Client(time.Second)
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, redirect.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if got := Status(client, req); got != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", got)
		}
		cancel()
	}
}

func TestLocalEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"", "http://127.0.0.1/", "http://localhost:7422/", "https://127.0.0.1:7422/",
		"http://127.0.0.1:0/", "http://127.0.0.1:65536/", "http://127.0.0.1:7422/other",
		"http://127.0.0.1:7422/?", "http://127.0.0.1:7422/#", "http://x@127.0.0.1:7422/",
	} {
		if LocalEndpoint(endpoint) {
			t.Errorf("accepted %q", endpoint)
		}
	}
	if !LocalEndpoint("http://127.0.0.1:7422/") {
		t.Fatal("rejected numeric loopback root endpoint")
	}
}
