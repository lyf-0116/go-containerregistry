// Copyright 2026 Google LLC All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Regression coverage for task reczz28fnd6jlUXG: a single https->http
// redirect during Ping must not pin the registry session to plaintext.

package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

func taskPingRedirectReq(scheme, host string) *http.Request {
	return &http.Request{URL: &url.URL{Scheme: scheme, Host: host, Path: "/v2/"}}
}

func TestTaskReczz28fnd6jlUXG_PingCheckRedirectPolicy(t *testing.T) {
	origin := taskPingRedirectReq("https", "registry.example.com")
	loopbackOrigin := taskPingRedirectReq("http", "127.0.0.1:5000")

	tests := []struct {
		name    string
		req     *http.Request
		via     []*http.Request
		wantErr string
	}{{
		name:    "https to http downgrade is blocked",
		req:     taskPingRedirectReq("http", "registry.example.com"),
		via:     []*http.Request{origin},
		wantErr: "https to http",
	}, {
		name:    "https to http on the same host is still a downgrade",
		req:     taskPingRedirectReq("http", "registry.example.com"),
		via:     []*http.Request{taskPingRedirectReq("https", "registry.example.com")},
		wantErr: "https to http",
	}, {
		name:    "https redirect to link-local host is blocked",
		req:     taskPingRedirectReq("https", "169.254.169.254"),
		via:     []*http.Request{origin},
		wantErr: "denied",
	}, {
		name:    "http redirect to private host on another host is blocked",
		req:     taskPingRedirectReq("http", "10.0.0.1"),
		via:     []*http.Request{taskPingRedirectReq("http", "registry.example.com")},
		wantErr: "denied",
	}, {
		name:    "cross-host redirect to loopback from https is a downgrade",
		req:     taskPingRedirectReq("http", "127.0.0.1:9999"),
		via:     []*http.Request{taskPingRedirectReq("https", "registry.example.com")},
		wantErr: "https to http",
	}, {
		name:    "same-host loopback http redirect is allowed",
		req:     taskPingRedirectReq("http", "127.0.0.1:5000"),
		via:     []*http.Request{loopbackOrigin},
		wantErr: "",
	}, {
		name:    "https to https same host is allowed",
		req:     taskPingRedirectReq("https", "registry.example.com"),
		via:     []*http.Request{origin},
		wantErr: "",
	}, {
		name:    "https to https public host is allowed",
		req:     taskPingRedirectReq("https", "cdn.example.com"),
		via:     []*http.Request{origin},
		wantErr: "",
	}, {
		name: "more than 10 redirects is stopped",
		req:  taskPingRedirectReq("https", "registry.example.com"),
		via: func() []*http.Request {
			via := make([]*http.Request, 0, 11)
			for i := 0; i < 10; i++ {
				via = append(via, taskPingRedirectReq("https", "registry.example.com"))
			}
			return via
		}(),
		wantErr: "stopped after 10 redirects",
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := pingCheckRedirect(tt.req, tt.via)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("pingCheckRedirect() unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("pingCheckRedirect() expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("pingCheckRedirect() error %q does not contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// TestTaskReczz28fnd6jlUXG_DowngradeRejected is the end-to-end regression for
// the plaintext-pinning bug: an https registry answering /v2/ with a 302 to
// an http URL must have the redirect refused by the ping client, and the
// plaintext target must never be contacted.
func TestTaskReczz28fnd6jlUXG_DowngradeRejected(t *testing.T) {
	var plainHits int64
	plainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&plainHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plainServer.Close()

	// The TLS test certificate includes *.example.com and the test client
	// transport dials the test listener for example.com addresses, so the
	// registry name below reaches this TLS server over real TLS.
	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainServer.URL+"/v2/", http.StatusFound)
	}))
	defer tlsOrigin.Close()

	reg := mustRegistry("registry.example.com")
	pr, err := Ping(context.Background(), reg, tlsOrigin.Client().Transport)
	if err == nil {
		t.Fatalf("Ping() expected downgrade redirect to be rejected, got challenge %+v", pr)
	}
	if !strings.Contains(err.Error(), "refusing to follow ping redirect") {
		t.Fatalf("Ping() error %v does not indicate the redirect policy rejection", err)
	}
	if got := atomic.LoadInt64(&plainHits); got != 0 {
		t.Errorf("plaintext redirect target received %d request(s), want 0", got)
	}
}

// TestTaskReczz28fnd6jlUXG_SameSchemeKeepsConclusion verifies that a redirect
// which stays on https is followed and the challenge still reports the
// initial (https) scheme rather than deriving insecurity from the hop.
func TestTaskReczz28fnd6jlUXG_SameSchemeKeepsConclusion(t *testing.T) {
	var okHits int64
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			http.Redirect(w, r, "/v2/ok", http.StatusMovedPermanently)
		case "/v2/ok":
			atomic.AddInt64(&okHits, 1)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsServer.Close()

	reg := mustRegistry("registry.example.com")
	pr, err := Ping(context.Background(), reg, tlsServer.Client().Transport)
	if err != nil {
		t.Fatalf("Ping() unexpected error following same-scheme redirect: %v", err)
	}
	if pr.Insecure {
		t.Errorf("Ping().Insecure = true for an https initial request, want false")
	}
	if got := atomic.LoadInt64(&okHits); got != 1 {
		t.Errorf("redirect target /v2/ok received %d request(s), want 1", got)
	}
	if got, want := pr.TransportScheme(), "https"; got != want {
		t.Errorf("Challenge.TransportScheme() = %q, want %q", got, want)
	}
}

// TestTaskReczz28fnd6jlUXG_HTTPInitialUsesHTTPConclusion verifies the :82
// rule for the plaintext path: when the ping was started over http (insecure
// registry or localhost heuristic), the challenge stays insecure after a
// same-host redirect.
func TestTaskReczz28fnd6jlUXG_HTTPInitialUsesHTTPConclusion(t *testing.T) {
	var okHits int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			http.Redirect(w, r, "/v2/ok", http.StatusMovedPermanently)
		case "/v2/ok":
			atomic.AddInt64(&okHits, 1)
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	reg, err := name.NewRegistry(strings.TrimPrefix(server.URL, "http://"), name.WeakValidation)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := pingSingle(context.Background(), reg, http.DefaultTransport, "http")
	if err != nil {
		t.Fatalf("pingSingle(http) unexpected error: %v", err)
	}
	if !pr.Insecure {
		t.Errorf("Challenge.Insecure = false for an http initial request, want true")
	}
	if got, want := pr.TransportScheme(), "http"; got != want {
		t.Errorf("Challenge.TransportScheme() = %q, want %q", got, want)
	}
	if got := atomic.LoadInt64(&okHits); got != 1 {
		t.Errorf("redirect target /v2/ok received %d request(s), want 1", got)
	}
}

// TestTaskReczz28fnd6jlUXG_NewWithContextFailsClosed ensures the whole
// transport setup fails when the ping is downgraded: no schemeTransport or
// bearer transport is built that would pin later credentialed requests to
// plaintext.
func TestTaskReczz28fnd6jlUXG_NewWithContextFailsClosed(t *testing.T) {
	var plainHits int64
	plainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&plainHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plainServer.Close()

	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainServer.URL+"/v2/", http.StatusFound)
	}))
	defer tlsOrigin.Close()

	reg := mustRegistry("registry.example.com")
	_, err := NewWithContext(context.Background(), reg, authn.Anonymous, tlsOrigin.Client().Transport, []string{PullScope})
	if err == nil {
		t.Fatal("NewWithContext() expected error when ping redirects https->http, got nil")
	}
	if !strings.Contains(err.Error(), "refusing to follow ping redirect") {
		t.Fatalf("NewWithContext() error %v does not wrap the ping redirect rejection", err)
	}
	if got := atomic.LoadInt64(&plainHits); got != 0 {
		t.Errorf("plaintext redirect target received %d request(s), want 0", got)
	}
}

// TestTaskReczz28fnd6jlUXG_FromChallengeFollowsPingScheme verifies the
// bearer/realm path consumes the ping conclusion via
// Challenge.TransportScheme instead of re-deriving the scheme independently.
func TestTaskReczz28fnd6jlUXG_FromChallengeFollowsPingScheme(t *testing.T) {
	secure := &Challenge{
		Scheme:     "bearer",
		Parameters: map[string]string{"realm": "https://token.example.com/token"},
		Insecure:   false,
	}
	bt, err := fromChallenge(mustRegistry("registry.example.com"), authn.Anonymous, http.DefaultTransport, secure)
	if err != nil {
		t.Fatalf("fromChallenge(secure) unexpected error: %v", err)
	}
	if bt.scheme != "https" {
		t.Errorf("bearerTransport.scheme = %q, want https", bt.scheme)
	}

	insecure := &Challenge{
		Scheme:     "bearer",
		Parameters: map[string]string{"realm": "http://token.example.com/token"},
		Insecure:   true,
	}
	bt, err = fromChallenge(mustRegistry("registry.example.com"), authn.Anonymous, http.DefaultTransport, insecure)
	if err != nil {
		t.Fatalf("fromChallenge(insecure) unexpected error: %v", err)
	}
	if bt.scheme != "http" {
		t.Errorf("bearerTransport.scheme = %q, want http", bt.scheme)
	}
}
