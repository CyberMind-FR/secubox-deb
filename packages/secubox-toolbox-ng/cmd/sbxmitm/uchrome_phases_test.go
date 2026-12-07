// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
//
// SecuBox-Deb :: toolbox-ng :: sbxmitm per-phase upstream timeouts (#854)
//
// Proves that a transfer LONGER than every timeout but never idle completes
// (upload and download, h1 and h2), while an origin that never answers is
// still dropped by the response-header / inactivity guards.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func shrinkTimeouts(t *testing.T) {
	t.Helper()
	oldR, oldI := upstreamResponseTimeout, upstreamIdleTimeout
	upstreamResponseTimeout, upstreamIdleTimeout = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { upstreamResponseTimeout, upstreamIdleTimeout = oldR, oldI })
}

func phaseServer(t *testing.T, alpn []string, h http.HandlerFunc) *uchromeTransport {
	t.Helper()
	cert, leaf := genLeafCert(t, "origin.test")
	ln, err := tlsListen(cert, alpn)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	tr := newUchromeTransport(ln.Addr().String(), "origin.test")
	tr.rootCAs = pool
	return tr
}

var protos = map[string][]string{"h1": {"http/1.1"}, "h2": {"h2"}}

// Slow upload: 12 chunks x 100 ms = 1.2 s total, 4x the 300 ms timeouts, never
// idle > 100 ms → must complete (the old 30 s Client.Timeout analogue would cut it).
func TestUpstreamSlowUploadCompletes(t *testing.T) {
	shrinkTimeouts(t)
	for name, alpn := range protos {
		t.Run(name, func(t *testing.T) {
			tr := phaseServer(t, alpn, func(w http.ResponseWriter, r *http.Request) {
				n, _ := io.Copy(io.Discard, r.Body)
				fmt.Fprintf(w, "%d", n)
			})
			pr, pw := io.Pipe()
			go func() {
				chunk := make([]byte, 4096)
				for i := 0; i < 12; i++ {
					pw.Write(chunk)
					time.Sleep(100 * time.Millisecond)
				}
				pw.Close()
			}()
			req, _ := http.NewRequest("POST", "https://origin.test/up", pr)
			req.ContentLength = 12 * 4096
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("slow but active upload must complete: %v", err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			if string(b) != fmt.Sprint(12*4096) {
				t.Fatalf("origin received %s bytes", b)
			}
		})
	}
}

// Slow download: body streamed over 1.2 s, never idle > 100 ms → complete.
func TestUpstreamSlowDownloadCompletes(t *testing.T) {
	shrinkTimeouts(t)
	for name, alpn := range protos {
		t.Run(name, func(t *testing.T) {
			tr := phaseServer(t, alpn, func(w http.ResponseWriter, r *http.Request) {
				f := w.(http.Flusher)
				for i := 0; i < 12; i++ {
					io.WriteString(w, "x")
					f.Flush()
					time.Sleep(100 * time.Millisecond)
				}
			})
			req, _ := http.NewRequest("GET", "https://origin.test/down", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil || len(b) != 12 {
				t.Fatalf("slow but active download cut: %d bytes, %v", len(b), err)
			}
		})
	}
}

// Hung origin: TLS OK, then no response headers → must fail fast, not hang.
func TestUpstreamHungOriginDropped(t *testing.T) {
	shrinkTimeouts(t)
	for name, alpn := range protos {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			tr := phaseServer(t, alpn, func(w http.ResponseWriter, r *http.Request) {
				<-release
			})
			req, _ := http.NewRequest("GET", "https://origin.test/hang", nil)
			start := time.Now()
			resp, err := tr.RoundTrip(req)
			if err == nil {
				resp.Body.Close()
				t.Fatal("hung origin must be dropped")
			}
			if d := time.Since(start); d > 3*time.Second {
				t.Fatalf("hung origin dropped too late: %v", d)
			}
		})
	}
}

// Stalled download: headers sent, then silence → body read must error.
func TestUpstreamStalledBodyDropped(t *testing.T) {
	shrinkTimeouts(t)
	for name, alpn := range protos {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			tr := phaseServer(t, alpn, func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "a")
				w.(http.Flusher).Flush()
				<-release
			})
			req, _ := http.NewRequest("GET", "https://origin.test/stall", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			done := make(chan error, 1)
			go func() { _, err := io.ReadAll(resp.Body); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("stalled body must end in an error, not a clean EOF")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("stalled body not dropped by the inactivity guard")
			}
		})
	}
}

func tlsListen(cert tls.Certificate, alpn []string) (net.Listener, error) {
	return tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: alpn})
}
