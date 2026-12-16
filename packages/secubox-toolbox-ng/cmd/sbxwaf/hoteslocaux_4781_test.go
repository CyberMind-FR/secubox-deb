// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestHotesLocaux4781(t *testing.T) {
	f := filepath.Join(t.TempDir(), "hotes-locaux.json")
	if err := os.WriteFile(f, []byte(`["Admin.gk1.secubox.in"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	h := LoadOnDemand(f)
	cas := []struct {
		hote, ip string
		refus    bool
	}{
		{"admin.gk1.secubox.in", "82.67.100.75", true},
		{"admin.gk1.secubox.in", "", true},
		{"admin.gk1.secubox.in", "192.168.1.20", false},
		{"admin.gk1.secubox.in", "10.10.0.1", false},
		{"admin.gk1.secubox.in", "fd00::5", false},
		{"hall.gk1.secubox.in", "82.67.100.75", false},
	}
	for _, c := range cas {
		if got := refuserHoteLocal(h, c.hote, c.ip); got != c.refus {
			t.Errorf("%s depuis %q : refus=%v, attendu %v", c.hote, c.ip, got, c.refus)
		}
	}
	if refuserHoteLocal(nil, "admin.gk1.secubox.in", "82.67.100.75") {
		t.Error("nil (fichier non configuré) ne doit rien réserver")
	}
	if refuserHoteLocal(LoadOnDemand(filepath.Join(t.TempDir(), "absent.json")), "admin.gk1.secubox.in", "1.2.3.4") {
		t.Error("fichier absent ne doit rien réserver")
	}
	if !refuserHoteLocal(h, "Admin.gk1.secubox.in.", "1.2.3.4") {
		t.Error("point final : doit rester réservé")
	}
	g := filepath.Join(t.TempDir(), "joker.json")
	_ = os.WriteFile(g, []byte(`["admin.*"]`), 0o644)
	j := LoadOnDemand(g)
	if !refuserHoteLocal(j, "admin.nouveau.secubox.in", "1.2.3.4") || refuserHoteLocal(j, "administration.x.in", "1.2.3.4") ||
		refuserHoteLocal(j, "hall.gk1.secubox.in", "1.2.3.4") || refuserHoteLocal(j, "admin.x.in", "192.168.1.3") {
		t.Error("joker admin.* mal appliqué")
	}
	w := httptest.NewRecorder()
	servirReserveLocal(w)
	if w.Code != 403 {
		t.Errorf("code %d, attendu 403", w.Code)
	}
}

func TestDefiACME4781(t *testing.T) {
	cas := map[string]bool{
		"GET /.well-known/acme-challenge/abcDEF_-123":            true,
		"HEAD /.well-known/acme-challenge/abc":                   true,
		"POST /.well-known/acme-challenge/abc":                   false,
		"GET /.well-known/acme-challenge/":                       false,
		"GET /.well-known/acme-challenge/../../api/v1/x":         false,
		"GET /.well-known/acme-challenge/%2e%2e/%2e%2e/api/v1/x": false,
		"GET /.well-known/acme-challenge/a%2fb":                  false,
		"GET /.well-known/acme-challenge/a/b":                    false,
		"GET /.well-known/acme-challenge//abc":                   false,
		"GET /api/v1/x":                                          false,
	}
	for c, attendu := range cas {
		var m, u string
		for i := range c {
			if c[i] == ' ' {
				m, u = c[:i], c[i+1:]
				break
			}
		}
		r := httptest.NewRequest(m, "http://admin.x.in"+u, nil)
		if got := defiACME(r); got != attendu {
			t.Errorf("%s : %v, attendu %v", c, got, attendu)
		}
	}
}
