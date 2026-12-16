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
	w := httptest.NewRecorder()
	servirReserveLocal(w)
	if w.Code != 403 {
		t.Errorf("code %d, attendu 403", w.Code)
	}
}
