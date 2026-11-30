// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
package main

import (
	"testing"
	"time"
)

func TestPoserLocaleGardeFousEtTick(t *testing.T) {
	m := NewMesuresWAF(t.TempDir()+"/absent.json", "auto", nil, nil)
	m.protegees = parseCIDRs("198.51.100.0/24")
	if m.PoserLocale("192.168.1.5", "DELAY", "x", time.Minute) || m.PoserLocale("198.51.100.9", "DELAY", "x", time.Minute) {
		t.Fatal("adresse privée ou protégée mesurée")
	}
	if m.PoserLocale("203.0.113.7", "DENY", "x", time.Minute) {
		t.Fatal("le volume ne pose jamais DENY")
	}
	if !m.PoserLocale("203.0.113.7", "CHALLENGE", "x", time.Minute) {
		t.Fatal("pose refusée")
	}
	m.Tick() // fichier d'actord absent : ses mesures sont vidées, pas les locales
	if a, ok := m.active("203.0.113.7"); !ok || a.Niveau != "CHALLENGE" {
		t.Fatalf("mesure locale perdue : %+v %v", a, ok)
	}
	m.PoserLocale("203.0.113.7", "DELAY", "x", time.Minute)
	if a, _ := m.active("203.0.113.7"); a.Niveau != "CHALLENGE" {
		t.Fatal("une mesure plus faible a remplacé la plus forte")
	}
	p := NewMesuresWAF(t.TempDir()+"/absent.json", "propose", nil, nil)
	if p.PoserLocale("203.0.113.7", "DELAY", "x", time.Minute) {
		t.Fatal("mode propose : rien ne se pose")
	}
}
