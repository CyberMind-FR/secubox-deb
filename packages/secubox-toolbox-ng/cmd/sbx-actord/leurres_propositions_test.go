// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/actor/mesure"
)

func TestPropositionsLeurreSeulementTarpitPublic(t *testing.T) {
	ms := []MesureActeur{
		{Actor: "a", IPs: []string{"203.0.113.7", "198.51.100.2"}, Niveau: mesure.Tarpit, Risque: 60},
		{Actor: "b", IPs: []string{"203.0.113.7"}, Niveau: mesure.Tarpit, Risque: 90, Raison: "plus risqué"},
		{Actor: "c", IPs: []string{"203.0.113.50"}, Niveau: mesure.Deny, Risque: 99},
		{Actor: "d", IPs: []string{"203.0.113.51"}, Niveau: mesure.Challenge, Risque: 50},
		{Actor: "e", IPs: []string{"192.168.1.20"}, Niveau: mesure.Tarpit, Risque: 80, LAN: true},
		{Actor: "f", IPs: []string{"10.10.0.3"}, Niveau: mesure.Tarpit, Risque: 80},
	}
	p := propositionsLeurre(ms)
	if len(p) != 2 || p[0].IP != "203.0.113.7" || p[0].Actor != "b" || p[1].IP != "198.51.100.2" {
		t.Fatalf("propositions : %+v", p)
	}
}

func TestPropositionsLeurreFichierEnModePropose(t *testing.T) {
	f := filepath.Join(t.TempDir(), "leurres-propositions.json")
	if err := ecrirePropositionsLeurre(f, []MesureActeur{{Actor: "a", IPs: []string{"203.0.113.7"}, Niveau: mesure.Tarpit}},
		time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	var x FichierPropositionsLeurre
	b, _ := os.ReadFile(f)
	if err := json.Unmarshal(b, &x); err != nil || x.Mode != "propose" || len(x.Propositions) != 1 || x.GenereLe != 1_800_000_000 {
		t.Fatalf("fichier : %s (%v)", b, err)
	}
	if st, _ := os.Stat(f); st.Mode().Perm() != 0o640 {
		t.Fatalf("droits %v", st.Mode().Perm())
	}
}

func TestPropositionsLeurreBornees(t *testing.T) {
	var ms []MesureActeur
	for i := 0; i < maxPropositions+500; i++ {
		ms = append(ms, MesureActeur{Actor: "a", IPs: []string{"2001:db8::" + itoaHex(i)}, Niveau: mesure.Tarpit, Risque: i})
	}
	if p := propositionsLeurre(ms); len(p) != maxPropositions || p[0].Risque != maxPropositions+499 {
		t.Fatalf("borne : %d, premier %v", len(p), p[0].Risque)
	}
}

func itoaHex(i int) string {
	const h = "0123456789abcdef"
	s := ""
	for i > 0 || s == "" {
		s = string(h[i%16]) + s
		i /= 16
	}
	return s
}
