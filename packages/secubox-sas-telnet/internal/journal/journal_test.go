// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package journal

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestAssainir(t *testing.T) {
	if got := Assainir("a\x1b[31mb\xff ", 100); got != `a\x1b[31mb\xff\x2028` {
		t.Fatalf("%q", got)
	}
	if got := Assainir(strings.Repeat("x", 50), 10); !strings.HasSuffix(got, "…") || len(got) > 14 {
		t.Fatalf("%q", got)
	}
}

func TestPlafond(t *testing.T) {
	var b bytes.Buffer
	j := Nouveau(&b, "s1", 400)
	for i := 0; i < 50; i++ {
		j.Ecrire(Evenement{Type: "commande", Commande: strings.Repeat("y", 40)})
	}
	lignes := strings.Split(strings.TrimSpace(b.String()), "\n")
	var dernier Evenement
	if err := json.Unmarshal([]byte(lignes[len(lignes)-1]), &dernier); err != nil || dernier.Type != "tronque" {
		t.Fatalf("pas de tronque : %v %v", err, dernier)
	}
	if b.Len() > 600 {
		t.Fatalf("plafond dépassé : %d", b.Len())
	}
}
