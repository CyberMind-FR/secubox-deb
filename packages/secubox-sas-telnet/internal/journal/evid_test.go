// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package journal

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

var motif = regexp.MustCompile(`^EVID-(TEST-)?[0-9]{8}-[0-9a-f]{12}$`)

// #4463 : l'EVID naît à la première sortie tentée et suit chaque événement ; EVID-TEST pour une source non publique.
func TestEvidPremiereSortie(t *testing.T) {
	for _, test := range []bool{false, true} {
		var b bytes.Buffer
		j := Nouveau(&b, "s1", 1<<20)
		j.Test = test
		j.Maint = func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC) }
		j.Ecrire(Evenement{Type: "debut", Src: "203.0.113.9"})
		j.Ecrire(Evenement{Type: "commande", Commande: "wget http://x/a", IoC: []IoC{{Genre: "url", Valeur: "http://x/a"}}})
		j.Ecrire(Evenement{Type: "fin"})
		l := strings.Split(strings.TrimSpace(b.String()), "\n")
		var e [3]Evenement
		for i := range l {
			if err := json.Unmarshal([]byte(l[i]), &e[i]); err != nil {
				t.Fatal(err)
			}
		}
		if e[0].Evid != "" || !motif.MatchString(e[1].Evid) || e[2].Evid != e[1].Evid {
			t.Fatalf("evid : %q %q %q", e[0].Evid, e[1].Evid, e[2].Evid)
		}
		if strings.HasPrefix(e[1].Evid, "EVID-TEST-") != test || !strings.Contains(e[1].Evid, "-20261206-") {
			t.Fatalf("test=%v : %q", test, e[1].Evid)
		}
	}
	if NouvelEvid(time.Now(), false) == NouvelEvid(time.Now(), false) {
		t.Fatal("EVID non aléatoire")
	}
}
