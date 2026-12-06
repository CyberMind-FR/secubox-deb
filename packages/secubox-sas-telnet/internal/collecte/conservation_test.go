// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// #4463 : purge à 90 jours, sauf échantillon lié à une campagne ouverte ; EVID sans doublon.
func TestConservation90j(t *testing.T) {
	d := t.TempDir()
	ix := Index{URLs: map[string]string{}, URLSha: map[string]string{}, Echantillons: map[string]*Echantillon{}}
	vieux := time.Now().Add(-100 * 24 * time.Hour)
	a, _ := Ranger(d, &ix, "u1", []byte("aaaa"), nil, vieux)
	b, _ := Ranger(d, &ix, "u2", []byte("bbbb"), nil, vieux)
	c, _ := Ranger(d, &ix, "u3", []byte("cccc"), nil, time.Now())
	Lier(a, "EVID-20261206-0123456789ab", "camp-ouverte")
	Lier(a, "EVID-20261206-0123456789ab", "camp-ouverte")
	Lier(b, "", "camp-close")
	if len(a.Evids) != 1 || len(a.Campagnes) != 1 {
		t.Fatalf("doublons : %v %v", a.Evids, a.Campagnes)
	}
	r := PurgerAnciens(d, &ix, time.Now(), map[string]bool{"camp-ouverte": true})
	if len(r) != 1 || r[0] != b.Sha256 {
		t.Fatalf("purgés : %v", r)
	}
	for _, e := range []*Echantillon{a, c} {
		if _, err := os.Stat(filepath.Join(d, e.Sha256+".zip")); err != nil {
			t.Fatal("échantillon gardé supprimé")
		}
	}
}
