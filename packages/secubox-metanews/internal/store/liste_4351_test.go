// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package store

import (
	"testing"
	"time"
)

// #4351 : la liste ne classe que la fenêtre récente, retombe sur les plus
// récents si elle est vide, et le compte ne charge rien.
func TestListeFenetreRecenteEtRepli(t *testing.T) {
	s := ouvrir(t)
	now := time.Now().Unix()
	vieux := now - FenetreListeSec - 3600
	if err := s.CreerSujet(Topic{ID: "ancien", Title: "ancien", CreatedAt: vieux, UpdatedAt: vieux, Importance: 1000}); err != nil {
		t.Fatal(err)
	}
	ts, err := s.SujetsListe("", 60)
	if err != nil || len(ts) != 1 || ts[0].ID != "ancien" {
		t.Fatalf("repli attendu sur le seul sujet ancien : %v %v", ts, err)
	}
	if err := s.CreerSujet(Topic{ID: "recent", Title: "recent", CreatedAt: now, UpdatedAt: now, Importance: 1}); err != nil {
		t.Fatal(err)
	}
	ts, err = s.SujetsListe("une", 60)
	if err != nil || len(ts) != 1 || ts[0].ID != "recent" {
		t.Fatalf("seul le sujet récent est classé : %v %v", ts, err)
	}
	if n, err := s.NombreSujets(); err != nil || n != 2 {
		t.Fatalf("NombreSujets = %d %v", n, err)
	}
}
