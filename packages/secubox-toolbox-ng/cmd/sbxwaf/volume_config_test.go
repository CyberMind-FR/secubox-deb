// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ecrireVolumeToml(t *testing.T, texte string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "volume.toml")
	if err := os.WriteFile(f, []byte(texte), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestConfigVolumeProfilEtSurcharges(t *testing.T) {
	f := ecrireVolumeToml(t, "# commentaire\nprofil = \"maison\"\n\n[seuils]\nsource_10s = 30 # plus strict\nvhost_10s = 900\n")
	p, s, err := LireConfigVolume(f)
	if err != nil || p != "maison" {
		t.Fatalf("%v %v", p, err)
	}
	attendu := ProfilsVolume["maison"]
	attendu.Source10, attendu.Vhost10 = 30, 900
	if s != attendu {
		t.Fatalf("seuils %+v, attendu %+v", s, attendu)
	}
	if p, s, err := LireConfigVolume(ecrireVolumeToml(t, "")); err != nil || p != "pro" || s != ProfilsVolume["pro"] {
		t.Fatalf("fichier vide : profil pro attendu (%v %+v %v)", p, s, err)
	}
}

func TestConfigVolumeRefusEnEntier(t *testing.T) {
	for _, texte := range []string{
		"profil = \"bunker\"\n", "profil = pro\n", "autre = 1\n", "[ailleurs]\nx = 1\n", "[seuils]\nsource_10s = 2\n",
		"[seuils]\nsource_10s = \"100\"\n", "[seuils]\ninconnu = 100\n", "profil \"pro\"\n",
	} {
		if _, _, err := LireConfigVolume(ecrireVolumeToml(t, texte)); err == nil {
			t.Fatalf("accepté à tort : %q", texte)
		}
	}
}

func TestVolumeGardeLeDernierBonConnu(t *testing.T) {
	v, _, _ := volumeEssai(ProfilsVolume["pro"], 0, "")
	audit := filepath.Join(t.TempDir(), "audit.log")
	f := ecrireVolumeToml(t, "profil = \"fai\"\n")
	var vu time.Time
	v.relireConfig(f, audit, &vu)
	if v.Etat().Profil != "fai" || v.source.seuilA.Load() != int64(ProfilsVolume["fai"].Source10) {
		t.Fatalf("profil fai non appliqué : %+v", v.Etat())
	}
	_ = os.WriteFile(f, []byte("profil = \"bunker\"\n"), 0o644)
	_ = os.Chtimes(f, time.Now().Add(time.Minute), time.Now().Add(time.Minute))
	v.relireConfig(f, audit, &vu)
	if v.Etat().Profil != "fai" {
		t.Fatal("un fichier invalide a changé les seuils en service")
	}
	b, _ := os.ReadFile(audit)
	if !strings.Contains(string(b), `"resultat":"applique"`) || !strings.Contains(string(b), `"resultat":"refuse"`) {
		t.Fatalf("audit : %s", b)
	}
}

func TestSeuilChangeAChaudSansPerdreLesCompteurs(t *testing.T) {
	v, j, _ := volumeEssai(VolumeSeuils{Source10: 1000, Bloc60: 100000, EmpreinteRoute60: 100000, Vhost10: 100000}, 0, "")
	for i := 0; i < 5; i++ {
		v.Observer("203.0.113.7", "x", "h", "/")
	}
	v.Appliquer("maison", VolumeSeuils{Source10: 3, Bloc60: 100000, EmpreinteRoute60: 100000, Vhost10: 100000})
	v.Observer("203.0.113.7", "x", "h", "/")
	if l := lignesVolume(t, j); len(l) != 1 || l[0].Compte != 6 || l[0].Seuil != 3 {
		t.Fatalf("les 5 requêtes déjà comptées doivent compter : %+v", l)
	}
}
