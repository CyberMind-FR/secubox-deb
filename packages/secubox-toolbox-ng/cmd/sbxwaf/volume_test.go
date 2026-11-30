// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
package main

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func volumeEssai(seuils VolumeSeuils, max int, prot string) (*Volume, *bytes.Buffer, *time.Time) {
	var j bytes.Buffer
	v := NewVolume("essai", seuils, max, parseCIDRs(prot), &j)
	t := time.Unix(1_800_000_000, 0)
	v.maintenant = func() time.Time { return t }
	return v, &j, &t
}

func lignesVolume(t *testing.T, j *bytes.Buffer) []ligneVolume {
	var out []ligneVolume
	for _, l := range strings.Split(strings.TrimSpace(j.String()), "\n") {
		if l == "" {
			continue
		}
		var x ligneVolume
		if err := json.Unmarshal([]byte(l), &x); err != nil {
			t.Fatalf("ligne illisible %q : %v", l, err)
		}
		out = append(out, x)
	}
	return out
}

func TestAnneauSommeAuxBords(t *testing.T) {
	var a anneauVolume
	for s := int64(100); s < 130; s++ {
		a.ajouter(s)
	}
	if got := a.somme(129, 10); got != 10 {
		t.Fatalf("10 s : %d", got)
	}
	if got := a.somme(129, 60); got != 30 {
		t.Fatalf("60 s : %d", got)
	}
	if got := a.somme(200, 60); got != 0 {
		t.Fatalf("cases périmées comptées : %d", got)
	}
}

func TestSignalementUneFoisParFenetreSansAdresse(t *testing.T) {
	v, j, _ := volumeEssai(VolumeSeuils{Source10: 5, Bloc60: 1000, EmpreinteRoute60: 1000, Vhost10: 1000}, 0, "")
	for i := 0; i < 20; i++ {
		v.Observer("203.0.113.7", "curl/8", "gitea.exemple", "/src/commit/abc")
	}
	l := lignesVolume(t, j)
	if len(l) != 1 || l[0].Famille != "source" || l[0].Compte != 6 || l[0].Mode != "propose" {
		t.Fatalf("lignes : %+v", l)
	}
	if strings.Contains(j.String(), "203.0.113") {
		t.Fatal("adresse en clair dans le journal")
	}
}

func TestEmpreinteRouteEtBlocSurAdressesTournantes(t *testing.T) {
	v, j, _ := volumeEssai(VolumeSeuils{Source10: 1000, Bloc60: 30, EmpreinteRoute60: 50, Vhost10: 100000}, 0, "")
	for i := 0; i < 60; i++ {
		v.Observer("198.51.100."+itoaVolume(i%250+1), "Mozilla/5.0 X", "gitea.exemple", "/src/commit/"+itoaVolume(i))
	}
	fams := map[string]ligneVolume{}
	for _, l := range lignesVolume(t, j) {
		fams[l.Famille] = l
	}
	if fams["bloc"].Compte != 31 || fams["empreinte_route"].Route != "src" || fams["empreinte_route"].Vhost != "gitea.exemple" {
		t.Fatalf("familles : %+v", fams)
	}
	if _, ok := fams["source"]; ok {
		t.Fatal("une adresse qui tourne ne doit pas dépasser seule")
	}
}

func TestPlageProtegeeNonComptee(t *testing.T) {
	v, j, _ := volumeEssai(VolumeSeuils{Source10: 1, Bloc60: 1, EmpreinteRoute60: 1, Vhost10: 1}, 0, "203.0.113.0/24")
	for i := 0; i < 10; i++ {
		v.Observer("203.0.113.9", "x", "h", "/")
	}
	if j.Len() != 0 {
		t.Fatalf("plage protégée comptée : %s", j.String())
	}
}

func TestSaturationDeclareeEtBalayage(t *testing.T) {
	v, _, now := volumeEssai(VolumeSeuils{Source10: 1000, Bloc60: 1000, EmpreinteRoute60: 1000, Vhost10: 1000}, volumeFragments, "")
	for i := 0; i < 200; i++ {
		v.Observer("192.0.2."+itoaVolume(i%250), "x", "h", "/")
	}
	if !v.Etat().Famille["source"].Saturee {
		t.Fatal("table pleine non déclarée saturée")
	}
	*now = now.Add(3 * time.Minute)
	v.Observer("192.0.2.251", "x", "h", "/")
	if v.Etat().Famille["source"].Saturee {
		t.Fatal("clés muettes non balayées")
	}
}

func TestNouvelleFenetreResignale(t *testing.T) {
	v, j, now := volumeEssai(VolumeSeuils{Source10: 2, Bloc60: 1000, EmpreinteRoute60: 1000, Vhost10: 1000}, 0, "")
	for i := 0; i < 5; i++ {
		v.Observer("203.0.113.7", "x", "h", "/")
	}
	*now = now.Add(11 * time.Second)
	for i := 0; i < 5; i++ {
		v.Observer("203.0.113.7", "x", "h", "/")
	}
	if n := len(lignesVolume(t, j)); n != 2 {
		t.Fatalf("attendu 2 signalements, %d", n)
	}
}

func itoaVolume(i int) string { return strconv.Itoa(i) }

func TestRangMonteDelayPuisChallengePuisActord(t *testing.T) {
	v, j, now := volumeEssai(VolumeSeuils{Source10: 3, Bloc60: 100000, EmpreinteRoute60: 100000, Vhost10: 100000}, 0, "")
	var poses []string
	var signaux []ThreatRecord
	v.SetAppliquer(func(ip, niveau, raison string, d time.Duration) bool { poses = append(poses, niveau+"/"+d.String()); return true },
		func(r ThreatRecord) { signaux = append(signaux, r) })
	for tour := 0; tour < 3; tour++ {
		for i := 0; i < 5; i++ {
			v.Observer("203.0.113.7", "x", "h", "/p")
		}
		*now = now.Add(11 * time.Second)
	}
	if strings.Join(poses, ",") != "DELAY/1m0s,CHALLENGE/10m0s,CHALLENGE/10m0s" {
		t.Fatalf("poses : %v", poses)
	}
	if len(signaux) != 1 || signaux[0].Category != "volume_excessif" || signaux[0].Signaux["rang"] != 3 {
		t.Fatalf("signaux : %+v", signaux)
	}
	l := lignesVolume(t, j)
	if l[2].Action != "CHALLENGE+actord" || l[0].Mode != "auto" {
		t.Fatalf("journal : %+v", l)
	}
}

func TestRangRepartApresUnCalme(t *testing.T) {
	v, _, now := volumeEssai(VolumeSeuils{Source10: 3, Bloc60: 100000, EmpreinteRoute60: 100000, Vhost10: 100000}, 0, "")
	var poses []string
	v.SetAppliquer(func(ip, niveau, raison string, d time.Duration) bool { poses = append(poses, niveau); return true }, nil)
	for i := 0; i < 5; i++ {
		v.Observer("203.0.113.7", "x", "h", "/")
	}
	*now = now.Add(5 * time.Minute)
	for i := 0; i < 5; i++ {
		v.Observer("203.0.113.7", "x", "h", "/")
	}
	if strings.Join(poses, ",") != "DELAY,DELAY" {
		t.Fatalf("poses : %v", poses)
	}
}

func TestProposeNAppliqueRien(t *testing.T) {
	v, j, _ := volumeEssai(VolumeSeuils{Source10: 1, Bloc60: 100000, EmpreinteRoute60: 100000, Vhost10: 100000}, 0, "")
	for i := 0; i < 5; i++ {
		v.Observer("203.0.113.7", "x", "h", "/")
	}
	if l := lignesVolume(t, j); l[0].Action != "" || l[0].Mode != "propose" {
		t.Fatalf("propose a agi : %+v", l)
	}
}
