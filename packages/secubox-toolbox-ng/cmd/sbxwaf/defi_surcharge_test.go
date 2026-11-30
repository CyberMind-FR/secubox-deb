// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
package main

import (
	"net/http/httptest"
	"testing"
	"time"
)

const navHTML = "text/html,application/xhtml+xml"

func TestSurchargeDefieRouteNonDeclaree(t *testing.T) {
	d, b, _, horloge := nouveauDefi(t, "arme")
	r := requeteCalcul("GET", "/explore/repos", "203.0.113.7", "Mozilla/5.0", navHTML)
	if d.Intercepte(httptest.NewRecorder(), r, defiHote) {
		t.Fatal("route non déclarée défiée sans surcharge")
	}
	d.MarquerSurcharge(defiHote, "explore", 10*time.Minute)
	w := httptest.NewRecorder()
	if !d.Intercepte(w, requeteCalcul("GET", "/explore/repos", "203.0.113.7", "Mozilla/5.0", navHTML), defiHote) || w.Code != 200 {
		t.Fatal("route en surcharge non défiée")
	}
	if d.Intercepte(httptest.NewRecorder(), requeteCalcul("GET", "/autre", "203.0.113.7", "Mozilla/5.0", navHTML), defiHote) {
		t.Fatal("une autre route défiée")
	}
	for i := 0; i < 50; i++ {
		d.Intercepte(httptest.NewRecorder(), requeteCalcul("GET", "/explore/x", "203.0.113.7", "Mozilla/5.0", navHTML), defiHote)
	}
	if len(b.fait) != 0 {
		t.Fatal("une surcharge a fait bannir")
	}
	*horloge = horloge.Add(11 * time.Minute)
	if d.Intercepte(httptest.NewRecorder(), requeteCalcul("GET", "/explore/repos", "203.0.113.7", "Mozilla/5.0", navHTML), defiHote) {
		t.Fatal("surcharge expirée encore défiée")
	}
}

func TestSurchargeVhostAbsentEtExemptions(t *testing.T) {
	d, _, _, _ := nouveauDefi(t, "arme")
	h := "autre.exemple"
	d.MarquerSurcharge(h, "", 10*time.Minute)
	if !d.Intercepte(httptest.NewRecorder(), requeteCalcul("GET", "/n/importe", "203.0.113.7", "Mozilla/5.0", navHTML), h) {
		t.Fatal("vhost entier en surcharge non défié")
	}
	cas := []struct{ ip, ua, acc, chemin string }{
		{"192.168.1.20", "Mozilla/5.0", navHTML, "/x"},       // LAN
		{"203.0.113.7", "git/2.43", "*/*", "/x"},             // client sans page
		{"203.0.113.7", "Mozilla/5.0", navHTML, "/api/v1/x"}, // API
		{"198.51.100.9", "Googlebot/2.1", navHTML, "/x"},     // robot vérifié
	}
	for _, c := range cas {
		if d.Intercepte(httptest.NewRecorder(), requeteCalcul("GET", c.chemin, c.ip, c.ua, c.acc), h) {
			t.Fatalf("exempté défié : %+v", c)
		}
	}
}

func TestSurchargeRespecteVhostDesarme(t *testing.T) {
	d, _, _, _ := nouveauDefi(t, "desarme")
	d.MarquerSurcharge(defiHote, "", 10*time.Minute)
	if d.Intercepte(httptest.NewRecorder(), requeteCalcul("GET", "/x", "203.0.113.7", "Mozilla/5.0", navHTML), defiHote) {
		t.Fatal("vhost désarmé par le propriétaire défié")
	}
}

func TestVolumeAutoMarqueLaRoute(t *testing.T) {
	v, j, _ := volumeEssai(VolumeSeuils{Source10: 100000, Bloc60: 100000, EmpreinteRoute60: 3, Vhost10: 100000}, 0, "")
	var marques []string
	v.SetAppliquer(func(string, string, string, time.Duration) bool { return true }, nil)
	v.SetSurcharge(func(h, r string, d time.Duration) { marques = append(marques, h+"|"+r+"|"+d.String()) })
	for i := 0; i < 5; i++ {
		v.Observer("203.0.113."+itoaVolume(i+1), "Mozilla/5.0 X", "gitea.exemple", "/src/commit/a")
	}
	if len(marques) != 1 || marques[0] != "gitea.exemple|src|10m0s" || lignesVolume(t, j)[0].Action != "DEFI_ROUTE" {
		t.Fatalf("marques %v", marques)
	}
}
