// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func serveurDecorTest(t testing.TB) (*Server, *int64, string) {
	t.Helper()
	dir := t.TempDir()
	liste := filepath.Join(dir, "leurres-ip.json")
	ecrireListe(t, liste, leurresJSON(map[string]int64{
		"203.0.113.7": time.Now().Add(time.Hour).Unix(),
		"2001:db8::7": time.Now().Add(time.Hour).Unix(),
	}), 0o644)
	srv, appels, journal := serveurLeurreTest(t, liste)
	decors := filepath.Join(dir, "decors.json")
	if err := os.WriteFile(decors, []byte(`{"hotes": {"cloud.exemple": "nextcloud", "git.exemple": "Gitea", "x.exemple": "inconnu"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	srv.decors = NewDecors(decors)
	return srv, appels, journal
}

func requeteDecor(methode, hote, chemin, remote string, corps string) *http.Request {
	var r *http.Request
	if corps != "" {
		r = httptest.NewRequest(methode, "http://"+hote+chemin, strings.NewReader(corps))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(methode, "http://"+hote+chemin, nil)
	}
	r.Host, r.RemoteAddr = hote, remote
	return r
}

func TestDecorServiAuDetourneJamaisLeVraiService(t *testing.T) {
	srv, appels, journal := serveurDecorTest(t)
	h := srv.handler()
	cas := []struct{ hote, chemin, attendu string }{
		{"cloud.exemple", "/", `action="/login"`},
		{"cloud.exemple", "/index.php/apps/files", `action="/login"`},
		{"cloud.exemple", "/status.php", `"productname":"Nextcloud"`},
		{"git.exemple", "/", `action="/user/login"`},
		{"git.exemple", "/api/v1/version", `"version"`},
	}
	for _, remote := range []string{"203.0.113.7:5555", "[2001:db8::7]:5555"} {
		for _, c := range cas {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, requeteDecor(http.MethodGet, c.hote, c.chemin, remote, ""))
			if !strings.Contains(rec.Body.String(), c.attendu) || strings.Contains(rec.Body.String(), "VRAI SERVICE") {
				t.Fatalf("%s %s%s : décor attendu (%q), reçu %d %q", remote, c.hote, c.chemin, c.attendu, rec.Code, rec.Body.String())
			}
		}
	}
	// connexion : toujours refusée, aucun champ gardé
	secret := "MotDePasseUnique-4096"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, requeteDecor(http.MethodPost, "cloud.exemple", "/login", "203.0.113.7:5555",
		url.Values{"user": {"admin"}, "password": {secret}}.Encode()))
	if !strings.Contains(rec.Body.String(), "incorrect") {
		t.Fatalf("refus de connexion attendu : %q", rec.Body.String())
	}
	// hôte sans décor (ou décor inconnu) : le théâtre, comme avant
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, requeteDecor(http.MethodGet, "x.exemple", "/.env", "203.0.113.7:5555", ""))
	if !strings.Contains(rec.Body.String(), "APP_ENV=production") {
		t.Fatalf("théâtre attendu pour un hôte sans décor : %q", rec.Body.String())
	}
	if n := atomic.LoadInt64(appels); n != 0 {
		t.Fatalf("le vrai service a été appelé %d fois pour une adresse détournée", n)
	}
	// journal : décor nommé, jamais le mot de passe
	brut, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(brut), secret) {
		t.Fatal("un identifiant saisi dans le décor est arrivé au journal")
	}
	vus := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(brut)))
	for sc.Scan() {
		var e map[string]any
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			if l, _ := e["leurre"].(string); l != "" {
				vus[l] = true
			}
		}
	}
	if !vus["decor:nextcloud:accueil"] || !vus["decor:nextcloud:connexion"] || !vus["decor:gitea:accueil"] {
		t.Fatalf("décors absents du journal : %v", vus)
	}
}

func TestDecorLegitimeVaAuVraiServiceMemeHoteMemeSession(t *testing.T) {
	srv, appels, _ := serveurDecorTest(t)
	h := srv.handler()
	req := requeteDecor(http.MethodGet, "cloud.exemple", "/index.php/apps/files", "198.51.100.20:4000", "")
	req.AddCookie(&http.Cookie{Name: "nc_session_id", Value: "vraie-session"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "VRAI SERVICE") || atomic.LoadInt64(appels) != 1 {
		t.Fatalf("un visiteur non détourné doit atteindre le vrai service : %q", rec.Body.String())
	}
}

func TestDecorsFichierAbsentOuInvalide(t *testing.T) {
	d := NewDecors(filepath.Join(t.TempDir(), "absent.json"))
	if d.Pour("cloud.exemple") != nil {
		t.Fatal("fichier absent : aucun décor")
	}
	f := filepath.Join(t.TempDir(), "decors.json")
	_ = os.WriteFile(f, []byte("{pas du json"), 0o644)
	if NewDecors(f).Pour("cloud.exemple") != nil {
		t.Fatal("fichier invalide : aucun décor")
	}
	var nul *Decors
	if nul.Pour("x") != nil {
		t.Fatal("décors non configurés : aucun décor")
	}
}

// ── Benchmarks (critères de la phase B, spec § « Validation ») ──────────────────────────────────────────────────

// Visiteur légitime, hôte avec décor déclaré : ce que coûte le dispositif quand il ne détourne PAS.
func BenchmarkLegitimeAvecDecors(b *testing.B) { benchLegitime(b, true) }

// Même chose sans aucun décor configuré : la référence.
func BenchmarkLegitimeSansDecors(b *testing.B) { benchLegitime(b, false) }

func benchLegitime(b *testing.B, avec bool) {
	srv, _, _ := serveurDecorTest(b)
	if !avec {
		srv.decors = nil
	}
	h := srv.handler()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, requeteDecor(http.MethodGet, "cloud.exemple", "/index.php", "198.51.100.20:4000", ""))
	}
}

// Décision de détournement + service du décor, pour une adresse détournée.
func BenchmarkDetourneVersDecor(b *testing.B) {
	srv, _, _ := serveurDecorTest(b)
	h := srv.handler()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, requeteDecor(http.MethodGet, "cloud.exemple", "/", "203.0.113.7:5555", ""))
	}
}

// Décision seule : la recherche de décor pour un hôte.
func BenchmarkDecisionDecor(b *testing.B) {
	srv, _, _ := serveurDecorTest(b)
	srv.decors.Pour("cloud.exemple")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = srv.decors.Pour("cloud.exemple")
	}
}
