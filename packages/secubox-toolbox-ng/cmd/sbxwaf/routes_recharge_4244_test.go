// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
//
// #4244 : `systemctl reload secubox-waf-ng` doit relire routes ET amonts TLS ;
// un amont TLS seul changé est vu ; un fichier cassé garde l'ancien jeu.
package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func avancerMtime(t *testing.T, chemin string, d time.Duration) {
	t.Helper()
	f := time.Now().Add(d)
	if err := os.Chtimes(chemin, f, f); err != nil {
		t.Fatal(err)
	}
}

func estTLS(r *Routes, hote string) bool {
	p := r.ProxyFor(hote)
	if p == nil {
		return false
	}
	return p.Transport != r.transport // transport TLS dédié, jamais le partagé
}

func TestRechargerForceRelitRoutesEtAmonts4244(t *testing.T) {
	dir := t.TempDir()
	routes := filepath.Join(dir, "haproxy-routes.json")
	ecrireFichier(t, routes, `{"a.lan": ["10.10.0.2", 16443]}`)
	r := LoadRoutes(routes, nil)
	if estTLS(r, "a.lan") {
		t.Fatal("a.lan ne doit pas être TLS au départ")
	}
	// Amont TLS seul ajouté, mtime des routes inchangé : la veille le voit.
	ecrireFichier(t, cheminAmontsTLS(routes), `{"a.lan": {"verifier": false}}`)
	avancerMtime(t, cheminAmontsTLS(routes), 2*time.Second)
	r.Maybe()
	if !estTLS(r, "a.lan") {
		t.Fatal("amonts-tls.json modifié seul : non relu")
	}
	// Recharger force même sans changement de mtime (nouvelle route, mtime remis).
	st, _ := os.Stat(routes)
	ecrireFichier(t, routes, `{"a.lan": ["10.10.0.2", 16443], "82.65.224.119": ["10.10.0.2", 16443]}`)
	_ = os.Chtimes(routes, st.ModTime(), st.ModTime())
	r.Maybe()
	if _, _, ok := r.Lookup("82.65.224.119"); ok {
		t.Fatal("sans changement de mtime, Maybe ne relit pas (précondition du test)")
	}
	if !r.Recharger("essai") {
		t.Fatal("Recharger doit échanger")
	}
	if ip, port, ok := r.Lookup("82.65.224.119:443"); !ok || ip != "10.10.0.2" || port != 16443 {
		t.Fatalf("route forcée absente : %q %d %v", ip, port, ok)
	}
}

func TestRechargerJSONCasseGardeAncienJeu4244(t *testing.T) {
	dir := t.TempDir()
	routes := filepath.Join(dir, "haproxy-routes.json")
	ecrireFichier(t, routes, `{"a.lan": ["10.10.0.2", 80]}`)
	ecrireFichier(t, cheminAmontsTLS(routes), `{"a.lan": {"verifier": false}}`)
	r := LoadRoutes(routes, nil)

	ecrireFichier(t, routes, `{"a.lan": ["10.10.0.2", 80], "b.lan"`) // écriture à moitié faite
	if r.Recharger("essai") {
		t.Fatal("routes cassées : aucun échange attendu")
	}
	if _, _, ok := r.Lookup("a.lan"); !ok || !estTLS(r, "a.lan") {
		t.Fatal("ancien jeu (route + amont TLS) perdu")
	}
	ecrireFichier(t, routes, `{"b.lan": ["10.10.0.3", 80]}`)
	ecrireFichier(t, cheminAmontsTLS(routes), `{"b.lan": `)
	if r.Recharger("essai") {
		t.Fatal("amonts cassés : aucun échange attendu (routes et amonts ensemble)")
	}
	if _, _, ok := r.Lookup("b.lan"); ok {
		t.Fatal("routes échangées sans leurs amonts")
	}
	// Fichier absent = vide, ce n'est pas une erreur.
	if err := os.Remove(cheminAmontsTLS(routes)); err != nil {
		t.Fatal(err)
	}
	if !r.Recharger("essai") || estTLS(r, "b.lan") {
		t.Fatal("amonts absents : échange attendu, b.lan en HTTP")
	}
}

// Le chemin du reload systemd : un SIGHUP au processus relit la table (sans le
// tuer). Même câblage que main : signal.Notify + Recharger.
func TestSIGHUPRelitLesRoutes4244(t *testing.T) {
	dir := t.TempDir()
	routes := filepath.Join(dir, "haproxy-routes.json")
	ecrireFichier(t, routes, `{}`)
	r := LoadRoutes(routes, nil)
	fait := ecouterSIGHUPRoutes(r)
	st, _ := os.Stat(routes)
	ecrireFichier(t, routes, `{"c.lan": ["10.10.0.4", 80]}`)
	_ = os.Chtimes(routes, st.ModTime(), st.ModTime())
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fait:
	case <-time.After(5 * time.Second):
		t.Fatal("SIGHUP non traité")
	}
	if _, _, ok := r.Lookup("c.lan"); !ok {
		t.Fatal("SIGHUP : route non relue")
	}
}
