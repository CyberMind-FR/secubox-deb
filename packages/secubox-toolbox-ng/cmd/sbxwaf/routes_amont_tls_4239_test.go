// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
//
// #4239 : route relayée en HTTPS vers un amont auto-signé, déclarée dans
// amonts-tls.json ; Host public gardé ; les autres routes restent en HTTP.
package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func ecrireFichier(t *testing.T, chemin, contenu string) {
	t.Helper()
	if err := os.WriteFile(chemin, []byte(contenu), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAmontTLSAutosigneDeclare4239(t *testing.T) {
	var hoteVu string
	amont := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hoteVu = r.Host
		io.WriteString(w, "freedombox")
	}))
	defer amont.Close()
	ip, port, _ := net.SplitHostPort(amont.Listener.Addr().String())
	dir := t.TempDir()
	routes := filepath.Join(dir, "haproxy-routes.json")
	ecrireFichier(t, routes, `{"dmz.exemple.lan": ["`+ip+`", `+port+`], "nu.exemple.lan": ["`+ip+`", `+port+`]}`)

	// Sans déclaration : HTTP vers un port TLS = échec (jamais de TLS deviné).
	r := LoadRoutes(routes, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://dmz.exemple.lan/", nil)
	r.ProxyFor("dmz.exemple.lan").ServeHTTP(rec, req)
	if rec.Code == 200 {
		t.Fatal("route non déclarée TLS ne doit pas parler TLS")
	}

	// Déclarée, certificat non vérifié : 200, Host public gardé.
	ecrireFichier(t, cheminAmontsTLS(routes), `{"dmz.exemple.lan": {"verifier": false}}`)
	r = LoadRoutes(routes, nil)
	rec = httptest.NewRecorder()
	r.ProxyFor("dmz.exemple.lan").ServeHTTP(rec, httptest.NewRequest("GET", "http://dmz.exemple.lan/", nil))
	if rec.Code != 200 || hoteVu != "dmz.exemple.lan" {
		t.Fatalf("attendu 200 et Host public, eu %d host=%q", rec.Code, hoteVu)
	}
	// La route voisine vers le même ip:port reste HTTP (proxy non partagé).
	if r.ProxyFor("nu.exemple.lan") == r.ProxyFor("dmz.exemple.lan") {
		t.Fatal("une route HTTP ne doit pas partager le proxy TLS")
	}

	// Déclarée mais vérifiée (défaut) : le certificat auto-signé est refusé.
	ecrireFichier(t, cheminAmontsTLS(routes), `{"dmz.exemple.lan": {}}`)
	r = LoadRoutes(routes, nil)
	rec = httptest.NewRecorder()
	r.ProxyFor("dmz.exemple.lan").ServeHTTP(rec, httptest.NewRequest("GET", "http://dmz.exemple.lan/", nil))
	if rec.Code == 200 {
		t.Fatal("certificat auto-signé accepté sans verifier=false")
	}
}

func TestAmontsTLSEntreesInvalides4239(t *testing.T) {
	dir := t.TempDir()
	c := filepath.Join(dir, NomAmontsTLS)
	ecrireFichier(t, c, `{"a.lan": {"verifier": "non"}, "b.lan": {"inconnu": 1}, "c.lan": {"sni": "x y"}, "d.lan": {"sni": "lgm2-w.lan", "verifier": false}}`)
	m := chargerAmontsTLS(c)
	if len(m) != 1 || m["d.lan"].sni != "lgm2-w.lan" || m["d.lan"].verifier {
		t.Fatalf("seule d.lan attendue : %+v", m)
	}
	if len(chargerAmontsTLS(filepath.Join(dir, "absent.json"))) != 0 {
		t.Fatal("fichier absent = aucun amont TLS")
	}
}
