// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"syscall"
	"testing"
)

// #4475 : User-Agent du client vu en session, clé de collecte URL + architecture.
func TestAgentPour(t *testing.T) {
	for outil, attendu := range map[string]string{"wget": "Wget", "curl": "curl/7.88.1", "tftp": "Wget", "": "Wget"} {
		if g := AgentPour(outil); g != attendu {
			t.Errorf("%q : %q, attendu %q", outil, g, attendu)
		}
	}
}

func TestCleCollecte(t *testing.T) {
	if CleCollecte("http://h/i", "mips") == CleCollecte("http://h/i", "arm7") {
		t.Fatal("deux architectures doivent donner deux clés")
	}
	if CleCollecte("http://h/i", "") != "http://h/i" || CleCollecte("http://h/i", "xxxxxxxxxxxxxxxxxxxx") != "http://h/i" {
		t.Fatal("sans décor valable : l'URL seule")
	}
}

func TestEnteteAgentEnvoye(t *testing.T) {
	var vu string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { vu = r.UserAgent() }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	avant := controleConnexion
	controleConnexion = func(string, string, syscall.RawConn) error { return nil }
	defer func() { controleConnexion = avant }()
	c := Cible{URL: srv.URL + "/i", Schema: "http", Hote: "127.0.0.1", Port: port, Chemin: "/i", Agent: "curl"}
	if _, err := httpGet(context.Background(), netip.MustParseAddr("127.0.0.1"), c); err != nil {
		t.Fatal(err)
	}
	if vu != "curl/7.88.1" {
		t.Fatalf("User-Agent %q", vu)
	}
}
