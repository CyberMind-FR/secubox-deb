// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// SecuBox-Deb :: sbxwaf :: journal d'accès des amonts directs (#4529)
package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Même motif que LIGNE_HOTE de packages/secubox-metrics/api/vhost_stats.py.
var ligneHote4529 = regexp.MustCompile(`^(?P<hote>[A-Za-z0-9._:-]+) (\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ([^" ]*)[^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$`)

func TestAccesDirectFormatNginx(t *testing.T) {
	r := httptest.NewRequest("GET", "http://kforum.kerma.eu/t/1?a=b", nil)
	r.Header.Set("Referer", "https://example.org/")
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11)")
	quand := time.Date(2026, 12, 7, 10, 11, 12, 0, time.FixedZone("", 3600))
	l := string(formaterAcces("KForum.kerma.eu:443", "203.0.113.9", r, 200, 1234, quand))
	want := `kforum.kerma.eu 203.0.113.9 - - [07/Dec/2026:10:11:12 +0100] "GET /t/1?a=b HTTP/1.1" 200 1234 "https://example.org/" "Mozilla/5.0 (X11)"` + "\n"
	if l != want {
		t.Fatalf("ligne\n got %q\nwant %q", l, want)
	}
	if !ligneHote4529.MatchString(strings.TrimSuffix(l, "\n")) {
		t.Fatal("le motif de vhost_stats.py ne lit pas la ligne")
	}
}

func TestAccesDirectEchappeEtBorne(t *testing.T) {
	r := httptest.NewRequest("GET", "http://x/", nil)
	r.URL.Path = "/" + strings.Repeat("a", 5000) + "\" 200 1 \"x\" \"y\n"
	r.Header.Set("User-Agent", "a\"b\\c\nfaux 1.2.3.4 - - [x] \""+strings.Repeat("z", 2000))
	l := string(formaterAcces("bad host\"", "1.2.3.4", r, 200, 1, time.Now()))
	if strings.Count(l, "\n") != 1 || !strings.HasSuffix(l, "\n") {
		t.Fatalf("une seule ligne attendue : %q", l)
	}
	if len(l) > accesMaxHote+64+accesMaxChemin*4+accesMaxChamp*8+128 {
		t.Fatalf("ligne non bornée : %d", len(l))
	}
	if !strings.HasPrefix(l, "- 1.2.3.4 ") {
		t.Fatalf("hôte invalide non neutralisé : %q", l[:40])
	}
	m := ligneHote4529.FindStringSubmatch(strings.TrimSuffix(l, "\n"))
	if m == nil || m[6] != "200" {
		t.Fatalf("statut forgé ou ligne illisible : %v", m)
	}
}

func TestAccesDirectAmont(t *testing.T) {
	a := NewAccesDirect(filepath.Join(t.TempDir(), "x.log"), "80,9080")
	defer a.Fermer()
	cas := []struct {
		ip   string
		port int
		want bool
	}{
		{"127.0.0.1", 9080, false},
		{"127.0.0.1", 80, false},
		{"::1", 9080, false},
		{"localhost", 9080, false},
		{"127.0.0.1", 3000, true},
		{"10.6.2.30", 8080, true},
		{"10.10.0.5", 9080, true}, // nginx d'un autre nœud : invisible ici
		{"", 0, false},
	}
	for _, c := range cas {
		if got := a.Direct(c.ip, c.port); got != c.want {
			t.Errorf("Direct(%s,%d)=%v, attendu %v", c.ip, c.port, got, c.want)
		}
	}
}

func TestAccesDirectNonBloquant(t *testing.T) {
	// Fichier impossible à créer : échecs comptés, jamais d'erreur remontée.
	a := NewAccesDirect(filepath.Join(t.TempDir(), "absent", "x.log"), "")
	r := httptest.NewRequest("GET", "http://h/", nil)
	debut := time.Now()
	for i := 0; i < accesFile*3; i++ {
		a.Noter("h", "1.2.3.4", r, 200, 1, time.Now())
	}
	if d := time.Since(debut); d > 2*time.Second {
		t.Fatalf("Noter a bloqué : %s", d)
	}
	a.Fermer()
	if a.Echecs() == 0 {
		t.Fatal("échec d'écriture non compté")
	}
}

func TestAccesDirectHandler(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "bonjour")
	}))
	defer backend.Close()
	h, p, err := splitHostPort(strings.TrimPrefix(backend.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	for _, nginx := range []bool{false, true} {
		chemin := filepath.Join(t.TempDir(), "direct-access.log")
		ports := ""
		if nginx {
			ports = strconv.Itoa(p) // l'amont est « le nginx local » : rien à écrire
		}
		a := NewAccesDirect(chemin, ports)
		srv := &Server{
			routeLookup: func(host string) (string, int, bool) {
				if host == "lgm.kerma.eu" {
					return h, p, true
				}
				return "", 0, false
			},
			accesDirect: a,
		}
		req := httptest.NewRequest("GET", "http://lgm.kerma.eu/page", nil)
		req.Host = "lgm.kerma.eu"
		req.RemoteAddr = "198.51.100.7:4242"
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		// Hôte non routé : jamais journalisé (421, rien relayé).
		req2 := httptest.NewRequest("GET", "http://inconnu.example/", nil)
		req2.Host = "inconnu.example"
		srv.handler().ServeHTTP(httptest.NewRecorder(), req2)
		a.Fermer()
		b, _ := os.ReadFile(chemin)
		l := string(b)
		if nginx {
			if l != "" {
				t.Fatalf("amont nginx journalisé : %q", l)
			}
			continue
		}
		if strings.Count(l, "\n") != 1 {
			t.Fatalf("une ligne attendue : %q", l)
		}
		m := ligneHote4529.FindStringSubmatch(strings.TrimSuffix(l, "\n"))
		if m == nil || m[1] != "lgm.kerma.eu" || m[2] != "198.51.100.7" || m[5] != "/page" || m[6] != "201" || m[7] != "7" {
			t.Fatalf("ligne inattendue : %q", l)
		}
	}
}
