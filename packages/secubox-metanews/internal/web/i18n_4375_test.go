// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// #4375 (bêta 3, lot F5) — les pages embarquées chargent /shared/i18n.js et le catalogue "static" ; les catalogues
// sont dans le binaire et servis par le démon en /static/i18n/<langue>.json (route GET /static/ déjà existante).
func TestI18nCataloguesEmbarquesEtServis(t *testing.T) {
	for _, page := range []string{"static/index.html", "static/micro.html"} {
		b, err := assets.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, `<script src="/static/i18n.js"></script>`) || !strings.Contains(s, `charger("static", window.sbxI18n.detecter())`) {
			t.Fatalf("%s ne charge pas i18n.js / le catalogue static avec la langue détectée (aucun appel au profil, #4411)", page)
		}
	}
	srv := &Serveur{mux: http.NewServeMux()}
	srv.mux.Handle("GET /static/", http.FileServer(http.FS(assets)))
	var ref map[string]string
	for _, lg := range []string{"en-US", "de-DE", "es-ES", "it-IT", "en-GB"} {
		rec := httptest.NewRecorder()
		srv.mux.ServeHTTP(rec, httptest.NewRequest("GET", "/static/i18n/"+lg+".json", nil))
		if rec.Code != 200 {
			t.Fatalf("%s : code %d", lg, rec.Code)
		}
		var d map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatalf("%s : %v", lg, err)
		}
		if lg == "en-US" {
			ref = d
			continue
		}
		if lg == "en-GB" { // surcharge partielle
			for k := range d {
				if _, ok := ref[k]; !ok {
					t.Fatalf("en-GB : clé inconnue de en-US %q", k)
				}
			}
			continue
		}
		if len(d) != len(ref) {
			t.Fatalf("%s : %d clés, en-US %d", lg, len(d), len(ref))
		}
	}
}
