// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package web

// Traduction côté serveur des gabarits (#4413).

import (
	"encoding/json"
	"io/fs"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var trFR = func(k, fr string, kv ...any) string { return traduire(nil, k, fr, kv...) }
var langueFR = func() string { return "fr" }

func TestLangueRequete(t *testing.T) {
	cas := map[string]string{
		"":                               "fr-FR",
		"de-DE,de;q=0.9":                 "de-DE",
		"de":                             "de-DE",
		"en-GB,en;q=0.8":                 "en-GB",
		"en":                             "en-US",
		"en-AU":                          "en-US",
		"ja,es;q=0.5":                    "es-ES",
		"fr-FR,fr;q=0.9,en;q=0.8":        "fr-FR",
		"it;q=0.2,de;q=0.7":              "de-DE",
		"zz":                             "fr-FR",
		"de;q=0":                         "fr-FR",
		"<script>,../../etc;q=1":         "fr-FR",
	}
	for h, attendu := range cas {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Language", h)
		if got := langueRequete(r); got != attendu {
			t.Errorf("%q : %s, attendu %s", h, got, attendu)
		}
	}
}

func TestTraduireRepliEtVariables(t *testing.T) {
	cat := map[string]string{"a": "{n} posts"}
	if got := traduire(cat, "a", "{n} messages", "n", 3); got != "3 posts" {
		t.Fatal(got)
	}
	if got := traduire(cat, "absente", "{n} messages", "n", 2); got != "2 messages" {
		t.Fatal(got)
	}
	gb := catalogue("en-GB")
	us := catalogue("en-US")
	for k := range us {
		if _, ok := gb[k]; !ok {
			t.Fatalf("en-GB doit reprendre en-US (clé %s)", k)
		}
	}
	if len(catalogue("fr-FR")) != 0 {
		t.Fatal("pas de catalogue fr-FR : le français est la source")
	}
}

var reTr = regexp.MustCompile(`\{\{tr "([^"]+)" ("(?:[^"\\]|\\.)*")`)
var reVarTr = regexp.MustCompile(`\{(\w+)\}`)

// Chaque clé des gabarits existe dans en-US, de-DE, es-ES, it-IT avec les mêmes variables ; en-GB ⊂ en-US.
func TestCataloguesComplets(t *testing.T) {
	cles := map[string]string{}
	noms, _ := fs.Glob(assets, "templates/*.html")
	for _, n := range noms {
		b, _ := assets.ReadFile(n)
		for _, m := range reTr.FindAllStringSubmatch(string(b), -1) {
			var fr string
			if err := json.Unmarshal([]byte(m[2]), &fr); err != nil {
				t.Fatalf("%s : %v", m[1], err)
			}
			if prec, ok := cles[m[1]]; ok && prec != fr {
				t.Errorf("clé %s : deux textes français différents", m[1])
			}
			cles[m[1]] = fr
		}
	}
	if len(cles) < 300 {
		t.Fatalf("gabarits à peine balisés : %d clés", len(cles))
	}
	vars := func(s string) string {
		v := reVarTr.FindAllString(s, -1)
		return strings.Join(v, ",")
	}
	lire := func(l string) map[string]string {
		m := map[string]string{}
		b, err := catalogues.ReadFile("i18n/" + l + ".json")
		if err != nil || json.Unmarshal(b, &m) != nil {
			t.Fatalf("catalogue %s illisible", l)
		}
		return m
	}
	us := lire("en-US")
	for _, l := range []string{"en-US", "de-DE", "es-ES", "it-IT"} {
		d := lire(l)
		if len(d) != len(us) {
			t.Errorf("%s : %d clés, en-US %d", l, len(d), len(us))
		}
		for k, fr := range cles {
			v, ok := d[k]
			if !ok || strings.TrimSpace(v) == "" {
				t.Errorf("%s : clé absente %s", l, k)
				continue
			}
			if vars(v) != vars(fr) && !memesVars(v, fr) {
				t.Errorf("%s : variables différentes pour %s", l, k)
			}
		}
	}
	for k, v := range lire("en-GB") {
		if _, ok := us[k]; !ok || !memesVars(v, us[k]) {
			t.Errorf("en-GB : clé %s hors en-US ou variables différentes", k)
		}
	}
}

func memesVars(a, b string) bool {
	ens := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, x := range reVarTr.FindAllString(s, -1) {
			m[x] = true
		}
		return m
	}
	x, y := ens(a), ens(b)
	if len(x) != len(y) {
		return false
	}
	for k := range x {
		if !y[k] {
			return false
		}
	}
	return true
}

// La page de connexion sort en allemand pour un navigateur allemand, en français sans préférence ;
// aucune balise script ajoutée, CSP identique dans les deux langues, Vary annoncé.
func TestConnexionTraduiteSansToucherCSP(t *testing.T) {
	srv, _ := banc(t)
	get := func(al string) (string, string, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/login", nil)
		if al != "" {
			r.Header.Set("Accept-Language", al)
		}
		srv.Handler().ServeHTTP(w, r)
		return w.Body.String(), w.Header().Get("Content-Security-Policy"), w.Header().Get("Vary")
	}
	fr, cspFR, _ := get("")
	de, cspDE, vary := get("de-DE,de;q=0.9")
	if cspFR != cspDE {
		t.Fatalf("CSP différente selon la langue :\n%s\n%s", cspFR, cspDE)
	}
	if strings.Count(fr, "<script") != strings.Count(de, "<script") {
		t.Fatal("la traduction ne doit ajouter aucun script")
	}
	if !strings.Contains(vary, "Accept-Language") {
		t.Fatalf("Vary attendu : %q", vary)
	}
	if !strings.Contains(fr, `lang="fr"`) || !strings.Contains(de, `lang="de"`) {
		t.Fatal("attribut lang attendu fr / de")
	}
	if !strings.Contains(fr, "Se connecter") || !strings.Contains(de, "Anmelden") {
		t.Fatal("texte attendu : « Se connecter » en français, « Anmelden » en allemand")
	}
	if strings.Contains(de, "{{") || strings.Contains(de, "{v1}") {
		t.Fatal("variable non remplie dans la page")
	}
}
