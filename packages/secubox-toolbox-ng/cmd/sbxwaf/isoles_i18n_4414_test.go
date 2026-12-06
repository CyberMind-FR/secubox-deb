// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package main

// #4414 (bêta 3, lot F9a) : page de quarantaine dans la langue du navigateur, sans script ni CSP changée.

import (
	"html"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestIsoleLangueNegociee(t *testing.T) {
	cas := map[string]string{
		"":                                "fr-FR",
		"de-DE,de;q=0.9,en;q=0.8":         "de-DE",
		"en-GB":                           "en-US",
		"es":                              "es-ES",
		"it-IT":                           "it-IT",
		"FR-ca, de":                       "fr-FR",
		"ja,zh;q=0.5":                     "fr-FR",
		"de;q=0, it":                      "it-IT",
		"<script>,de":                     "de-DE",
		strings.Repeat("x,", 5000) + "es": "es-ES",
	}
	for al, veut := range cas {
		if got := langueIsole(al); got != veut {
			t.Errorf("%q : %s, veut %s", al[:min(len(al), 40)], got, veut)
		}
	}
}

func TestIsolePageParLangue(t *testing.T) {
	var csp string
	for l, tx := range isoleTextes {
		rec := httptest.NewRecorder()
		writeIsole(rec, isoleEntree{Nom: "tv", Motif: "c2", Depuis: 1800000000}, l)
		b, h := rec.Body.String(), rec.Header()
		if csp == "" {
			csp = h.Get("Content-Security-Policy")
		}
		if h.Get("Content-Security-Policy") != csp || !strings.HasPrefix(csp, "default-src 'none'; style-src 'sha256-") {
			t.Fatalf("%s : CSP %q", l, h.Get("Content-Security-Policy"))
		}
		if h.Get("Vary") != "Accept-Language" || h.Get("Content-Language") != l {
			t.Fatalf("%s : en-têtes %v", l, h)
		}
		if strings.Contains(strings.ToLower(b), "<script") || strings.Contains(b, "{{") {
			t.Fatalf("%s : script ou marque restante", l)
		}
		if !strings.Contains(b, `<html lang="`+tx.Lang+`">`) || !strings.Contains(html.UnescapeString(b), tx.H1) {
			t.Fatalf("%s : texte attendu absent", l)
		}
		if !strings.Contains(b, "<style>"+isoleStyle+"</style>") {
			t.Fatalf("%s : style changé, l'empreinte CSP ne vaudrait plus", l)
		}
	}
}

// Les textes de sbxwaf sont ceux des variantes de référence de secubox-garde (lot F2, #4376).
func TestIsoleTextesCommeGarde(t *testing.T) {
	garde := filepath.Join("..", "..", "..", "secubox-garde", "www", "garde")
	re := regexp.MustCompile(`(?s)<title>(.*?)</title>.*?<h1>(.*?)</h1>\s*<p>(.*?)</p>\s*<p>(.*?)</p>`)
	for _, l := range []string{"fr-FR", "en-US", "en-GB", "de-DE", "es-ES", "it-IT"} {
		nom := "isole." + l + ".html"
		if l == "fr-FR" {
			nom = "isole.html"
		}
		b, err := os.ReadFile(filepath.Join(garde, nom))
		if err != nil {
			t.Skipf("secubox-garde absent de l'arbre (%v)", err)
		}
		m := re.FindStringSubmatch(string(b))
		if m == nil {
			t.Fatalf("%s : structure inattendue", nom)
		}
		tx := isoleTextes[langueIsole(l)]
		for i, v := range []string{tx.Titre, tx.H1, tx.P1, tx.P2} {
			if html.UnescapeString(m[i+1]) != v {
				t.Errorf("%s : %q != %q", l, m[i+1], v)
			}
		}
	}
}
