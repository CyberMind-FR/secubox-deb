// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// #4330 : la session du domaine (cookie) vaut le jeton ; écriture seulement depuis la même origine.
func TestCookieSession4330(t *testing.T) {
	s := &Serveur{opt: Options{JWTSecret: "s3cret"}}
	h := s.jwt(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	jet := signerJeton("s3cret", "metanews", time.Minute)
	cas := []struct {
		nom, methode, origine, cookie string
		code                          int
	}{
		{"post même origine", "POST", "https://metanews.gk2.secubox.in", jet, 204},
		{"post sans origine", "POST", "", jet, 401},
		{"post autre origine", "POST", "https://evil.example", jet, 401},
		{"get cookie", "GET", "", jet, 204},
		{"cookie faux", "POST", "https://metanews.gk2.secubox.in", "a.b.c", 401},
	}
	for _, c := range cas {
		r := httptest.NewRequest(c.methode, "https://metanews.gk2.secubox.in/sources", nil)
		if c.origine != "" {
			r.Header.Set("Origin", c.origine)
		}
		r.AddCookie(&http.Cookie{Name: "secubox_session", Value: c.cookie})
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != c.code {
			t.Errorf("%s : %d, attendu %d", c.nom, w.Code, c.code)
		}
	}
}
