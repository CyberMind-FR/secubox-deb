// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package web

import (
	"encoding/json"
	"testing"
)

// #4430 : chaque catalogue embarqué se lit (un JSON illisible donnerait un repli français silencieux).
func TestCataloguesEmbarquesLisibles4430(t *testing.T) {
	for _, l := range languesBBS {
		if l == langueSource {
			continue
		}
		b, err := catalogues.ReadFile("i18n/" + l + ".json")
		if err != nil {
			t.Fatalf("%s absent : %v", l, err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s illisible : %v", l, err)
		}
		if l != "en-GB" && len(m) == 0 {
			t.Fatalf("%s vide", l)
		}
	}
}
