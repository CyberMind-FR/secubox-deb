// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package telnet

import (
	"strings"
	"testing"
)

func TestLignes(t *testing.T) {
	in := "\xff\xfb\x01\xff\xfa\x18\x00xterm\xff\xf0root\r\nab\xff\xffc\r\x00" + strings.Repeat("z", 100) + "\nfin"
	l := NouveauLecteur(strings.NewReader(in), 10)
	want := []string{"root", "ab\xffc", strings.Repeat("z", 10), "fin"}
	for _, w := range want {
		got, err := l.Ligne()
		if got != w {
			t.Fatalf("got %q want %q (%v)", got, w, err)
		}
	}
	if _, err := l.Ligne(); err == nil {
		t.Fatal("fin attendue")
	}
}

// Fuzz basique : aucun octet ne fait paniquer ni dépasser la borne.
func FuzzLigne(f *testing.F) {
	f.Add([]byte("\xff\xfa\xff"))
	f.Add([]byte("root\r\n\xff"))
	f.Fuzz(func(t *testing.T, b []byte) {
		l := NouveauLecteur(strings.NewReader(string(b)), 64)
		for i := 0; i < 1000; i++ {
			s, err := l.Ligne()
			if len(s) > 64 {
				t.Fatalf("borne dépassée")
			}
			if err != nil {
				return
			}
		}
	})
}
