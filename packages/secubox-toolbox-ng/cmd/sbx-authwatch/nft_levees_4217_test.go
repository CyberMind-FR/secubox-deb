// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// #4217 : un ban levé par l'opérateur ou une adresse en liste blanche n'est plus réaffirmé.
func TestReaffirme_RespecteLeveeEtListeBlanche(t *testing.T) {
	b, faux := banneurTest(t)
	b.mu.Lock()
	b.actifs = map[string]time.Time{"203.0.113.7": time.Now().Add(time.Hour), "203.0.113.8": time.Now().Add(time.Hour), "203.0.113.9": time.Now().Add(time.Hour)}
	b.debuts = map[string]time.Time{"203.0.113.7": time.Now().Add(-time.Minute), "203.0.113.8": time.Now().Add(-time.Minute), "203.0.113.9": time.Now().Add(-time.Minute)}
	b.mu.Unlock()
	j := filepath.Join(t.TempDir(), "bans.jsonl")
	ligne := `{"ip":"203.0.113.7","cat":"levee:waf-unban","sev":"info","at":` + itoa(time.Now().Unix()) + `,"exp":0,"action":"unban"}` + "\n"
	if err := os.WriteFile(j, []byte(ligne), 0o600); err != nil {
		t.Fatal(err)
	}
	b.Levees = func() map[string]time.Time { return LeveesJournal(j) }
	b.Exempte = func(ip string) bool { return ip == "203.0.113.8" }
	if n := b.Reaffirme(context.Background()); n != 1 {
		t.Fatalf("réaffirmés = %d, attendu 1", n)
	}
	tout := strings.Join(faux.liste(), " ")
	if strings.Contains(tout, "203.0.113.7") || strings.Contains(tout, "203.0.113.8") || !strings.Contains(tout, "203.0.113.9") {
		t.Fatalf("éléments posés : %s", tout)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
