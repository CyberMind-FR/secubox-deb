// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
package main

import (
	"strings"
	"testing"
)

// #4112 : chaque chemin sondé sur gk2 reçoit le fichier d'un vrai dépôt / d'une vraie appli, cohérent, et chaque faux
// secret porte la marque ENTIÈRE (sinon une marque revenue ne serait pas reconnue).
func TestScenesCheminCoherentesEtMarquees(t *testing.T) {
	jeton := "0123456789abcdef0123456789abcdef" // 32 caractères, comme Filigrane.Marque
	cas := map[string]string{
		"/.git/HEAD":                    "",
		"//.git/config":                 "[remote \"origin\"]",
		"/.git/logs/HEAD":               "clone: from",
		"/app/.git/refs/heads/main":     "",
		"/.git-credentials":             "@github.com",
		"/.github/workflows/deploy.yml": "secrets.DEPLOY_TOKEN",
		"/_ignition/health-check":       `"can_execute_commands":false`,
		"/__clockwork/app":              `"controller"`,
		"/storage/logs/laravel.log":     "production.ERROR",
	}
	marquees := map[string]bool{"/.git/HEAD": true, "//.git/config": true, "/.git/logs/HEAD": true, "/app/.git/refs/heads/main": true,
		"/.git-credentials": true, "/.github/workflows/deploy.yml": true, "/__clockwork/app": true, "/storage/logs/laravel.log": true}
	for chemin, attendu := range cas {
		corps, typ, ok := sceneChemin(classeSonde(chemin), chemin, "x.exemple", jeton)
		if !ok || typ == "" || !strings.Contains(corps, attendu) {
			t.Fatalf("%s : ok=%v %q", chemin, ok, corps)
		}
		if marquees[chemin] && !strings.Contains(corps, jeton) {
			t.Fatalf("%s : la marque entière manque : %q", chemin, corps)
		}
	}
	// cohérence : le commit de refs/heads/main est celui du journal logs/HEAD
	ref, _, _ := sceneChemin(sondeGit, "/.git/refs/heads/main", "x", jeton)
	log, _, _ := sceneChemin(sondeGit, "/.git/logs/HEAD", "x", jeton)
	if !strings.Contains(log, strings.TrimSpace(ref)) || len(strings.TrimSpace(ref)) != 40 {
		t.Fatalf("commit incohérent : %q / %q", ref, log)
	}
	if _, _, ok := sceneChemin(sondeRacine, "/index.php", "x", jeton); ok {
		t.Fatal("un chemin sans scène garde la scène générique")
	}
	if classeSonde("/_ignition/execute-solution") != sondeInfo || classeSonde("/__clockwork/latest") != sondeInfo {
		t.Fatal("Laravel classé en info")
	}
	// hôte échappé, jamais du HTML de l'attaquant
	c, _, _ := sceneChemin(sondeGit, "/.git/config", "<script>", jeton)
	if strings.Contains(c, "<script>") {
		t.Fatal("hôte non échappé")
	}
	// jeton court ou vide : jamais de panique
	for _, j := range []string{"", "ab"} {
		sceneChemin(sondeGit, "/.git/config", "x", j)
	}
}
