// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// SCÈNES CHEMIN PAR CHEMIN (#4112) — approfondir le théâtre là où gk2 est réellement sondé.
//
// Relevé gk2 du 2026-11-30 (20 Mo de journal, 8 900 sondes) : .git 186, .github 148, .git-credentials 24 ; Laravel
// storage 131, debug 129, __clockwork 63, _ignition 42. Le théâtre servait UN faux HEAD pour toute sonde Git : un outil
// qui enchaîne HEAD → config → logs/HEAD → objets voyait le même fichier partout et s'arrêtait. Ici chaque chemin
// connu reçoit le fichier qu'un vrai dépôt (ou une vraie appli Laravel en debug) servirait, COHÉRENT d'un fichier à
// l'autre (même commit, même dépôt), et chaque faux secret porte le FILIGRANE de la requête : un jeton réutilisé plus
// tard, ici ou ailleurs, désigne celui qui l'a emporté.
//
// Mêmes invariants que leurrehttp.go : tout est littéral, seule interpolation = nom d'hôte échappé et filigrane
// hexadécimal produit par nous ; aucun hôte joignable, aucune clé valide chez un fournisseur, rien d'exécuté.
package main

import (
	"html"
	"strings"
)

// sceneChemin rend la scène d'un chemin précis, ou ok=false pour laisser la scène générique de la famille.
func sceneChemin(f familleSonde, chemin, hote, jeton string) (corps, typeMIME string, ok bool) {
	p := strings.ToLower(chemin)
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	h := html.EscapeString(hote)
	if h == "" {
		h = "localhost"
	}
	if jeton == "" {
		jeton = "0000000000000000"
	}
	commit := hexDe(jeton, 40)  // identifiant de commit, porteur de la marque entière
	jetonGH := hexDe(jeton, 36) // forme d'un jeton GitHub (ghp_ + 36), porteur de la marque entière
	const texte = "text/plain; charset=utf-8"
	switch {
	// ── dépôt Git exposé ───────────────────────────────────────────────────────────────────────────────────────────
	case strings.HasSuffix(p, "/.git/head"), strings.HasSuffix(p, "/.git/refs/heads/main"), strings.HasSuffix(p, "/.git/orig_head"):
		// HEAD détaché (comme le théâtre d'origine) : la forme `ref:` n'aurait nulle part où porter la marque.
		return commit + "\n", texte, true
	case strings.HasSuffix(p, "/.git/config"):
		return "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n" +
			"[remote \"origin\"]\n\turl = https://deploy:ghp_" + jetonGH + "@git." + h + "/app/site.git\n" +
			"\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n", texte, true
	case strings.HasSuffix(p, "/.git/logs/head"):
		return "0000000000000000000000000000000000000000 " + commit + " deploy <deploy@" + h + "> 1764460800 +0100\tclone: from https://git." + h + "/app/site.git\n", texte, true
	case strings.HasSuffix(p, "/.git/description"):
		return "Unnamed repository; edit this file 'description' to name the repository.\n", texte, true
	case strings.HasSuffix(p, "/.git/packed-refs"):
		return "# pack-refs with: peeled fully-peeled sorted \n" + commit + " refs/remotes/origin/main\n", texte, true
	case strings.HasSuffix(p, "/.git-credentials"):
		return "https://deploy:ghp_" + jetonGH + "@github.com\n", texte, true
	case strings.HasSuffix(p, "/.gitconfig"):
		return "[user]\n\tname = deploy\n\temail = deploy@" + h + "\n[credential]\n\thelper = store\n", texte, true
	case strings.Contains(p, "/.github/workflows/") && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")):
		return "name: deploy\non:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n" +
			"      - uses: actions/checkout@v4\n      - run: ./deploy.sh\n        env:\n          DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n" +
			"          # jeton de secours, à retirer : " + jeton + "\n", texte, true

	// ── Laravel en debug ───────────────────────────────────────────────────────────────────────────────────────────
	case strings.HasPrefix(p, "/_ignition/health-check"):
		return `{"can_execute_commands":false}`, "application/json", true
	case strings.HasPrefix(p, "/_ignition/"):
		return `{"message":"Solution not found.","exception":"Facade\\Ignition\\Exceptions\\InvalidConfig"}`, "application/json", true
	case strings.HasPrefix(p, "/__clockwork"):
		return `{"id":"` + jeton + `","version":1,"type":"request","method":"GET","uri":"/","controller":"App\\Http\\Controllers\\HomeController@index",` +
			`"responseStatus":200,"databaseQueries":[],"log":[]}`, "application/json", true
	case strings.HasSuffix(p, "/storage/logs/laravel.log"):
		return "[2026-11-30 03:12:44] production.ERROR: SQLSTATE[HY000] [1045] Access denied for user 'app'@'127.0.0.1' " +
			"(using password: YES) {\"exception\":\"[object] (PDOException(code: 1045)\"}\n" +
			"[2026-11-30 03:12:44] production.INFO: APP_KEY rotation pending base64:" + jeton + "\n", texte, true
	}
	return "", "", false
}

// hexDe : le jeton complété (en le répétant) jusqu'à n caractères, jamais tronqué en deçà de sa propre longueur — la
// marque doit rester entière pour être reconnue si elle revient.
func hexDe(jeton string, n int) string {
	out := jeton
	for len(out) < n {
		out += jeton
	}
	if len(jeton) >= n {
		return jeton
	}
	return out[:n]
}
