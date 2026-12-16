// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// SecuBox-Deb :: toolbox-ng :: sbxwaf — hôtes réservés au réseau local (#4781)
//
// /etc/secubox/waf/hotes-locaux.json (tableau JSON d'hôtes, écrit par
// `wafctl acces-admin ecrire`) liste les vhosts que seul le réseau local et le
// maillage peuvent joindre. Même format et même relecture à chaud que
// on-demand-vhosts.json : le chargeur OnDemand est réutilisé tel quel.
package main

import (
	"net/http"
	"path"
	"strings"
)

// refuserHoteLocal : vrai si host est réservé et que l'adresse du client n'est
// pas privée (RFC 1918, ULA, boucle locale — le maillage 10.10.0.0/24 compris).
// Une adresse vide ou illisible n'est pas privée : refus.
//
// L'entrée « admin.* » (écrite par `wafctl acces-admin ecrire` en mode local)
// réserve tout hôte commençant par « admin. », y compris ceux ajoutés plus tard
// à la table de routes. Le point final du nom est retiré avant comparaison.
func refuserHoteLocal(h *OnDemand, host, ip string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	reserve := h.Contains(host) || (strings.HasPrefix(host, "admin.") && h.Contains("admin.*"))
	return reserve && !privateCIDR(ip)
}

// defiACME : seul un vrai défi HTTP-01 traverse la réservation — GET ou HEAD,
// chemin propre (aucun « .. », aucun point ou barre encodé), un seul segment de
// jeton après le préfixe. Sinon /.well-known/acme-challenge/../../ ouvrirait l'admin.
func defiACME(r *http.Request) bool {
	const prefixe = "/.well-known/acme-challenge/"
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, prefixe) || path.Clean(p) != p || strings.Contains(p, "..") {
		return false
	}
	brut := strings.ToLower(r.URL.RawPath)
	if strings.Contains(brut, "%2e") || strings.Contains(brut, "%2f") || strings.Contains(brut, "%5c") {
		return false
	}
	jeton := p[len(prefixe):]
	return jeton != "" && !strings.ContainsAny(jeton, "/\\")
}

const pageReserveLocal = `<!doctype html><html lang="fr"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width,initial-scale=1"><title>Accès réservé</title>` +
	`<style>body{font-family:system-ui,sans-serif;background:#0b1020;color:#e6e9f2;display:grid;place-items:center;min-height:100vh;margin:0}` +
	`main{max-width:32rem;padding:2rem;text-align:center}h1{font-size:1.4rem}p{color:#a9b1c7}</style></head>` +
	`<body><main><h1>Administration réservée au réseau local</h1>` +
	`<p>Cette page n'est accessible que depuis le réseau local de la box ou par le maillage SecuBox.</p></main></body></html>`

func servirReserveLocal(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(pageReserveLocal))
}
