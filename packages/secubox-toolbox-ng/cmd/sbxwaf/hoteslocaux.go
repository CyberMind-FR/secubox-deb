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

import "net/http"

// refuserHoteLocal : vrai si host est réservé et que l'adresse du client n'est
// pas privée (RFC 1918, ULA, boucle locale — le maillage 10.10.0.0/24 compris).
// Une adresse vide ou illisible n'est pas privée : refus.
func refuserHoteLocal(h *OnDemand, host, ip string) bool {
	return h.Contains(host) && !privateCIDR(ip)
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
