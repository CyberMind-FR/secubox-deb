// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// DÉCORS PAR NOM D'HÔTE — SAD phase B (#4096, étude docs/security/SBX-ADAPTIVE-DECEPTION-SPEC.md).
//
// Une adresse détournée par le geste `leurre` (leurresip.go) recevait le théâtre générique, quel que soit l'hôte : un
// attaquant qui visait `cloud.exemple` voyait un faux `.env`, pas un Nextcloud. Le décor garde le même nom d'hôte, le
// même certificat, le même parcours réseau, et sert une IMITATION STATIQUE du service visé : page de connexion,
// `status.php`, `robots.txt`, `/api/v1/version`. Toute connexion échoue poliment ; rien d'autre n'existe.
//
// TROIS INVARIANTS :
//  1. jamais le vrai service : le décor ne relaie rien, ne lit rien sur disque, n'exécute rien (constantes compilées) ;
//  2. jamais une donnée réelle : aucun nom, aucune version, aucun contenu tiré de la box ;
//  3. jamais un identifiant gardé : un formulaire posté est compté, ses champs ne sont lus que pour savoir s'ils sont
//     remplis — ni écrits, ni condensés.
//
// Un hôte sans décor déclaré garde le théâtre, comme avant. Le décor est déclaré par hôte dans
// /etc/secubox/waf/decors.json : {"hotes": {"cloud.exemple": "nextcloud", "git.exemple": "gitea"}}. Fichier absent,
// illisible ou décor inconnu : aucun décor, jamais d'erreur.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Décors connus : le nom déclaré dans decors.json → ses pages.
var decorsConnus = map[string]decor{
	"nextcloud": decorNextcloud,
	"gitea":     decorGitea,
}

type pageDecor struct {
	code  int
	type_ string
	corps string
}

type decor struct {
	nom       string
	pages     map[string]pageDecor // chemin exact → page
	connexion string               // chemin du formulaire de connexion (POST)
	accueil   pageDecor            // tout autre chemin GET : la page de connexion, comme le vrai service sans session
	refus     pageDecor            // réponse à un POST de connexion
}

// Décors chargés : hôte → décor, relus au plus toutes les 5 s quand le fichier change.
type Decors struct {
	chemin string
	mu     sync.RWMutex
	hotes  map[string]*decor
	mtime  time.Time
	vu     time.Time
	now    func() time.Time
}

// NewDecors : chemin vide = aucun décor.
func NewDecors(chemin string) *Decors {
	return &Decors{chemin: chemin, hotes: map[string]*decor{}, now: time.Now}
}

func (d *Decors) relire() {
	if d == nil || d.chemin == "" {
		return
	}
	now := d.now()
	d.mu.RLock()
	recent := now.Sub(d.vu) < 5*time.Second
	d.mu.RUnlock()
	if recent {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.vu = now
	st, err := os.Stat(d.chemin)
	if err != nil {
		d.hotes, d.mtime = map[string]*decor{}, time.Time{}
		return
	}
	if st.ModTime().Equal(d.mtime) {
		return
	}
	d.mtime = st.ModTime()
	b, err := os.ReadFile(d.chemin)
	var f struct {
		Hotes map[string]string `json:"hotes"`
	}
	if err != nil || len(b) > 1<<20 || json.Unmarshal(b, &f) != nil {
		d.hotes = map[string]*decor{}
		return
	}
	h := make(map[string]*decor, len(f.Hotes))
	for hote, nom := range f.Hotes {
		if dc, ok := decorsConnus[strings.ToLower(nom)]; ok {
			c := dc
			h[strings.ToLower(strings.TrimSpace(hote))] = &c
		}
	}
	d.hotes = h
}

// Pour : le décor de l'hôte, ou nil. Un map en lecture : le coût d'une requête légitime est nul (la recherche ne se
// fait que pour une adresse déjà détournée).
func (d *Decors) Pour(hote string) *decor {
	if d == nil {
		return nil
	}
	d.relire()
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.hotes[hote]
}

// Sert répond avec le décor ; rend le nom de la page servie pour le journal (« decor:nextcloud:connexion »…).
func (dc *decor) Sert(w http.ResponseWriter, r *http.Request) string {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Referrer-Policy", "no-referrer")
	page, etiquette := dc.accueil, "accueil"
	switch {
	case r.Method == http.MethodPost && r.URL.Path == dc.connexion:
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		_ = r.ParseForm() // lu pour vider la connexion ; aucun champ n'est gardé
		page, etiquette = dc.refus, "connexion"
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		h.Set("Allow", "GET, HEAD, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return dc.nom + ":methode"
	default:
		if p, ok := dc.pages[r.URL.Path]; ok {
			page, etiquette = p, strings.Trim(r.URL.Path, "/")
		}
	}
	h.Set("Content-Type", page.type_)
	w.WriteHeader(page.code)
	if r.Method != http.MethodHead {
		_, _ = fmt.Fprint(w, page.corps)
	}
	return dc.nom + ":" + etiquette
}

const typeHTML = "text/html; charset=utf-8"
const typeJSON = "application/json; charset=utf-8"

// Pages : volontairement génériques (aucune version réelle, aucun nom d'utilisateur, aucune ressource externe).
var decorNextcloud = decor{
	nom:       "nextcloud",
	connexion: "/login",
	pages: map[string]pageDecor{
		"/status.php":                    {200, typeJSON, `{"installed":true,"maintenance":false,"needsDbUpgrade":false,"version":"28.0.0.0","versionstring":"28.0.0","edition":"","productname":"Nextcloud","extendedSupport":false}`},
		"/robots.txt":                    {200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /\n"},
		"/ocs/v2.php/cloud/capabilities": {401, typeJSON, `{"ocs":{"meta":{"status":"failure","statuscode":997,"message":"Current user is not logged in"},"data":[]}}`},
		"/remote.php/dav/":               {401, "application/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><d:error xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns"><s:exception>Sabre\DAV\Exception\NotAuthenticated</s:exception><s:message>No public access to this resource.</s:message></d:error>`},
	},
	accueil: pageDecor{200, typeHTML, pageNextcloud("")},
	refus:   pageDecor{200, typeHTML, pageNextcloud(`<div class="warning">Identifiant ou mot de passe incorrect.</div>`)},
}

func pageNextcloud(message string) string {
	return `<!DOCTYPE html><html lang="fr" data-locale="fr"><head><meta charset="utf-8"><title>Nextcloud</title>` +
		`<meta name="viewport" content="width=device-width, initial-scale=1.0"><style>body{font-family:sans-serif;background:#0082c9;` +
		`color:#fff;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}form{background:rgba(0,0,0,.2);` +
		`padding:24px;border-radius:10px;display:grid;gap:10px;min-width:280px}input{padding:10px;border-radius:6px;border:0}` +
		`.warning{background:#e9322d;padding:8px;border-radius:6px}</style></head><body><form method="post" action="/login">` +
		`<h1>Nextcloud</h1>` + message + `<input name="user" placeholder="Identifiant ou adresse e-mail" autocomplete="username">` +
		`<input name="password" type="password" placeholder="Mot de passe" autocomplete="current-password">` +
		`<input type="submit" value="Se connecter"></form></body></html>`
}

var decorGitea = decor{
	nom:       "gitea",
	connexion: "/user/login",
	pages: map[string]pageDecor{
		"/api/v1/version": {200, typeJSON, `{"version":"1.21.0"}`},
		"/robots.txt":     {200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /\n"},
		"/explore/repos":  {200, typeHTML, pageGitea(`<p>Aucun dépôt public.</p>`)},
	},
	accueil: pageDecor{200, typeHTML, pageGitea("")},
	refus:   pageDecor{200, typeHTML, pageGitea(`<div class="warning">Nom d'utilisateur ou mot de passe incorrect.</div>`)},
}

func pageGitea(message string) string {
	return `<!DOCTYPE html><html lang="fr-FR"><head><meta charset="utf-8"><title>Connexion - Gitea: Git with a cup of tea</title>` +
		`<meta name="viewport" content="width=device-width, initial-scale=1"><style>body{font-family:sans-serif;background:#f5f5f5;` +
		`margin:0}main{max-width:420px;margin:60px auto;background:#fff;padding:24px;border-radius:6px;display:grid;gap:10px}` +
		`input{padding:8px}.warning{background:#fff6f6;color:#9f3a38;padding:8px}</style></head><body><main>` +
		`<h2>Connexion</h2>` + message + `<form method="post" action="/user/login">` +
		`<input name="user_name" placeholder="Nom d'utilisateur ou e-mail"><input name="password" type="password" placeholder="Mot de passe">` +
		`<button>Connexion</button></form></main></body></html>`
}
