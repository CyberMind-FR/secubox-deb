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
	"io"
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
	"wordpress": decorWordpress,
}

type pageDecor struct {
	code  int
	type_ string
	corps string
	loc   string // redirection (302) quand non vide
}

type decor struct {
	nom       string
	pages     map[string]pageDecor // chemin exact → page
	connexion string               // chemin du formulaire de connexion (POST)
	postes    map[string]pageDecor // autres chemins acceptant un POST (xmlrpc.php), réponse fixe
	normalise func(string) string  // chemin ramené à la forme des clés de `pages` (préfixes /blog, /wordpress…)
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
	chemin := r.URL.Path
	if dc.normalise != nil {
		chemin = dc.normalise(chemin)
	}
	if p, ok := dc.postes[chemin]; ok && r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		_, _ = io.Copy(io.Discard, r.Body) // lu pour vider la connexion ; rien n'est gardé
		h.Set("Content-Type", p.type_)
		w.WriteHeader(p.code)
		_, _ = fmt.Fprint(w, p.corps)
		return dc.nom + ":" + strings.Trim(chemin, "/") + ":post"
	}
	switch {
	case r.Method == http.MethodPost && chemin == dc.connexion:
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		_ = r.ParseForm() // lu pour vider la connexion ; aucun champ n'est gardé
		page, etiquette = dc.refus, "connexion"
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		h.Set("Allow", "GET, HEAD, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return dc.nom + ":methode"
	default:
		if p, ok := dc.pages[chemin]; ok {
			page, etiquette = p, strings.Trim(chemin, "/")
		}
	}
	h.Set("Content-Type", page.type_)
	if page.loc != "" {
		h.Set("Location", page.loc)
	}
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
		"/status.php":                    {200, typeJSON, `{"installed":true,"maintenance":false,"needsDbUpgrade":false,"version":"28.0.0.0","versionstring":"28.0.0","edition":"","productname":"Nextcloud","extendedSupport":false}`, ""},
		"/robots.txt":                    {200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /\n", ""},
		"/ocs/v2.php/cloud/capabilities": {401, typeJSON, `{"ocs":{"meta":{"status":"failure","statuscode":997,"message":"Current user is not logged in"},"data":[]}}`, ""},
		"/remote.php/dav/":               {401, "application/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><d:error xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns"><s:exception>Sabre\DAV\Exception\NotAuthenticated</s:exception><s:message>No public access to this resource.</s:message></d:error>`, ""},
	},
	accueil: pageDecor{200, typeHTML, pageNextcloud(""), ""},
	refus:   pageDecor{200, typeHTML, pageNextcloud(`<div class="warning">Identifiant ou mot de passe incorrect.</div>`), ""},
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
		"/api/v1/version": {200, typeJSON, `{"version":"1.21.0"}`, ""},
		"/robots.txt":     {200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /\n", ""},
		"/explore/repos":  {200, typeHTML, pageGitea(`<p>Aucun dépôt public.</p>`), ""},
	},
	accueil: pageDecor{200, typeHTML, pageGitea(""), ""},
	refus:   pageDecor{200, typeHTML, pageGitea(`<div class="warning">Nom d'utilisateur ou mot de passe incorrect.</div>`), ""},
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

// ── WordPress (#4110) ────────────────────────────────────────────────────────────────────────────────────────────────
//
// Le décor le plus sondé sur gk2 (relevé du 2026-11-30, 224 sondes sur 8 Mo de journal) : xmlrpc.php, wp-login.php,
// wp-admin/, wp-json/, wlwmanifest.xml, souvent sous /blog, /wordpress, /web, /wp. Servi à une adresse détournée sur
// N'IMPORTE QUEL hôte sans décor propre, pour ces seuls chemins (cheminWordpress). wp-config.php* et .env restent au
// théâtre, qui y sème des secrets filigranés. Aucune version réelle, aucun utilisateur, aucun contenu.

var prefixesWordpress = []string{"/blog", "/wordpress", "/web", "/wp", "/site", "/cms", "/old", "/new"}

func normaliserWordpress(chemin string) string {
	for strings.Contains(chemin, "//") {
		chemin = strings.ReplaceAll(chemin, "//", "/")
	}
	for _, p := range prefixesWordpress {
		if strings.HasPrefix(chemin, p+"/wp-") || chemin == p+"/xmlrpc.php" {
			return strings.TrimPrefix(chemin, p)
		}
	}
	return chemin
}

// cheminWordpress : chemin que le décor WordPress sert (jamais un fichier de secrets : le théâtre s'en charge).
func cheminWordpress(chemin string) bool {
	c := strings.ToLower(normaliserWordpress(chemin))
	if strings.Contains(c, "wp-config") || strings.Contains(c, ".env") {
		return false
	}
	return c == "/xmlrpc.php" || strings.HasPrefix(c, "/wp-login.php") || strings.HasPrefix(c, "/wp-admin") ||
		strings.HasPrefix(c, "/wp-json") || strings.HasPrefix(c, "/wp-includes/") || strings.HasPrefix(c, "/wp-content/")
}

var decorWordpress = decor{
	nom:       "wordpress",
	connexion: "/wp-login.php",
	normalise: normaliserWordpress,
	postes: map[string]pageDecor{
		"/xmlrpc.php": {200, "text/xml; charset=UTF-8", `<?xml version="1.0" encoding="UTF-8"?><methodResponse><fault><value><struct>` +
			`<member><name>faultCode</name><value><int>403</int></value></member><member><name>faultString</name>` +
			`<value><string>Incorrect username or password.</string></value></member></struct></value></fault></methodResponse>`, ""},
	},
	pages: map[string]pageDecor{
		"/xmlrpc.php":         {405, "text/plain; charset=UTF-8", "XML-RPC server accepts POST requests only.", ""},
		"/wp-admin/":          {302, typeHTML, "", "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1"},
		"/wp-admin":           {302, typeHTML, "", "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1"},
		"/wp-admin/index.php": {302, typeHTML, "", "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1"},
		"/wp-admin/install.php": {200, typeHTML, `<!DOCTYPE html><html lang="fr-FR"><head><meta charset="utf-8"><title>WordPress › Installation</title></head>` +
			`<body><h1>Déjà installé</h1><p>WordPress semble déjà installé. Pour le réinstaller, veuillez d’abord vider la base de données.</p>` +
			`<p><a href="/wp-login.php">Se connecter</a></p></body></html>`, ""},
		"/wp-json/":            {200, typeJSON, `{"name":"Blog","description":"Un site utilisant WordPress","url":"","home":"","gmt_offset":1,"namespaces":["oembed/1.0","wp/v2"],"authentication":[],"routes":{}}`, ""},
		"/wp-json":             {301, typeHTML, "", "/wp-json/"},
		"/wp-json/wp/v2/users": {401, typeJSON, `{"code":"rest_user_cannot_view","message":"Désolé, vous n’avez pas l’autorisation de lister les comptes.","data":{"status":401}}`, ""},
		"/wp-includes/wlwmanifest.xml": {200, "application/xml; charset=UTF-8", `<?xml version="1.0" encoding="utf-8" ?><manifest xmlns="http://schemas.microsoft.com/wlw/manifest/weblog">` +
			`<options><clientType>WordPress</clientType><supportsKeywords>Yes</supportsKeywords><supportsGetTags>Yes</supportsGetTags></options>` +
			`<weblog><serviceName>WordPress</serviceName><imageUrl>images/wlw/wp-icon.png</imageUrl></weblog></manifest>`, ""},
		"/wp-includes/js/jquery/jquery.js": {200, "application/javascript; charset=UTF-8", "/*! jQuery */\n", ""},
		"/robots.txt":                      {200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n", ""},
	},
	accueil: pageDecor{404, typeHTML, `<!DOCTYPE html><html lang="fr-FR"><head><meta charset="utf-8"><title>Page non trouvée – Blog</title></head><body><h1>Oups ! Cette page est introuvable.</h1></body></html>`, ""},
	refus:   pageDecor{200, typeHTML, pageWordpress(`<div id="login_error"><strong>Erreur :</strong> le mot de passe que vous avez saisi pour l’identifiant est incorrect. <a href="/wp-login.php?action=lostpassword">Mot de passe oublié ?</a></div>`), ""},
}

func init() {
	decorWordpress.pages["/wp-login.php"] = pageDecor{200, typeHTML, pageWordpress(""), ""}
}

func pageWordpress(message string) string {
	return `<!DOCTYPE html><html lang="fr-FR"><head><meta charset="UTF-8"><title>Se connecter ‹ Blog — WordPress</title>` +
		`<meta name="robots" content="noindex, nofollow"><style>body{background:#f0f0f1;font-family:-apple-system,sans-serif}` +
		`#login{width:320px;margin:8% auto}form{background:#fff;padding:26px 24px;border:1px solid #c3c4c7;display:grid;gap:12px}` +
		`input{padding:6px 8px}#login_error{border-left:4px solid #d63638;background:#fff;padding:12px;margin-bottom:16px}</style></head>` +
		`<body class="login"><div id="login"><h1>Blog</h1>` + message + `<form name="loginform" id="loginform" action="/wp-login.php" method="post">` +
		`<label for="user_login">Identifiant ou adresse e-mail</label><input type="text" name="log" id="user_login">` +
		`<label for="user_pass">Mot de passe</label><input type="password" name="pwd" id="user_pass">` +
		`<input type="submit" name="wp-submit" value="Se connecter"></form></div></body></html>`
}
