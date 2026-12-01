// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Fichiers publics par défaut, traçage des IA, contournement de robots.txt (#4157).
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dossierLivre : les défauts tels que le paquet secubox-waf-ng les installe.
const dossierLivre = "../../../secubox-waf-ng/composants/waf/config/publics"

const ipPubliqueRobots = "203.0.113.7"

func publicsDeTest(t *testing.T, config string) (*Publics, string) {
	t.Helper()
	journal := filepath.Join(t.TempDir(), "threats.log")
	cfg := ""
	if config != "" {
		cfg = filepath.Join(t.TempDir(), "publics.toml")
		if err := os.WriteFile(cfg, []byte(config), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return NouveauPublics([]string{filepath.Join(t.TempDir(), "absent"), dossierLivre}, cfg, NewThreatLog(journal)), journal
}

func lignesPublics(t *testing.T, chemin string) []logEntry {
	t.Helper()
	f, err := os.Open(chemin)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []logEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e logEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// amont : route "site.example" vers un serveur de test, Publics branché sur la route.
func amont(t *testing.T, p *Publics, h http.HandlerFunc) *Routes {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ip, port, _ := splitHostPortStr(srv.Listener.Addr().String())
	r := LoadRoutes(writeRoutes(t, map[string]any{"site.example": []any{ip, mustParsePort(t, port)}}), nil)
	r.publics = p
	return r
}

func servir(r *Routes, methode, chemin, ua string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(methode, "http://site.example"+chemin, nil)
	req.Host = "site.example"
	req.RemoteAddr = ipPubliqueRobots + ":4242"
	req.Header.Set("User-Agent", ua)
	rec := httptest.NewRecorder()
	r.ProxyFor("site.example").ServeHTTP(rec, req)
	return rec
}

func TestPublicsDefautSurAmont404(t *testing.T) {
	p, _ := publicsDeTest(t, "")
	r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	rec := servir(r, http.MethodGet, "/robots.txt", "Mozilla/5.0")
	if rec.Code != 200 {
		t.Fatalf("code %d, attendu 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type %q", ct)
	}
	corps := rec.Body.String()
	for _, attendu := range []string{"pour site.example", "User-agent: GPTBot\n", "User-agent: PetalBot\nDisallow: /\n", "search=yes, ai-input=no, ai-train=no\nDisallow: /api/"} {
		if !strings.Contains(corps, attendu) {
			t.Errorf("robots.txt sans %q :\n%s", attendu, corps)
		}
	}
	for _, interdit := range []string{"{host}", "{robots_ia}", "SPDX", "LICENCE-CMSD"} {
		if strings.Contains(corps, interdit) {
			t.Errorf("robots.txt contient %q", interdit)
		}
	}
	// HEAD : même statut, pas de corps.
	if rec := servir(r, http.MethodHead, "/humans.txt", ""); rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("HEAD humans.txt : %d, %d octets", rec.Code, rec.Body.Len())
	}
	if rec := servir(r, http.MethodGet, "/humans.txt", ""); !strings.Contains(rec.Body.String(), "Nom : site.example") {
		t.Fatalf("humans.txt : %q", rec.Body.String())
	}
}

func TestPublicsAmont200Intact(t *testing.T) {
	p, _ := publicsDeTest(t, "")
	r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "User-agent: *\nDisallow: /prive/\n")
	})
	rec := servir(r, http.MethodGet, "/robots.txt", "Mozilla/5.0")
	if rec.Code != 200 || rec.Body.String() != "User-agent: *\nDisallow: /prive/\n" || rec.Header().Get("X-SecuBox-Public") != "" {
		t.Fatalf("réponse de l'amont altérée : %d %q", rec.Code, rec.Body.String())
	}
}

func TestPublicsPostNonConcerne(t *testing.T) {
	p, _ := publicsDeTest(t, "")
	r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	if rec := servir(r, http.MethodPost, "/robots.txt", ""); rec.Code != 404 {
		t.Fatalf("POST /robots.txt : %d, attendu le 404 de l'amont", rec.Code)
	}
	if rec := servir(r, http.MethodGet, "/autre.txt", ""); rec.Code != 404 {
		t.Fatalf("GET /autre.txt : %d", rec.Code)
	}
}

func TestPublicsSecurityTxtSeulementAvecContact(t *testing.T) {
	sans, _ := publicsDeTest(t, "")
	r := amont(t, sans, func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	if rec := servir(r, http.MethodGet, "/.well-known/security.txt", ""); rec.Code != 404 {
		t.Fatalf("security.txt sans contact : %d, attendu 404", rec.Code)
	}
	avec, _ := publicsDeTest(t, "# x\ncontact = [\"mailto:secu@exemple.fr\", \"https://exemple.fr/secu\"]\nlangues = \"fr\"\n")
	fixe := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	avec.now = func() time.Time { return fixe }
	r = amont(t, avec, func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	rec := servir(r, http.MethodGet, "/.well-known/security.txt", "")
	attendu := "Contact: mailto:secu@exemple.fr\nContact: https://exemple.fr/secu\nExpires: 2027-05-30T00:00:00Z\nPreferred-Languages: fr\nCanonical: https://site.example/.well-known/security.txt\n"
	if rec.Code != 200 || rec.Body.String() != attendu {
		t.Fatalf("security.txt : %d\n%s", rec.Code, rec.Body.String())
	}
}

func requeteDe(chemin, ua string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://site.example"+chemin, nil)
	req.Host = "site.example"
	req.RemoteAddr = ipPubliqueRobots + ":4242"
	req.Header.Set("User-Agent", ua)
	return req
}

func TestPublicsTraceIASansBan(t *testing.T) {
	p, journal := publicsDeTest(t, "")
	ua := "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
	for i := 0; i < 3; i++ {
		p.Observer(requeteDe("/page", ua), ipPubliqueRobots, "")
	}
	l := lignesPublics(t, journal)
	if len(l) != 1 {
		t.Fatalf("%d lignes, attendu 1 (dédoublonnage) : %+v", len(l), l)
	}
	e := l[0]
	if e.Category != "ai_crawler" || e.Action != "ia" || e.Severity != "info" || e.Tool != "claudebot" {
		t.Fatalf("ligne IA : %+v", e)
	}
	if !ligneHorsMenace(&e) {
		t.Fatal("la ligne IA doit être hors menace (ni campagne ni profil)")
	}
	// Un navigateur ordinaire : rien.
	p.Observer(requeteDe("/page", "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0"), "198.51.100.9", "")
	if n := len(lignesPublics(t, journal)); n != 1 {
		t.Fatalf("navigateur journalisé : %d lignes", n)
	}
	// Campagne : la ligne n'entre pas dans le décompte des sondes.
	if profs := construireProfils(strings.NewReader(mustJSON(t, e))); len(profs) != 0 {
		t.Fatalf("ligne IA comptée en profil d'attaquant : %v", profs)
	}
}

func mustJSON(t *testing.T, e logEntry) string {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func TestPublicsContournementUneLigne(t *testing.T) {
	p, journal := publicsDeTest(t, "")
	r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "User-agent: *\nDisallow: /prive/\nAllow: /prive/ouvert\n")
	})
	ua := "Exemple/1.0"
	// Avant lecture de robots.txt : rien.
	p.Observer(requeteDe("/prive/a", ua), ipPubliqueRobots, "")
	if n := len(lignesPublics(t, journal)); n != 0 {
		t.Fatalf("contournement sans lecture : %d lignes", n)
	}
	servir(r, http.MethodGet, "/robots.txt", ua)
	p.Observer(requeteDe("/public", ua), ipPubliqueRobots, "")
	p.Observer(requeteDe("/prive/ouvert", ua), ipPubliqueRobots, "")
	for i := 0; i < 5; i++ {
		p.Observer(requeteDe(fmt.Sprintf("/prive/%d", i), ua), ipPubliqueRobots, "")
	}
	l := lignesPublics(t, journal)
	if len(l) != 1 {
		t.Fatalf("%d lignes, attendu 1 : %+v", len(l), l)
	}
	e := l[0]
	if e.Category != "robots_contournement" || e.Action != "detect" || e.Severity != "low" || e.Path != "/prive/0" {
		t.Fatalf("ligne : %+v", e)
	}
	preuve := strings.Join(e.Traits, " ")
	for _, attendu := range []string{"robots_lu:", "regle:Disallow: /prive/", "agent:*", "source:amont"} {
		if !strings.Contains(preuve, attendu) {
			t.Errorf("preuve sans %q : %v", attendu, e.Traits)
		}
	}
	if !ligneHorsMenace(&e) {
		t.Fatal("contournement : jamais un ban ni une sonde de campagne")
	}
}

func TestPublicsIAApresDisallowDefaut(t *testing.T) {
	p, journal := publicsDeTest(t, "")
	r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	ua := "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"
	servir(r, http.MethodGet, "/robots.txt", ua)
	p.Observer(requeteDe("/article", ua), ipPubliqueRobots, "")
	var cont []logEntry
	for _, e := range lignesPublics(t, journal) {
		if e.Category == "robots_contournement" {
			cont = append(cont, e)
		}
	}
	if len(cont) != 1 || !strings.Contains(strings.Join(cont[0].Traits, " "), "regle:Disallow: /") ||
		!strings.Contains(strings.Join(cont[0].Traits, " "), "source:defaut") {
		t.Fatalf("contournement d'IA : %+v", cont)
	}
}

func TestPublicsAdresseLocaleIgnoree(t *testing.T) {
	p, journal := publicsDeTest(t, "")
	req := requeteDe("/x", "GPTBot")
	p.Observer(req, "192.168.1.10", "")
	if n := len(lignesPublics(t, journal)); n != 0 {
		t.Fatalf("adresse locale journalisée : %d", n)
	}
}

func TestPublicsMemoireBornee(t *testing.T) {
	m := nouvelleMemoirePublics(3)
	now := time.Unix(1000, 0)
	for i := 0; i < 10; i++ {
		m.ecrire(fmt.Sprint(i), i, now.Add(time.Hour))
	}
	if m.taille() != 3 {
		t.Fatalf("taille %d, attendu 3", m.taille())
	}
	if _, ok := m.lire("0", now); ok {
		t.Fatal("la plus ancienne entrée devait être évincée")
	}
	if v, ok := m.lire("9", now); !ok || v.(int) != 9 {
		t.Fatal("la plus récente doit rester")
	}
	if _, ok := m.lire("9", now.Add(2*time.Hour)); ok {
		t.Fatal("entrée expirée rendue")
	}
	// Une vraie mémoire du WAF ne dépasse pas son plafond.
	p, _ := publicsDeTest(t, "")
	for i := 0; i < publicsMemoireMax+50; i++ {
		p.premiereFois(fmt.Sprint("k", i), time.Hour)
	}
	if p.signales.taille() != publicsMemoireMax {
		t.Fatalf("mémoire des signalements : %d", p.signales.taille())
	}
}

func TestRobotsRegles(t *testing.T) {
	txt := "User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nDisallow: /api/\nDisallow: /*.pdf$\nAllow: /api/public\n"
	agent, r := reglesRobotsPour(txt, "Mozilla (compatible; Googlebot/2.1)")
	if agent != "*" {
		t.Fatalf("agent %q", agent)
	}
	cas := map[string]bool{"/": false, "/api/x": true, "/api/public/y": false, "/doc.pdf": true, "/doc.pdf?x": false}
	for chemin, attendu := range cas {
		if _, ok := interditPar(r, chemin); ok != attendu {
			t.Errorf("%s : interdit=%v, attendu %v", chemin, ok, attendu)
		}
	}
	if agent, r := reglesRobotsPour(txt, "GPTBot/1.0"); agent != "gptbot" || len(r) != 1 {
		t.Fatalf("GPTBot : %q %v", agent, r)
	}
}

// La même liste écrit le robots.txt et nomme les robots d'IA de l'anti-robots.
func TestRobotsIASourceUnique(t *testing.T) {
	for _, j := range robotsIA {
		if !strings.Contains(groupeRobotsIA(), "User-agent: "+j+"\n") {
			t.Errorf("%s absent du robots.txt", j)
		}
		if _, ok := robotIA("x " + j + "/1.0"); !ok {
			t.Errorf("%s non tracé", j)
		}
		if _, ok := identifierRobot("Mozilla/5.0 (compatible; " + j + "/1.0)"); !ok {
			t.Errorf("%s inconnu de l'anti-robots", j)
		}
	}
}

// ── #4159 : réglages, exceptions par vhost, relecture à chaud ───────────────

// rendusReference : rendus attendus, partagés avec le test Python de l'API (aperçu).
const rendusReference = "../../../secubox-waf-ng/composants/waf/tests/donnees/publics-rendu"

func TestPublicsConfigStricte(t *testing.T) {
	r, err := lireConfigPublics("ia = \"admettre\" # commentaire\nmoteurs = \"refuser\"\ncontact = \"tel:+33 1 23 45 67 89\"\nlangues = \"fr\"\nhumains = \"a\\nb\"\n\n[vhost.\"a.exemple\"]\nia = \"refuser\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if r.ia != "admettre" || r.moteurs != "refuser" || len(r.contacts) != 1 || r.humains != "a\nb" || r.vhosts["a.exemple"].ia != "refuser" {
		t.Fatalf("lecture : %+v", r)
	}
	if ia, m := r.pour("A.exemple"); ia != "refuser" || m != "refuser" {
		t.Fatalf("exception : %s %s", ia, m)
	}
	if ia, m := r.pour("autre.exemple"); ia != "admettre" || m != "refuser" {
		t.Fatalf("global : %s %s", ia, m)
	}
	for _, mauvais := range []string{
		"ia = \"peut-être\"\n",
		"moteurs = \"oui\"\n",
		"contact = \"mailto:a@b.fr\\nExpires: 2099\"\n", // saut de ligne échappé : pas d'injection de champ
		"contact = \"securite@exemple.fr\"\n",           // sans schéma
		"inconnu = \"x\"\n",
		"[securite]\ncontact = \"mailto:a@b.fr\"\n",
		"[vhost.\"a.exemple\"]\ncontact = \"mailto:a@b.fr\"\n",
		"[vhost.\"A B\"]\nia = \"refuser\"\n",
		"ia = refuser\n",
		"ia = \"refuser\" en trop\n",
		"humains = \"a\\u0007b\"\n",
		"langues = \"fr\\nen\"\n",
		"ia = [\"refuser\"]\n",
	} {
		if _, err := lireConfigPublics(mauvais); err == nil {
			t.Errorf("accepté à tort : %q", mauvais)
		}
	}
}

func TestPublicsGenerationSelonOptions(t *testing.T) {
	cas := []struct {
		cfg        string
		avec, sans []string
	}{
		{"", []string{"User-agent: GPTBot\n", "search=yes, ai-input=no, ai-train=no\nDisallow: /api/"}, []string{"refusés.\nUser-agent: *", "admis (réglage"}},
		{"ia = \"admettre\"\n", []string{"Robots d'IA : admis", "search=yes, ai-input=yes, ai-train=yes\nDisallow: /api/"}, []string{"GPTBot"}},
		{"moteurs = \"refuser\"\n", []string{"User-agent: GPTBot\n", "search=no, ai-input=no, ai-train=no\nDisallow: /\n"}, []string{"Disallow: /api/"}},
		{"ia = \"admettre\"\nmoteurs = \"refuser\"\n", []string{"User-agent: GPTBot\n", "PetalBot\nDisallow: /api/\n", "search=no, ai-input=yes, ai-train=yes\nDisallow: /\n"}, nil},
	}
	for _, c := range cas {
		p, _ := publicsDeTest(t, c.cfg)
		txt, ok := p.contenu("/robots.txt", "site.example")
		if !ok {
			t.Fatalf("%q : pas de robots.txt", c.cfg)
		}
		for _, a := range c.avec {
			if !strings.Contains(txt, a) {
				t.Errorf("%q : sans %q\n%s", c.cfg, a, txt)
			}
		}
		for _, a := range c.sans {
			if strings.Contains(txt, a) {
				t.Errorf("%q : contient %q\n%s", c.cfg, a, txt)
			}
		}
		if strings.Contains(txt, "{") {
			t.Errorf("%q : marqueur non substitué\n%s", c.cfg, txt)
		}
	}
}

func TestPublicsRendusDeReference(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(rendusReference, "publics.toml"))
	if err != nil {
		t.Fatal(err)
	}
	rg, err := lireConfigPublics(string(b))
	if err != nil {
		t.Fatal(err)
	}
	fixe := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range [][2]string{{"robots.txt", "site.exemple"}, {"robots.txt", "ouvert.exemple"}, {"robots.txt", "prive.exemple"},
		{"robots.txt", "cache.exemple"}, {"humans.txt", "site.exemple"}, {"security.txt.modele", "site.exemple"},
		{"tdmrep.json.modele", "site.exemple"}} {
		brut, err := os.ReadFile(filepath.Join(dossierLivre, c[0]))
		if err != nil {
			t.Fatal(err)
		}
		txt, ok := rendrePublic(c[0], retirerEnteteLicence(string(brut)), rg, c[1], fixe)
		if !ok {
			t.Fatalf("%s %s : rien rendu", c[0], c[1])
		}
		ref := filepath.Join(rendusReference, c[1]+"--"+c[0]+".attendu")
		if os.Getenv("SBX_MAJ_RENDUS") == "1" {
			if err := os.WriteFile(ref, []byte(txt), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		att, err := os.ReadFile(ref)
		if err != nil {
			t.Fatal(err)
		}
		if string(att) != txt {
			t.Errorf("%s : rendu différent de la référence\n--- obtenu\n%s\n--- attendu\n%s", ref, txt, att)
		}
	}
}

func TestRobotsIAListeLivreeIdentique(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(dossierLivre, "robots-ia.liste"))
	if err != nil {
		t.Fatal(err)
	}
	var lue []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lue = append(lue, l)
		}
	}
	if strings.Join(lue, ",") != strings.Join(robotsIA, ",") {
		t.Fatalf("robots-ia.liste diffère de robotsIA :\n%v\n%v", lue, robotsIA)
	}
}

func ecrireDate(t *testing.T, chemin, txt string, decalage time.Duration) {
	t.Helper()
	if err := os.WriteFile(chemin, []byte(txt), 0o644); err != nil {
		t.Fatal(err)
	}
	d := time.Now().Add(decalage)
	if err := os.Chtimes(chemin, d, d); err != nil {
		t.Fatal(err)
	}
}

func TestPublicsRelectureAChaud(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "publics.toml")
	surcharge := filepath.Join(dir, "surcharge")
	if err := os.Mkdir(surcharge, 0o755); err != nil {
		t.Fatal(err)
	}
	ecrireDate(t, cfg, "ia = \"refuser\"\n", -time.Hour)
	dossiers := []string{surcharge, dossierLivre}
	p := NouveauPublics(dossiers, cfg, NewThreatLog(filepath.Join(dir, "threats.log")))
	p.surveiller(dossiers, cfg, 0)
	r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	corps := func() string { p.Relire(); return servir(r, http.MethodGet, "/robots.txt", "").Body.String() }
	if !strings.Contains(corps(), "User-agent: GPTBot") {
		t.Fatal("état initial : IA non refusées")
	}
	// Réglage changé : pris sans redémarrage, exception par vhost comprise.
	ecrireDate(t, cfg, "ia = \"admettre\"\n[vhost.\"site.example\"]\nmoteurs = \"refuser\"\n", -30*time.Minute)
	if c := corps(); strings.Contains(c, "Robots d'IA : admis (réglage du propriétaire ; leur passage reste tracé).") ||
		!strings.Contains(c, "ai-train=yes\nDisallow: /\n") || !strings.Contains(c, "hors des chemins d'API.\nUser-agent: GPTBot") {
		t.Fatalf("relecture non appliquée :\n%s", c)
	}
	// Fichier invalide : l'ancien réglage reste servi.
	ecrireDate(t, cfg, "ia = \"n'importe\"\n", -20*time.Minute)
	if c := corps(); !strings.Contains(c, "ai-train=yes\nDisallow: /\n") {
		t.Fatalf("réglage précédent perdu après un fichier invalide :\n%s", c)
	}
	// Surcharge de modèle posée par l'opérateur : prise aussi à chaud.
	ecrireDate(t, filepath.Join(surcharge, "humans.txt"), "Fait main pour {host}\n", 0)
	ecrireDate(t, cfg, "ia = \"refuser\"\n", -10*time.Minute)
	p.Relire()
	if c := servir(r, http.MethodGet, "/humans.txt", "").Body.String(); c != "Fait main pour site.example\n" {
		t.Fatalf("surcharge non relue : %q", c)
	}
}

func TestPublicsIATraceeMemeAdmise(t *testing.T) {
	p, journal := publicsDeTest(t, "ia = \"admettre\"\n")
	p.Observer(requeteDe("/page", "GPTBot/1.2"), ipPubliqueRobots, "")
	if l := lignesPublics(t, journal); len(l) != 1 || l[0].Category != "ai_crawler" {
		t.Fatalf("IA admises : traçage perdu %+v", l)
	}
}

func TestPublicsContentSignalEtTDMRep(t *testing.T) {
	p, _ := publicsDeTest(t, "politique_tdm = \"https://exemple.fr/tdm\"\n[vhost.\"ouvert.example\"]\nia = \"admettre\"\nmoteurs = \"refuser\"\n")
	robots, _ := p.contenu("/robots.txt", "site.example")
	if !strings.Contains(robots, "User-agent: *\nContent-Signal: search=yes, ai-input=no, ai-train=no\nDisallow: /api/") ||
		!strings.Contains(robots, "# Content-Signal : search") {
		t.Fatalf("Content-Signal (IA refusées) :\n%s", robots)
	}
	ouvert, _ := p.contenu("/robots.txt", "ouvert.example")
	if !strings.Contains(ouvert, "Content-Signal: search=no, ai-input=yes, ai-train=yes\nDisallow: /\n") {
		t.Fatalf("Content-Signal (exception) :\n%s", ouvert)
	}
	tdm, ok := p.contenu("/.well-known/tdmrep.json", "site.example")
	var v []map[string]any
	if !ok || json.Unmarshal([]byte(tdm), &v) != nil || len(v) != 1 || v[0]["tdm-reservation"] != float64(1) || v[0]["tdm-policy"] != "https://exemple.fr/tdm" {
		t.Fatalf("tdmrep.json : %q", tdm)
	}
	if _, ok := p.contenu("/.well-known/tdmrep.json", "ouvert.example"); ok {
		t.Fatal("tdmrep.json servi alors que les IA sont admises")
	}
	sans, _ := publicsDeTest(t, "")
	if tdm, _ := sans.contenu("/.well-known/tdmrep.json", "a.example"); strings.Contains(tdm, "tdm-policy") {
		t.Fatalf("tdm-policy inventée : %q", tdm)
	}
	if _, err := lireConfigPublics("politique_tdm = \"http://x.fr\"\n"); err == nil {
		t.Fatal("politique_tdm non https acceptée")
	}
	// Servi sur 404 en JSON ; en-tête sur le HTML seulement, jamais écrasé.
	r := amont(t, p, func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/page":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		case "/deja":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("tdm-reservation", "0")
		case "/data.json":
			w.Header().Set("Content-Type", "application/json")
		default:
			http.NotFound(w, nil)
			return
		}
		_, _ = io.WriteString(w, "x")
	})
	if rec := servir(r, http.MethodGet, "/.well-known/tdmrep.json", ""); rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("tdmrep.json sur 404 : %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if h := servir(r, http.MethodGet, "/page", "").Header().Get("tdm-reservation"); h != "1" {
		t.Fatalf("en-tête HTML : %q", h)
	}
	if h := servir(r, http.MethodGet, "/deja", "").Header().Get("tdm-reservation"); h != "0" {
		t.Fatalf("en-tête de l'amont écrasé : %q", h)
	}
	if h := servir(r, http.MethodGet, "/data.json", "").Header().Get("tdm-reservation"); h != "" {
		t.Fatalf("en-tête hors HTML : %q", h)
	}
	ad, _ := publicsDeTest(t, "ia = \"admettre\"\n")
	r2 := amont(t, ad, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "x")
	})
	if h := servir(r2, http.MethodGet, "/page", "").Header().Get("tdm-reservation"); h != "" {
		t.Fatalf("IA admises : en-tête posé %q", h)
	}
}

// #4163 : application à repli « tout chemin → index.html » : un 200 HTML vaut absent.
func TestPublicsRepliHTMLVautAbsent(t *testing.T) {
	cas := []struct {
		nom, ct, corps string
	}{
		{"content-type html", "text/html; charset=utf-8", "<p>accueil</p>"},
		{"doctype sans content-type html", "text/plain", "\n  <!DOCTYPE html><html><body>accueil</body></html>"},
		{"balise html", "application/octet-stream", "<HTML lang=fr>accueil</HTML>"},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			p, _ := publicsDeTest(t, "")
			r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", c.ct)
				_, _ = io.WriteString(w, c.corps)
			})
			rec := servir(r, http.MethodGet, "/robots.txt", "Mozilla/5.0")
			if rec.Code != 200 || rec.Header().Get("X-SecuBox-Public") != "defaut" ||
				!strings.Contains(rec.Body.String(), "User-agent: GPTBot\n") {
				t.Fatalf("défaut non servi : %d %q", rec.Code, rec.Body.String())
			}
			rec = servir(r, http.MethodGet, "/.well-known/tdmrep.json", "")
			if !strings.Contains(rec.Body.String(), `"tdm-reservation":1`) {
				t.Fatalf("tdmrep.json : %q", rec.Body.String())
			}
		})
	}
}

func TestPublicsAmont410VautAbsent(t *testing.T) {
	p, _ := publicsDeTest(t, "")
	r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGone) })
	if rec := servir(r, http.MethodGet, "/humans.txt", ""); rec.Code != 200 || rec.Header().Get("X-SecuBox-Public") != "defaut" {
		t.Fatalf("410 : %d", rec.Code)
	}
}

// Un vrai fichier de l'amont (texte, JSON, même long) reste intact, sondage compris.
func TestPublicsFichierTexteAmontIntact(t *testing.T) {
	long := "User-agent: *\nDisallow: /prive/\n" + strings.Repeat("# commentaire\n", 200)
	cas := map[string]string{
		"/robots.txt":              long,
		"/.well-known/tdmrep.json": `[{"location":"/*","tdm-reservation":0}]`,
	}
	for chemin, corps := range cas {
		p, _ := publicsDeTest(t, "")
		r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, corps)
		})
		rec := servir(r, http.MethodGet, chemin, "Mozilla/5.0")
		if rec.Code != 200 || rec.Body.String() != corps || rec.Header().Get("X-SecuBox-Public") != "" {
			t.Fatalf("%s altéré : %d %q", chemin, rec.Code, rec.Body.String())
		}
	}
}

// Une page HTML hors fichiers publics n'est jamais touchée.
func TestPublicsHTMLHorsFichiersPublicsIntact(t *testing.T) {
	p, _ := publicsDeTest(t, "")
	r := amont(t, p, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<!DOCTYPE html>accueil")
	})
	if rec := servir(r, http.MethodGet, "/", ""); rec.Body.String() != "<!DOCTYPE html>accueil" {
		t.Fatalf("page altérée : %q", rec.Body.String())
	}
}
