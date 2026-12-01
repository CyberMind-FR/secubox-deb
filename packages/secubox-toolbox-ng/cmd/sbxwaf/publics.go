// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// SecuBox-Deb :: toolbox-ng :: sbxwaf — fichiers publics par défaut, traçage des
// robots d'IA et repérage des robots qui passent outre robots.txt (#4157).
//
// TROIS GESTES, TOUS SANS BAN.
//
//  1. Fichiers publics par défaut. Pour GET|HEAD /robots.txt, /humans.txt et
//     /.well-known/security.txt, le WAF sert un défaut SEULEMENT si l'amont
//     répond 404 : un fichier servi par le site reste prioritaire. Défauts dans
//     /usr/share/secubox/waf/publics/, surcharge dans /etc/secubox/waf/publics/.
//     security.txt n'est servi que si un contact est configuré (publics.toml) :
//     aucun contact inventé.
//  2. Traçage des IA : un User-Agent de la liste robotsIA donne une ligne
//     `ai_crawler` / `ia` / info, dédupliquée par adresse, robot et hôte sur une
//     heure. Dimension vie privée : jamais un ban, jamais une mesure de menace,
//     jamais émise vers sbx-actord.
//  3. Contournement (observation, règle des protections neuves) : une adresse
//     (+UA) qui a LU robots.txt sur un hôte puis demande un chemin que ce fichier
//     lui interdit donne UNE ligne `robots_contournement` / `detect` / low par
//     adresse et règle sur 24 h, avec la preuve (date de lecture, règle, source).
//     Pas de ban tant que le propriétaire ne l'a pas validé sur gk2.
//
// Mémoire bornée en RAM (LRU + TTL) : rien sur disque, rien de persistant.
package main

import (
	"bufio"
	"bytes"
	"container/list"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// robotsIA — LA source unique des robots d'IA (entraînement, collecte,
// assistants) : elle écrit le groupe « Disallow: / » du robots.txt par défaut
// ({robots_ia}), nomme les moissonneurs d'IA de l'anti-robots (#1216) et sert au
// traçage par User-Agent. Jetons tels que les éditeurs les documentent ; la
// comparaison à l'UA est insensible à la casse.
var robotsIA = []string{
	"GPTBot", "ChatGPT-User", "OAI-SearchBot",
	"ClaudeBot", "Claude-Web", "anthropic-ai",
	"CCBot", "Google-Extended", "Applebot-Extended",
	"PerplexityBot", "Perplexity-User", "Bytespider", "Amazonbot",
	"Meta-ExternalAgent", "meta-externalfetcher", "FacebookBot",
	"cohere-ai", "Diffbot", "ImagesiftBot", "Omgilibot",
	"TrainingDataFoundationBot", "YouBot", "AI2Bot", "DuckAssistBot",
	"MistralAI-User", "Timpibot", "PetalBot",
}

// robotsIAMinuscules — mêmes jetons, en minuscules, calculés une fois.
var robotsIAMinuscules = func() []string {
	out := make([]string, len(robotsIA))
	for i, j := range robotsIA {
		out[i] = strings.ToLower(j)
	}
	return out
}()

// robotIA rend le jeton (minuscule) du robot d'IA annoncé par l'UA, s'il en est un.
func robotIA(ua string) (string, bool) {
	if ua == "" {
		return "", false
	}
	l := strings.ToLower(ua)
	for _, j := range robotsIAMinuscules {
		if strings.Contains(l, j) {
			return j, true
		}
	}
	return "", false
}

// robotsIASignatures projette robotsIA sur les signatures de l'anti-robots.
func robotsIASignatures() []robotSig {
	out := make([]robotSig, 0, len(robotsIA))
	for _, j := range robotsIAMinuscules {
		out = append(out, robotSig{j, reI(regexp.QuoteMeta(j))})
	}
	return out
}

// groupeRobotsIA écrit le groupe du robots.txt par défaut : une ligne User-agent
// par robot, puis « Disallow: / » (un groupe à plusieurs agents, RFC 9309 § 2.2).
func groupeRobotsIA() string {
	var b strings.Builder
	for _, j := range robotsIA {
		b.WriteString("User-agent: " + j + "\n")
	}
	b.WriteString("Disallow: /")
	return b.String()
}

const (
	publicsTTLLecture   = 24 * time.Hour
	publicsTTLIA        = time.Hour
	publicsMemoireMax   = 8192      // entrées par mémoire (lectures, signalements)
	publicsReglesMax    = 256       // règles gardées par lecture (groupe applicable seul)
	publicsRobotsMax    = 512 << 10 // octets lus d'un robots.txt de l'amont
	publicsExpiresDelai = 180 * 24 * time.Hour
)

// fichiersPublics : chemin demandé → nom du fichier dans les dossiers publics.
var fichiersPublics = map[string]string{
	"/robots.txt":               "robots.txt",
	"/humans.txt":               "humans.txt",
	"/.well-known/security.txt": "security.txt.modele",
}

// ── Mémoire bornée (LRU + TTL) ─────────────────────────────────────────────

type memoireEntree struct {
	cle string
	val any
	exp time.Time
}

type memoireBornee struct {
	max   int
	ordre *list.List
	index map[string]*list.Element
}

func nouvelleMemoirePublics(max int) *memoireBornee {
	return &memoireBornee{max: max, ordre: list.New(), index: map[string]*list.Element{}}
}

func (m *memoireBornee) lire(cle string, now time.Time) (any, bool) {
	el, ok := m.index[cle]
	if !ok {
		return nil, false
	}
	e := el.Value.(*memoireEntree)
	if !now.Before(e.exp) {
		m.ordre.Remove(el)
		delete(m.index, cle)
		return nil, false
	}
	m.ordre.MoveToFront(el)
	return e.val, true
}

func (m *memoireBornee) ecrire(cle string, val any, exp time.Time) {
	if el, ok := m.index[cle]; ok {
		el.Value = &memoireEntree{cle, val, exp}
		m.ordre.MoveToFront(el)
		return
	}
	m.index[cle] = m.ordre.PushFront(&memoireEntree{cle, val, exp})
	for m.ordre.Len() > m.max {
		der := m.ordre.Back()
		m.ordre.Remove(der)
		delete(m.index, der.Value.(*memoireEntree).cle)
	}
}

func (m *memoireBornee) taille() int { return m.ordre.Len() }

// ── robots.txt : analyse minimale (User-agent, Allow, Disallow) ─────────────

type regleRobots struct {
	permet bool
	motif  string
	re     *regexp.Regexp
}

func (r regleRobots) String() string {
	if r.permet {
		return "Allow: " + r.motif
	}
	return "Disallow: " + r.motif
}

// reglesRobotsPour rend le groupe qui s'applique à l'UA (RFC 9309 : le jeton le plus
// long contenu dans l'UA, sinon « * »), et le nom de ce groupe. Les groupes de
// même agent sont réunis. Bornée à publicsReglesMax règles.
func reglesRobotsPour(txt, ua string) (string, []regleRobots) {
	l := strings.ToLower(ua)
	type groupe struct {
		agents []string
		regles []regleRobots
	}
	var groupes []*groupe
	var cour *groupe
	dansAgents := false
	sc := bufio.NewScanner(strings.NewReader(txt))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		ligne := sc.Text()
		if i := strings.IndexByte(ligne, '#'); i >= 0 {
			ligne = ligne[:i]
		}
		cle, val, ok := strings.Cut(ligne, ":")
		if !ok {
			continue
		}
		cle = strings.ToLower(strings.TrimSpace(cle))
		val = strings.TrimSpace(val)
		switch cle {
		case "user-agent":
			if !dansAgents || cour == nil {
				cour = &groupe{}
				groupes = append(groupes, cour)
			}
			dansAgents = true
			cour.agents = append(cour.agents, strings.ToLower(val))
		case "allow", "disallow":
			dansAgents = false
			if cour == nil || val == "" {
				continue
			}
			cour.regles = append(cour.regles, regleRobots{permet: cle == "allow", motif: val})
		default:
			dansAgents = false
		}
	}
	meilleur := ""
	for _, g := range groupes {
		for _, a := range g.agents {
			if a != "*" && a != "" && strings.Contains(l, a) && len(a) > len(meilleur) {
				meilleur = a
			}
		}
	}
	if meilleur == "" {
		meilleur = "*"
	}
	var out []regleRobots
	for _, g := range groupes {
		for _, a := range g.agents {
			if a == meilleur {
				for _, r := range g.regles {
					if len(out) >= publicsReglesMax {
						break
					}
					if re, err := regexp.Compile("^" + strings.ReplaceAll(strings.ReplaceAll(regexp.QuoteMeta(r.motif), `\*`, ".*"), `\$`, "$")); err == nil {
						r.re = re
						out = append(out, r)
					}
				}
				break
			}
		}
	}
	return meilleur, out
}

// interditPar rend la règle Disallow qui s'applique au chemin (correspondance la
// plus longue ; à égalité Allow l'emporte, RFC 9309 § 2.2.2).
func interditPar(regles []regleRobots, chemin string) (regleRobots, bool) {
	var gagnante regleRobots
	trouve := false
	for _, r := range regles {
		if !r.re.MatchString(chemin) {
			continue
		}
		if !trouve || len(r.motif) > len(gagnante.motif) || (len(r.motif) == len(gagnante.motif) && r.permet) {
			gagnante, trouve = r, true
		}
	}
	if !trouve || gagnante.permet {
		return regleRobots{}, false
	}
	return gagnante, true
}

// ── Publics ─────────────────────────────────────────────────────────────────

type lectureRobots struct {
	at     time.Time
	agent  string
	source string // "amont" ou "defaut"
	regles []regleRobots
}

// Publics porte les fichiers par défaut (chargés au démarrage), la config du
// security.txt et les deux mémoires bornées. Récepteur nil-safe.
type Publics struct {
	fichiers map[string]string // nom → contenu brut, en-tête de licence retiré
	contacts []string
	langues  string
	journal  *ThreatLog
	now      func() time.Time

	mu       sync.Mutex
	lectures *memoireBornee // ip|ua|hôte → *lectureRobots
	signales *memoireBornee // clé de dédoublonnage → struct{}
}

// NouveauPublics charge les fichiers des dossiers (le premier qui a le fichier
// gagne : surcharge opérateur d'abord) et la config TOML du security.txt.
func NouveauPublics(dossiers []string, config string, journal *ThreatLog) *Publics {
	p := &Publics{fichiers: map[string]string{}, langues: "fr, en", journal: journal, now: time.Now,
		lectures: nouvelleMemoirePublics(publicsMemoireMax), signales: nouvelleMemoirePublics(publicsMemoireMax)}
	for _, nom := range fichiersPublics {
		for _, d := range dossiers {
			if d == "" {
				continue
			}
			if b, err := os.ReadFile(filepath.Join(d, nom)); err == nil {
				p.fichiers[nom] = retirerEnteteLicence(string(b))
				break
			}
		}
	}
	if config != "" {
		if b, err := os.ReadFile(config); err == nil {
			p.contacts, p.langues = lireConfigPublics(string(b), p.langues)
		} else if !os.IsNotExist(err) {
			log.Printf("sbxwaf/publics: %s illisible : %v", config, err)
		}
	}
	return p
}

// retirerEnteteLicence ôte le bloc SPDX de tête des fichiers livrés : il n'a rien
// à faire dans ce qu'on sert au public. Le reste (commentaires compris) est servi.
func retirerEnteteLicence(s string) string {
	if !strings.HasPrefix(s, "# SPDX-License-Identifier:") {
		return s
	}
	for strings.HasPrefix(s, "#") {
		ligne, reste, _ := strings.Cut(s, "\n")
		s = reste
		if strings.Contains(ligne, "LICENCE-CMSD-1.0.md") {
			break
		}
	}
	return s
}

// lireConfigPublics lit `contact = "…"` ou `contact = ["…", "…"]` et
// `langues = "…"` (sous-ensemble de TOML, sections ignorées). Une valeur de
// contact contenant un retour à la ligne est refusée (pas d'injection de champ).
func lireConfigPublics(txt, languesDefaut string) (contacts []string, langues string) {
	langues = languesDefaut
	chaine := regexp.MustCompile(`"([^"\r\n]*)"`)
	for _, ligne := range strings.Split(txt, "\n") {
		ligne = strings.TrimSpace(ligne)
		if ligne == "" || strings.HasPrefix(ligne, "#") || strings.HasPrefix(ligne, "[") {
			continue
		}
		cle, val, ok := strings.Cut(ligne, "=")
		if !ok {
			continue
		}
		vals := chaine.FindAllStringSubmatch(val, -1)
		switch strings.TrimSpace(cle) {
		case "contact":
			for _, v := range vals {
				if c := strings.TrimSpace(v[1]); c != "" {
					contacts = append(contacts, c)
				}
			}
		case "langues":
			if len(vals) > 0 && strings.TrimSpace(vals[0][1]) != "" {
				langues = strings.TrimSpace(vals[0][1])
			}
		}
	}
	return contacts, langues
}

// contenu rend le fichier à servir pour un chemin public, hôte substitué.
func (p *Publics) contenu(chemin, host string) (string, bool) {
	nom, ok := fichiersPublics[chemin]
	if !ok {
		return "", false
	}
	brut, ok := p.fichiers[nom]
	if !ok {
		return "", false
	}
	r := []string{"{host}", host}
	switch nom {
	case "robots.txt":
		r = append(r, "{robots_ia}", groupeRobotsIA())
	case "security.txt.modele":
		if len(p.contacts) == 0 {
			return "", false // aucun contact configuré : rien d'inventé, pas de security.txt
		}
		lignes := make([]string, len(p.contacts))
		for i, c := range p.contacts {
			lignes[i] = "Contact: " + c
		}
		r = append(r, "{contacts}", strings.Join(lignes, "\n"),
			"{expires}", p.now().UTC().Add(publicsExpiresDelai).Format(time.RFC3339),
			"{langues}", p.langues)
	}
	return strings.NewReplacer(r...).Replace(brut), true
}

type corpsRelu struct {
	io.Reader
	io.Closer
}

// Remplacer est appelé dans ModifyResponse. Il remplace un 404 de l'amont sur un
// chemin public par le défaut, et mémorise la lecture de robots.txt (celui de
// l'amont ou le défaut). Rend vrai si la réponse est désormais un défaut.
func (p *Publics) Remplacer(resp *http.Response) bool {
	if p == nil || resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return false
	}
	req := resp.Request
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	chemin := req.URL.Path
	if _, ok := fichiersPublics[chemin]; !ok {
		return false
	}
	host := hoteNu(req.Host)
	if resp.StatusCode == http.StatusNotFound {
		txt, ok := p.contenu(chemin, host)
		if !ok {
			return false
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		h := http.Header{}
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Length", strconv.Itoa(len(txt)))
		h.Set("Cache-Control", "public, max-age=3600")
		h.Set("X-SecuBox-WAF", "inspected")
		h.Set("X-SecuBox-Public", "defaut")
		resp.Header = h
		resp.StatusCode, resp.Status = http.StatusOK, "200 OK"
		resp.ContentLength = int64(len(txt))
		resp.TransferEncoding = nil
		if req.Method == http.MethodHead {
			resp.Body = http.NoBody
		} else {
			resp.Body = io.NopCloser(strings.NewReader(txt))
		}
		if chemin == "/robots.txt" && req.Method == http.MethodGet {
			p.memoriserLecture(req, host, txt, "defaut")
		}
		return true
	}
	// robots.txt du site : on le lit (borné) pour connaître ses règles, et on
	// rend le corps intact. Un corps compressé n'est pas analysé.
	if chemin == "/robots.txt" && req.Method == http.MethodGet && resp.StatusCode == http.StatusOK &&
		resp.Body != nil && resp.Header.Get("Content-Encoding") == "" {
		lu, _ := io.ReadAll(io.LimitReader(resp.Body, publicsRobotsMax))
		resp.Body = corpsRelu{io.MultiReader(bytes.NewReader(lu), resp.Body), resp.Body}
		p.memoriserLecture(req, host, string(lu), "amont")
	}
	return false
}

func (p *Publics) memoriserLecture(req *http.Request, host, txt, source string) {
	ip := clientIP(req)
	if privateCIDR(ip) {
		return
	}
	ua := req.Header.Get("User-Agent")
	agent, regles := reglesRobotsPour(txt, ua)
	now := p.now()
	p.mu.Lock()
	p.lectures.ecrire(ip+"|"+ua+"|"+host, &lectureRobots{at: now, agent: agent, source: source, regles: regles}, now.Add(publicsTTLLecture))
	p.mu.Unlock()
}

// premiereFois rend vrai la première fois qu'une clé est vue sur la durée ttl.
func (p *Publics) premiereFois(cle string, ttl time.Duration) bool {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, vu := p.signales.lire(cle, now); vu {
		return false
	}
	p.signales.ecrire(cle, struct{}{}, now.Add(ttl))
	return true
}

// Observer est appelé sur le chemin requête, pour un client hors réseau local.
// Il n'interrompt jamais la requête : il écrit au plus deux lignes au journal.
func (p *Publics) Observer(r *http.Request, ip, ja4 string) {
	if p == nil || p.journal == nil || privateCIDR(ip) {
		return
	}
	ua := r.Header.Get("User-Agent")
	host := hoteNu(r.Host)
	chemin := r.URL.RequestURI()
	if nom, ok := robotIA(ua); ok && p.premiereFois("ia|"+ip+"|"+nom+"|"+host, publicsTTLIA) {
		p.journal.Record(ThreatRecord{ClientIP: ip, Host: r.Host, Method: r.Method, Path: chemin,
			Category: "ai_crawler", Severity: "info", RuleID: "ai-crawler", Action: "ia",
			UA: ua, Tool: nom, JA4: ja4, HorsActeur: true})
	}
	if _, public := fichiersPublics[r.URL.Path]; public {
		return
	}
	p.mu.Lock()
	v, ok := p.lectures.lire(ip+"|"+ua+"|"+host, p.now())
	p.mu.Unlock()
	if !ok {
		return
	}
	lec := v.(*lectureRobots)
	regle, interdit := interditPar(lec.regles, chemin)
	if !interdit || !p.premiereFois("c|"+ip+"|"+host+"|"+lec.agent+"|"+regle.motif, publicsTTLLecture) {
		return
	}
	p.journal.Record(ThreatRecord{ClientIP: ip, Host: r.Host, Method: r.Method, Path: chemin,
		Category: "robots_contournement", Severity: "low", RuleID: "robots-txt", Action: "detect",
		UA: ua, JA4: ja4, HorsActeur: true,
		Traits: []string{"robots_lu:" + lec.at.UTC().Format(time.RFC3339), "regle:" + regle.String(),
			"agent:" + lec.agent, "source:" + lec.source}})
}

// ligneHorsMenace : ligne du journal qui n'est pas un signal d'attaque (robots
// refusés pour la charge #1216, traçage des IA et contournements #4157). Les
// lecteurs du journal qui comptent des sondes (campagnes, profils) l'écartent.
func ligneHorsMenace(e *logEntry) bool {
	switch {
	case e.Action == "robot" || e.Action == "ia":
		return true
	case e.Category == "robots" || e.Category == "ai_crawler" || e.Category == "robots_contournement":
		return true
	}
	return false
}

// construitPublics lit les drapeaux : dossiers vides = fonction désactivée (nil).
func construitPublics(dossiers, config string, journal *ThreatLog) *Publics {
	ds := cheminsCatalogues(dossiers)
	if len(ds) == 0 {
		return nil
	}
	p := NouveauPublics(ds, config, journal)
	log.Printf("sbxwaf/publics: %d fichier(s) par défaut, %d contact(s) security.txt", len(p.fichiers), len(p.contacts))
	return p
}
