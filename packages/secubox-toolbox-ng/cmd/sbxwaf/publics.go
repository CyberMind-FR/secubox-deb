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
//     répond 404 : un fichier servi par le site reste prioritaire. #4163 : 410,
//     ou un 200 HTML (application à repli « tout chemin → index.html »), valent
//     aussi « absent » ; un vrai fichier texte de l'amont reste intact. Défauts dans
//     /usr/share/secubox/waf/publics/, surcharge dans /etc/secubox/waf/publics/.
//     security.txt n'est servi que si un contact est configuré (publics.toml) :
//     aucun contact inventé. #4159 : publics.toml règle aussi les robots d'IA
//     (refuser|admettre), les moteurs (admettre|refuser), le texte de humans.txt
//     et des exceptions par vhost ; modèles et réglages sont relus À CHAUD (date
//     de modification, au plus toutes les 2 s), un fichier invalide ne remplace
//     rien. Le traçage des IA (2) reste actif même quand elles sont admises.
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
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/reload"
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
	// publicsRelectureDelai : au plus un stat des fichiers publics par période (#4159).
	publicsRelectureDelai = 2 * time.Second
)

// fichiersPublics : chemin demandé → nom du fichier dans les dossiers publics.
var fichiersPublics = map[string]string{
	"/robots.txt":               "robots.txt",
	"/humans.txt":               "humans.txt",
	"/.well-known/security.txt": "security.txt.modele",
	"/.well-known/tdmrep.json":  "tdmrep.json.modele", // #4159 : TDMRep (W3C CG), réserve de fouille (art. 4 dir. UE 2019/790)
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

// reglageVhost : exception d'un site (vide = valeur globale).
type reglageVhost struct {
	ia, moteurs string
}

// reglagesPublics : ce que publics.toml dit (#4159). Les valeurs absentes gardent
// les défauts : IA refusées, moteurs admis, pas de contact, langues « fr, en ».
type reglagesPublics struct {
	ia, moteurs  string // "refuser" | "admettre"
	contacts     []string
	langues      string
	humains      string
	politiqueTDM string // URL https de la politique TDM (tdm-policy) ; vide = champ absent
	vhosts       map[string]reglageVhost
}

func reglagesParDefaut() reglagesPublics {
	return reglagesPublics{ia: "refuser", moteurs: "admettre", langues: "fr, en", vhosts: map[string]reglageVhost{}}
}

// pour rend les choix (ia, moteurs) qui s'appliquent à un hôte (exception exacte, sinon global).
func (r reglagesPublics) pour(host string) (ia, moteurs string) {
	ia, moteurs = r.ia, r.moteurs
	if e, ok := r.vhosts[strings.ToLower(host)]; ok {
		if e.ia != "" {
			ia = e.ia
		}
		if e.moteurs != "" {
			moteurs = e.moteurs
		}
	}
	return ia, moteurs
}

// etatPublics : modèles et réglages, remplacés d'un bloc à la relecture (pointeur atomique).
type etatPublics struct {
	fichiers map[string]string // nom → contenu brut, en-tête de licence retiré
	reglages reglagesPublics
}

// Publics porte les modèles et les réglages (relus à chaud, #4159) et les deux
// mémoires bornées. Récepteur nil-safe.
type Publics struct {
	etat    atomic.Pointer[etatPublics]
	journal *ThreatLog
	now     func() time.Time
	watch   *reload.Watcher

	mu       sync.Mutex
	lectures *memoireBornee // ip|ua|hôte → *lectureRobots
	signales *memoireBornee // clé de dédoublonnage → struct{}
}

// chargerEtatPublics lit les modèles (le premier dossier qui a le fichier gagne :
// surcharge opérateur d'abord) et publics.toml. Un publics.toml présent mais
// invalide est une erreur : l'appelant garde alors l'état précédent.
func chargerEtatPublics(dossiers []string, config string) (*etatPublics, error) {
	e := &etatPublics{fichiers: map[string]string{}, reglages: reglagesParDefaut()}
	for _, nom := range fichiersPublics {
		for _, d := range dossiers {
			if d == "" {
				continue
			}
			if b, err := os.ReadFile(filepath.Join(d, nom)); err == nil {
				e.fichiers[nom] = retirerEnteteLicence(string(b))
				break
			}
		}
	}
	if config == "" {
		return e, nil
	}
	b, err := os.ReadFile(config)
	if os.IsNotExist(err) {
		return e, nil
	}
	if err != nil {
		return e, fmt.Errorf("%s illisible : %w", config, err)
	}
	r, err := lireConfigPublics(string(b))
	if err != nil {
		return e, fmt.Errorf("%s invalide : %w", config, err)
	}
	e.reglages = r
	return e, nil
}

// NouveauPublics charge modèles et réglages. Un publics.toml invalide au démarrage
// donne les défauts (journalisé) ; à la relecture, l'état précédent est gardé.
func NouveauPublics(dossiers []string, config string, journal *ThreatLog) *Publics {
	p := &Publics{journal: journal, now: time.Now,
		lectures: nouvelleMemoirePublics(publicsMemoireMax), signales: nouvelleMemoirePublics(publicsMemoireMax)}
	e, err := chargerEtatPublics(dossiers, config)
	if err != nil {
		log.Printf("sbxwaf/publics: %v ; réglages par défaut", err)
	}
	p.etat.Store(e)
	return p
}

// surveiller pose la relecture à chaud (#4159, même mécanisme que vhost_profiles.json
// #3741) : publics.toml et chaque modèle de chaque dossier, par date de modification.
// Un fichier invalide ne remplace rien : l'ancien réglage reste servi.
func (p *Publics) surveiller(dossiers []string, config string, throttle time.Duration) {
	charger := func(string) any {
		e, err := chargerEtatPublics(dossiers, config)
		if err != nil {
			log.Printf("sbxwaf/publics: relecture refusée, réglage précédent gardé : %v", err)
			return nil
		}
		return e
	}
	appliquer := func(x any) {
		if e, ok := x.(*etatPublics); ok && e != nil {
			p.etat.Store(e)
			log.Printf("sbxwaf/publics: relu à chaud (ia=%s, moteurs=%s, %d exception(s), %d contact(s))",
				e.reglages.ia, e.reglages.moteurs, len(e.reglages.vhosts), len(e.reglages.contacts))
		}
	}
	var cibles []reload.Target
	if config != "" {
		cibles = append(cibles, reload.Target{Path: config, LastMtime: reload.StatMtime(config), Load: charger, Apply: appliquer})
	}
	for _, d := range dossiers {
		if d == "" {
			continue
		}
		for _, nom := range fichiersPublics {
			c := filepath.Join(d, nom)
			cibles = append(cibles, reload.Target{Path: c, LastMtime: reload.StatMtime(c), Load: charger, Apply: appliquer})
		}
	}
	p.watch = reload.NewWatcher(throttle, cibles...)
}

// Relire vérifie (au plus une fois par période) si un fichier a changé.
func (p *Publics) Relire() {
	if p != nil && p.watch != nil {
		p.watch.Maybe()
	}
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

// Bornes et motifs de publics.toml : les MÊMES que l'API (api/publics.py) et wafctl.
const (
	publicsContactsMax = 8
	publicsContactLong = 256
	publicsHumainsLong = 2000
	publicsVhostsMax   = 256
)

var (
	rePolitiqueTDM  = regexp.MustCompile(`^https://[^\s<>"\\]+$`)
	reContactPublic = regexp.MustCompile(`^(mailto:[^\s<>"]+@[^\s<>"]+|https://[^\s<>"]+|tel:\+?[0-9 .-]+)$`)
	reLanguesPublic = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})?( ?, ?[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})?){0,9}$`)
	reHotePublic    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	reSectionVhost  = regexp.MustCompile(`^\[\s*vhost\s*\.\s*"([^"]*)"\s*\]$`)
)

// lireChaineTOML lit une chaîne de base TOML ("…", échappements \" \\ \n \t \uXXXX…)
// en tête de s ; rend la valeur et le reste.
func lireChaineTOML(s string) (string, string, error) {
	if !strings.HasPrefix(s, `"`) {
		return "", s, fmt.Errorf("chaîne entre guillemets attendue")
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			v, err := strconv.Unquote(s[:i+1])
			if err != nil {
				return "", s, fmt.Errorf("chaîne invalide : %w", err)
			}
			return v, s[i+1:], nil
		}
	}
	return "", s, fmt.Errorf("chaîne non fermée")
}

// lireValeurTOML lit une chaîne ou un tableau de chaînes sur UNE ligne, suivi au
// plus d'un commentaire.
func lireValeurTOML(s string) ([]string, bool, error) {
	s = strings.TrimSpace(s)
	var out []string
	tableau := strings.HasPrefix(s, "[")
	if !tableau {
		v, reste, err := lireChaineTOML(s)
		if err != nil {
			return nil, false, err
		}
		if r := strings.TrimSpace(reste); r != "" && !strings.HasPrefix(r, "#") {
			return nil, false, fmt.Errorf("texte en trop après la valeur")
		}
		return []string{v}, false, nil
	}
	s = strings.TrimSpace(s[1:])
	for {
		if strings.HasPrefix(s, "]") {
			break
		}
		v, reste, err := lireChaineTOML(s)
		if err != nil {
			return nil, true, err
		}
		out = append(out, v)
		s = strings.TrimSpace(reste)
		if strings.HasPrefix(s, ",") {
			s = strings.TrimSpace(s[1:])
			continue
		}
		if !strings.HasPrefix(s, "]") {
			return nil, true, fmt.Errorf("tableau mal formé")
		}
	}
	if r := strings.TrimSpace(s[1:]); r != "" && !strings.HasPrefix(r, "#") {
		return nil, true, fmt.Errorf("texte en trop après le tableau")
	}
	return out, true, nil
}

func choixPublic(cle, v string) error {
	if v != "refuser" && v != "admettre" {
		return fmt.Errorf("%s = %q : « refuser » ou « admettre » attendu", cle, v)
	}
	return nil
}

// lireConfigPublics lit publics.toml (#4157, #4159) : un SOUS-ENSEMBLE strict de
// TOML, écrit par wafctl et lisible par tout lecteur TOML.
//
//	ia = "refuser"|"admettre"   moteurs = "admettre"|"refuser"
//	contact = "…" | ["…", …]    langues = "fr, en"    humains = "…\n…"
//	[vhost."nom.exemple"]       ia = …   moteurs = …
//
// politique_tdm = "https://…" (tdm-policy de tdmrep.json, facultatif).
// Chaînes de base sur une ligne (échappements \n, \", \\, \uXXXX), tableaux sur
// une ligne. Toute autre forme, clé inconnue, valeur hors énumération, contact
// avec saut de ligne ou hors schéma, est une ERREUR : rien n'est appliqué.
func lireConfigPublics(txt string) (reglagesPublics, error) {
	r := reglagesParDefaut()
	section := ""
	for n, ligne := range strings.Split(txt, "\n") {
		ligne = strings.TrimSpace(strings.TrimSuffix(ligne, "\r"))
		if ligne == "" || strings.HasPrefix(ligne, "#") {
			continue
		}
		if strings.HasPrefix(ligne, "[") {
			if i := strings.Index(ligne, "]"); i >= 0 && strings.HasPrefix(strings.TrimSpace(ligne[i+1:]), "#") {
				ligne = strings.TrimSpace(ligne[:i+1])
			}
			m := reSectionVhost.FindStringSubmatch(ligne)
			if m == nil || !reHotePublic.MatchString(m[1]) || len(m[1]) > 253 {
				return r, fmt.Errorf("ligne %d : section inconnue %q", n+1, ligne)
			}
			if _, deja := r.vhosts[m[1]]; deja {
				return r, fmt.Errorf("ligne %d : section %q en double", n+1, m[1])
			}
			if len(r.vhosts) >= publicsVhostsMax {
				return r, fmt.Errorf("ligne %d : plus de %d exceptions", n+1, publicsVhostsMax)
			}
			section = m[1]
			r.vhosts[section] = reglageVhost{}
			continue
		}
		cle, val, ok := strings.Cut(ligne, "=")
		if !ok {
			return r, fmt.Errorf("ligne %d : « clé = valeur » attendu", n+1)
		}
		cle = strings.TrimSpace(cle)
		vals, tableau, err := lireValeurTOML(val)
		if err != nil {
			return r, fmt.Errorf("ligne %d (%s) : %w", n+1, cle, err)
		}
		if cle != "contact" && tableau {
			return r, fmt.Errorf("ligne %d : %s n'est pas un tableau", n+1, cle)
		}
		if section != "" {
			e := r.vhosts[section]
			switch cle {
			case "ia":
				e.ia = vals[0]
			case "moteurs":
				e.moteurs = vals[0]
			default:
				return r, fmt.Errorf("ligne %d : clé %q inconnue dans [vhost.%q]", n+1, cle, section)
			}
			if err := choixPublic(cle, vals[0]); err != nil {
				return r, fmt.Errorf("ligne %d : %w", n+1, err)
			}
			r.vhosts[section] = e
			continue
		}
		switch cle {
		case "ia", "moteurs":
			if err := choixPublic(cle, vals[0]); err != nil {
				return r, fmt.Errorf("ligne %d : %w", n+1, err)
			}
			if cle == "ia" {
				r.ia = vals[0]
			} else {
				r.moteurs = vals[0]
			}
		case "contact":
			if len(vals) > publicsContactsMax {
				return r, fmt.Errorf("ligne %d : plus de %d contacts", n+1, publicsContactsMax)
			}
			r.contacts = nil
			for _, c := range vals {
				if len(c) > publicsContactLong || !reContactPublic.MatchString(c) {
					return r, fmt.Errorf("ligne %d : contact %q refusé (mailto:, https:// ou tel:, une ligne)", n+1, c)
				}
				r.contacts = append(r.contacts, c)
			}
		case "langues":
			if !reLanguesPublic.MatchString(vals[0]) {
				return r, fmt.Errorf("ligne %d : langues %q refusées", n+1, vals[0])
			}
			r.langues = vals[0]
		case "politique_tdm":
			if v := vals[0]; v != "" && (len(v) > publicsContactLong || !rePolitiqueTDM.MatchString(v)) {
				return r, fmt.Errorf("ligne %d : politique_tdm %q refusée (https://, une ligne)", n+1, v)
			}
			r.politiqueTDM = vals[0]
		case "humains":
			h := vals[0]
			if len([]rune(h)) > publicsHumainsLong {
				return r, fmt.Errorf("ligne %d : humains dépasse %d caractères", n+1, publicsHumainsLong)
			}
			for _, c := range h {
				if c < 0x20 && c != '\n' || c == 0x7f {
					return r, fmt.Errorf("ligne %d : humains contient un caractère de contrôle", n+1)
				}
			}
			r.humains = h
		default:
			return r, fmt.Errorf("ligne %d : clé %q inconnue", n+1, cle)
		}
	}
	return r, nil
}

// Morceaux du robots.txt généré (#4159). Les MÊMES textes sont rendus par l'API
// pour l'aperçu : tout écart casse le test des rendus de référence.
const (
	robotsIARefusesTete = "# Robots d'IA (entraînement, collecte, assistants) : refusés."
	robotsIAAdmis       = "# Robots d'IA : admis (réglage du propriétaire ; leur passage reste tracé)."
	robotsIAAdmisApi    = "# Robots d'IA : admis (réglage du propriétaire ; leur passage reste tracé), hors des chemins d'API."
	robotsMoteursAdmis  = "# Moteurs de recherche et autres robots : admis, hors des chemins d'API.\nUser-agent: *\nDisallow: /api/"
	robotsMoteursRefus  = "# Moteurs de recherche et autres robots : refusés.\nUser-agent: *\nDisallow: /"
	// Content Signals (Cloudflare, sept. 2025, pas un standard IETF) : déclaration d'usage, pas une barrière.
	robotsSignalTete = "# Content-Signal : search = indexation par les moteurs, ai-input = réponses d'IA à partir du\n" +
		"# contenu, ai-train = entraînement d'IA ; yes = permis, no = refusé (réserve déclarée, pas une barrière)."
)

// ligneContentSignal rend la ligne Content-Signal dérivée des réglages de l'hôte.
func ligneContentSignal(ia, moteurs string) string {
	oui := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	a := oui(ia == "admettre")
	return "Content-Signal: search=" + oui(moteurs == "admettre") + ", ai-input=" + a + ", ai-train=" + a
}

// blocRobotsIA rend {robots_ia}. IA admises et moteurs refusés : les IA sont
// nommées avec « Disallow: /api/ », sans quoi le groupe « * » les refuserait.
func blocRobotsIA(ia, moteurs string) string {
	if ia == "refuser" {
		return robotsIARefusesTete + "\n" + groupeRobotsIA()
	}
	if moteurs == "refuser" {
		var b strings.Builder
		b.WriteString(robotsIAAdmisApi + "\n")
		for _, j := range robotsIA {
			b.WriteString("User-agent: " + j + "\n")
		}
		b.WriteString("Disallow: /api/")
		return b.String()
	}
	return robotsIAAdmis
}

func blocRobotsMoteurs(ia, moteurs string) string {
	b := robotsMoteursAdmis
	if moteurs == "refuser" {
		b = robotsMoteursRefus
	}
	tete, reste, _ := strings.Cut(b, "\nUser-agent: *\n")
	return tete + "\n" + robotsSignalTete + "\nUser-agent: *\n" + ligneContentSignal(ia, moteurs) + "\n" + reste
}

// jsonTDMRep rend /.well-known/tdmrep.json (IA refusées seulement) ; tdm-policy seulement si configurée.
func jsonTDMRep(politique string) string {
	if politique == "" {
		return `[{"location":"/*","tdm-reservation":1}]`
	}
	b, _ := json.Marshal(politique)
	return `[{"location":"/*","tdm-reservation":1,"tdm-policy":` + string(b) + `}]`
}

// contenu rend le fichier à servir pour un chemin public, hôte substitué.
func (p *Publics) contenu(chemin, host string) (string, bool) {
	nom, ok := fichiersPublics[chemin]
	if !ok {
		return "", false
	}
	e := p.etat.Load()
	brut, ok := e.fichiers[nom]
	if !ok {
		return "", false
	}
	return rendrePublic(nom, brut, e.reglages, host, p.now())
}

// rendrePublic : la génération elle-même (pure, testée contre les rendus de référence).
func rendrePublic(nom, brut string, rg reglagesPublics, host string, now time.Time) (string, bool) {
	r := []string{"{host}", host}
	switch nom {
	case "robots.txt":
		ia, moteurs := rg.pour(host)
		r = append(r, "{robots_ia}", blocRobotsIA(ia, moteurs), "{robots_moteurs}", blocRobotsMoteurs(ia, moteurs))
	case "tdmrep.json.modele":
		if ia, _ := rg.pour(host); ia != "refuser" {
			return "", false // IA admises : aucune réserve déclarée
		}
		r = append(r, "{tdmrep}", jsonTDMRep(rg.politiqueTDM))
	case "humans.txt":
		r = append(r, "{humains}", rg.humains)
	case "security.txt.modele":
		if len(rg.contacts) == 0 {
			return "", false // aucun contact configuré : rien d'inventé, pas de security.txt
		}
		lignes := make([]string, len(rg.contacts))
		for i, c := range rg.contacts {
			lignes[i] = "Contact: " + c
		}
		r = append(r, "{contacts}", strings.Join(lignes, "\n"),
			"{expires}", now.UTC().Add(publicsExpiresDelai).Format(time.RFC3339),
			"{langues}", rg.langues)
	}
	return strings.NewReplacer(r...).Replace(brut), true
}

const publicsSondeHTML = 512 // octets lus pour reconnaître une page HTML servie à la place du fichier

// absentDeLAmont (#4163) : l'amont n'a pas le fichier public demandé. 404 et 410,
// mais aussi un 200 qui rend de l'HTML (Content-Type text/html, ou corps non
// compressé commençant par <!DOCTYPE ou <html, lu de façon bornée) : c'est la page
// d'accueil d'une application à repli, pas un robots.txt. Le corps sondé est
// toujours rendu intact quand le fichier est bien celui du site.
func absentDeLAmont(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusGone:
		return true
	case http.StatusOK:
	default:
		return false
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))), "text/html") {
		return true
	}
	if resp.Body == nil || resp.Body == http.NoBody || resp.Header.Get("Content-Encoding") != "" {
		return false
	}
	lu, _ := io.ReadAll(io.LimitReader(resp.Body, publicsSondeHTML))
	resp.Body = corpsRelu{io.MultiReader(bytes.NewReader(lu), resp.Body), resp.Body}
	debut := strings.ToLower(strings.TrimLeft(strings.TrimPrefix(string(lu), "\ufeff"), " \t\r\n"))
	return strings.HasPrefix(debut, "<!doctype") || strings.HasPrefix(debut, "<html")
}

type corpsRelu struct {
	io.Reader
	io.Closer
}

// Remplacer est appelé dans ModifyResponse. Il remplace un fichier absent de
// l'amont (404, 410, ou page HTML à la place, voir absentDeLAmont) sur un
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
	host := hoteNu(req.Host)
	p.entetesTDM(resp, host)
	if _, ok := fichiersPublics[chemin]; !ok {
		return false
	}
	if absentDeLAmont(resp) {
		txt, ok := p.contenu(chemin, host)
		if !ok {
			return false
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		h := http.Header{}
		h.Set("Content-Type", "text/plain; charset=utf-8")
		if strings.HasSuffix(chemin, ".json") {
			h.Set("Content-Type", "application/json")
		}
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

// entetesTDM pose « tdm-reservation: 1 » (TDMRep) sur une réponse HTML d'un hôte où les
// IA sont refusées, sans écraser un en-tête déjà posé par le site.
func (p *Publics) entetesTDM(resp *http.Response, host string) {
	if resp.Header == nil || resp.Header.Get("Tdm-Reservation") != "" ||
		!strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return
	}
	if ia, _ := p.etat.Load().reglages.pour(host); ia == "refuser" {
		resp.Header.Set("Tdm-Reservation", "1")
	}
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
	p.surveiller(ds, config, publicsRelectureDelai)
	e := p.etat.Load()
	log.Printf("sbxwaf/publics: %d fichier(s) par défaut, %d contact(s) security.txt, ia=%s, moteurs=%s, %d exception(s) ; relu à chaud",
		len(e.fichiers), len(e.reglages.contacts), e.reglages.ia, e.reglages.moteurs, len(e.reglages.vhosts))
	return p
}
