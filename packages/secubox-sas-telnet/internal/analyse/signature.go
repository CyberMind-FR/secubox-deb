// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package analyse

// Signatures comportementales (#4457). La signature d'une session est le sha256 de la FORME de son script :
// étapes simples (découpées sur ; && || |), adresses, URL, chemins, octets échappés, sondes d'applet et noms
// aléatoires remplacés par des jetons. Le couple d'identifiants est relevé mais n'entre PAS dans l'empreinte :
// Mirai tire ses couples au hasard dans sa table, les y mettre scinderait une même variante en dizaines.
//
// Une famille n'est affichée que si un marqueur CONNU la justifie (la justification est rendue avec elle) ;
// sinon « inconnue ». Rien n'est déduit du seul volume ni d'un nom de fichier commun.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Signature : regroupement des sessions à la même forme de script.
type Signature struct {
	Empreinte     string   `json:"empreinte"`
	Famille       string   `json:"famille"`       // « inconnue » sans marqueur connu
	Justification []string `json:"justification"` // marqueur ou motif qui justifie la famille
	Marqueurs     []string `json:"marqueurs"`
	Identifiants  []string `json:"identifiants"` // couples acceptés vus (10 au plus)
	Forme         []string `json:"forme"`
	Premiere      string   `json:"premiere"`
	Derniere      string   `json:"derniere"`
	Sessions      int      `json:"sessions"`
	Sources       []string `json:"sources"`    // adresses distinctes (servies sous require_jwt seulement)
	Reseaux24     int      `json:"reseaux_24"` // /24 (IPv4) ou /48 (IPv6) distincts
	Chargeurs     []string `json:"chargeurs"`  // hôte:port des URL signalées par ces sessions
	Campagnes     []string `json:"campagnes"`
}

// Marqueurs connus → famille, avec la raison citée. Seuls des marqueurs documentés par le code source publié
// ou des rapports publics de pots de miel ; la liste s'allonge sur preuve, jamais par supposition.
var marqueursConnus = map[string]struct{ famille, raison string }{
	"ECCHI": {"Mirai", "sonde d'applet « ECCHI » du code source publié de Mirai"},
	"kami":  {"Mirai", "marqueur « kami » (écriture /dev/.nippon) du code source publié de Mirai"},
	"MIRAI": {"Mirai", "marqueur « MIRAI » écrit en hexadécimal"},
}

var (
	reHexSuite = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2})+`)
	reChemin   = regexp.MustCompile(`(^|[\s>;&|(])/[^\s;&|()'"]*`)
	reEtape    = regexp.MustCompile(`\s*(?:;|&&|\|\||\|)\s*`)
)

// Marqueurs : suites \xHH décodées (imprimables, 3 caractères au moins) et sondes d'applet « /bin/busybox XXXXX ».
func Marqueurs(cmds []string) []string {
	vu := map[string]bool{}
	var out []string
	ajout := func(m string) {
		if !vu[m] && len(out) < 16 {
			vu[m] = true
			out = append(out, m)
		}
	}
	for _, c := range cmds {
		for _, h := range reHexSuite.FindAllString(c, -1) {
			var b strings.Builder
			for i := 0; i+4 <= len(h); i += 4 {
				v, _ := strconv.ParseUint(h[i+2:i+4], 16, 8)
				b.WriteByte(byte(v))
			}
			t := b.String()
			// Le marqueur s'arrête au premier caractère non imprimable (ex. « kami/dev » → « kami »).
			if i := strings.IndexFunc(t, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '/' }); i >= 0 {
				t = t[:i]
			}
			if len(t) >= 3 {
				ajout(t)
			}
		}
		for _, s := range reSonde.FindAllString(c, -1) {
			ajout(strings.TrimPrefix(s, "/bin/busybox "))
		}
	}
	return out
}

// FormeEtape : une étape simple normalisée.
func FormeEtape(e string) string {
	e = reHexSuite.ReplaceAllString(e, "<hex>")
	e = Normaliser(e)
	e = reChemin.ReplaceAllString(e, "$1<chemin>")
	return e
}

// Forme : étapes normalisées du script complet.
func Forme(cmds []string) []string {
	var out []string
	for _, c := range cmds {
		for _, e := range reEtape.Split(c, -1) {
			if e = strings.TrimSpace(e); e != "" && len(out) < 400 {
				out = append(out, FormeEtape(e))
			}
		}
	}
	return out
}

// EmpreinteSignature : sha256 (16 hex) de la forme ; vide sans commande.
func EmpreinteSignature(cmds []string) string {
	f := Forme(cmds)
	if len(f) == 0 {
		return ""
	}
	h := sha256.Sum256([]byte(strings.Join(f, "\n")))
	return hex.EncodeToString(h[:])[:16]
}

// FamilleJustifiee : famille et raisons ; « inconnue » sans marqueur connu ni motif des règles.
func FamilleJustifiee(cmds, marqueurs []string) (string, []string) {
	fam, raisons := "", []string{}
	for _, m := range marqueurs {
		if k, ok := marqueursConnus[m]; ok && (fam == "" || fam == k.famille) {
			fam = k.famille
			raisons = append(raisons, k.raison)
		}
	}
	texte := strings.Join(cmds, "\n")
	for _, r := range regles {
		if (fam == "" || fam == r.famille) && r.re.MatchString(texte) {
			fam = r.famille
			raisons = append(raisons, r.motif)
		}
	}
	if fam == "" {
		return "inconnue", raisons
	}
	return fam, raisons
}

func reseau(src string) string {
	a, err := netip.ParseAddr(src)
	if err != nil {
		return ""
	}
	if a.Is4() {
		p, _ := a.Prefix(24)
		return p.String()
	}
	p, _ := a.Prefix(48)
	return p.String()
}

// chargeur : hôte:port d'une URL signalée.
func chargeur(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Hostname() == "" {
		return ""
	}
	port := p.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443", "tftp": "69"}[p.Scheme]
	}
	return p.Hostname() + ":" + port
}

// DelaiRattachement : une session venue d'un chargeur signalé est rattachée à la signature qui l'a signalé si
// elle commence dans ce délai après le signalement.
const DelaiRattachement = 24 * time.Hour

// Signatures : table des signatures (sessions d'essai exclues), triée par volume ; pose Signature et
// Rattachement sur les sessions.
func Signatures(ss []Session) []Signature {
	par := map[string]*Signature{}
	srcs := map[string]map[string]bool{}
	type signal struct {
		sig string
		t   string
	}
	signales := map[string]signal{} // hôte du chargeur → première signature qui l'a signalé
	for i := range ss {
		s := &ss[i]
		if s.Test || len(s.Commandes) == 0 {
			continue
		}
		e := EmpreinteSignature(s.Commandes)
		if e == "" {
			continue
		}
		s.Signature = e
		g := par[e]
		if g == nil {
			m := Marqueurs(s.Commandes)
			fam, just := FamilleJustifiee(s.Commandes, m)
			forme := Forme(s.Commandes)
			if len(forme) > 60 {
				forme = forme[:60]
			}
			g = &Signature{Empreinte: e, Famille: fam, Justification: just, Marqueurs: m, Forme: forme,
				Premiere: s.Debut, Derniere: s.Debut, Identifiants: []string{}, Chargeurs: []string{}, Campagnes: []string{}}
			if g.Marqueurs == nil {
				g.Marqueurs = []string{}
			}
			par[e] = g
			srcs[e] = map[string]bool{}
		}
		g.Sessions++
		if s.Debut < g.Premiere {
			g.Premiere = s.Debut
		}
		if s.Debut > g.Derniere {
			g.Derniere = s.Debut
		}
		if s.Src != "" {
			srcs[e][s.Src] = true
		}
		for _, x := range s.Essais {
			c := x.Utilisateur + "/" + x.MotDePasse
			if x.Accepte && len(g.Identifiants) < 10 && !contient(g.Identifiants, c) {
				g.Identifiants = append(g.Identifiants, c)
			}
		}
		if s.Campagne != "" && len(g.Campagnes) < 20 && !contient(g.Campagnes, s.Campagne) {
			g.Campagnes = append(g.Campagnes, s.Campagne)
		}
		for _, i := range s.IoC {
			if i.Genre != "url" {
				continue
			}
			if c := chargeur(i.Valeur); c != "" {
				if len(g.Chargeurs) < 20 && !contient(g.Chargeurs, c) {
					g.Chargeurs = append(g.Chargeurs, c)
				}
				h, _, _ := strings.Cut(c, ":")
				if v, ok := signales[h]; !ok || s.Debut < v.t {
					signales[h] = signal{e, s.Debut}
				}
			}
		}
	}
	// Rattachement : session venue de l'adresse d'un chargeur signalé, dans le délai.
	for i := range ss {
		s := &ss[i]
		v, ok := signales[s.Src]
		if !ok || s.Test {
			continue
		}
		t0, e1 := time.Parse(time.RFC3339Nano, v.t)
		t1, e2 := time.Parse(time.RFC3339Nano, s.Debut)
		if e1 == nil && e2 == nil && t1.Sub(t0) >= 0 && t1.Sub(t0) <= DelaiRattachement {
			s.Rattachement = v.sig
		}
	}
	out := make([]Signature, 0, len(par))
	for e, g := range par {
		reseaux := map[string]bool{}
		for a := range srcs[e] {
			g.Sources = append(g.Sources, a)
			if r := reseau(a); r != "" {
				reseaux[r] = true
			}
		}
		sort.Strings(g.Sources)
		if len(g.Sources) > 200 {
			g.Sources = g.Sources[:200]
		}
		if g.Sources == nil {
			g.Sources = []string{}
		}
		g.Reseaux24 = len(reseaux)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sessions != out[j].Sessions {
			return out[i].Sessions > out[j].Sessions
		}
		return out[i].Empreinte < out[j].Empreinte
	})
	return out
}

func contient(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}
