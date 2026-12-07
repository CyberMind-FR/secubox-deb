// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package analyse : côté hôte, lecture des captures du sas (#4398) — reconstitution du script, empreinte de
// famille, campagnes, indicateurs proposés.
//
// LES FICHIERS SONT HOSTILES (relecture I5) : ils sont écrits par un processus exposé. Ouverture O_NOFOLLOW,
// fichier ordinaire seulement, nom validé, taille bornée, lignes JSON bornées ; une ligne illisible est ignorée.
//
// FAMILLES : heuristiques DOCUMENTÉES, jamais affirmées. Le libellé est toujours « ressemble à X (motif …) ».
package analyse

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/journal"
)

// Bornes de lecture.
const (
	MaxFichier  = 512 * 1024
	MaxSessions = 2000
)

var nomValide = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.jsonl$`)

// Session : résumé d'une session capturée.
type Session struct {
	ID         string        `json:"id"`
	Debut      string        `json:"debut"`
	Fin        string        `json:"fin,omitempty"`
	Src        string        `json:"src"`
	Decor      string        `json:"decor,omitempty"`
	Essais     []Essai       `json:"essais"`
	Accepte    bool          `json:"accepte"`
	Commandes  []string      `json:"commandes"`
	IoC        []journal.IoC `json:"ioc"`
	Motif      string        `json:"motif,omitempty"`
	Terminee   bool          `json:"terminee"`
	Famille    []string      `json:"famille,omitempty"`
	Campagne   string        `json:"campagne,omitempty"`
	Tronquee   bool          `json:"tronquee,omitempty"`
	Evenements int           `json:"evenements"`
	// Signature comportementale (#4457) ; Rattachement : signature qui a signalé cette source comme chargeur.
	Signature    string `json:"signature,omitempty"`
	Rattachement string `json:"rattachement,omitempty"`
	// Test : source non publique (hôte, administrateur, banc) ; jamais au collecteur ni aux indicateurs (#4453).
	Test bool `json:"test,omitempty"`
	// Evid (#4463) : repris du Honeypot ; EvidEmpreinte = sha256 de la ligne brute où il apparaît (maillon 1).
	Evid          string `json:"evid,omitempty"`
	EvidEmpreinte string `json:"evid_empreinte,omitempty"`
	// DejaBanni : source déjà bannie par le WAF au moment de l'analyse (#4428) ; sa fin de session ne la rebannit pas.
	DejaBanni bool `json:"deja_banni,omitempty"`
	// SSH (#4509) : protocole (telnet par défaut), version du client, demandes refusées (redirections, sftp, agent).
	Protocole string   `json:"protocole"`
	Client    string   `json:"client,omitempty"`
	Refus     []string `json:"refus,omitempty"`
}

// Essai d'identifiants.
type Essai struct {
	Utilisateur string `json:"utilisateur"`
	MotDePasse  string `json:"mot_de_passe"`
	Accepte     bool   `json:"accepte"`
	Methode     string `json:"methode,omitempty"`
	Cle         string `json:"cle,omitempty"`
}

// Campagne : sessions au même script normalisé.
type Campagne struct {
	ID       string   `json:"id"`
	Sessions int      `json:"sessions"`
	Sources  int      `json:"sources"`
	Premiere string   `json:"premiere"`
	Derniere string   `json:"derniere"`
	Famille  []string `json:"famille,omitempty"`
	Script   []string `json:"script"`
}

// Indicateur proposé (OBSERVATION : jamais poussé automatiquement).
type Indicateur struct {
	Genre    string `json:"genre"`
	Valeur   string `json:"valeur"`
	Sessions int    `json:"sessions"`
	Sources  int    `json:"sources"`
	Etat     string `json:"etat"` // propose | ecarte (liste blanche, non routable, seuil)
	Raison   string `json:"raison,omitempty"`
}

// Rapport complet.
type Rapport struct {
	Sessions    []Session    `json:"sessions"`
	Campagnes   []Campagne   `json:"campagnes"`
	Indicateurs []Indicateur `json:"indicateurs"`
	Signatures  []Signature  `json:"signatures"`
}

// LireFichier lit une capture de façon sûre.
func LireFichier(dossier, nom string) (*Session, error) {
	if !nomValide.MatchString(nom) {
		return nil, os.ErrInvalid
	}
	fd, err := syscall.Open(filepath.Join(dossier, nom), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), nom)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	s, err := Lire(io.LimitReader(f, MaxFichier))
	if err != nil {
		return nil, err
	}
	// L'identifiant vient du NOM validé, jamais du contenu (un fichier ne peut usurper une autre session).
	s.ID = strings.TrimSuffix(nom, ".jsonl")
	return s, nil
}

// Lire analyse un flux JSONL.
func Lire(r io.Reader) (*Session, error) {
	s := &Session{Essais: []Essai{}, Commandes: []string{}, IoC: []journal.IoC{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		var e journal.Evenement
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		s.Evenements++
		if s.Evid == "" && evidValide.MatchString(e.Evid) {
			h := sha256.Sum256(sc.Bytes())
			s.Evid, s.EvidEmpreinte = e.Evid, hex.EncodeToString(h[:])
		}
		if s.ID == "" {
			s.ID = e.Session
		}
		switch e.Type {
		case "debut":
			if s.Debut != "" {
				continue
			}
			s.Debut, s.Decor = e.T, e.Decor
			if e.Protocole == "ssh" {
				s.Protocole = "ssh"
			}
			if a, err := netip.ParseAddr(e.Src); err == nil {
				s.Src = a.String()
			}
		case "login":
			if len(s.Essais) < 16 {
				s.Essais = append(s.Essais, Essai{e.Utilisateur, e.MotDePasse, e.Accepte, e.Methode, e.Cle})
			}
			if s.Client == "" && e.Client != "" {
				s.Client = e.Client
			}
			s.Accepte = s.Accepte || e.Accepte
		case "commande":
			if len(s.Commandes) < 1000 {
				s.Commandes = append(s.Commandes, e.Commande)
			}
			for _, i := range e.IoC {
				if len(s.IoC) < 256 {
					s.IoC = append(s.IoC, i)
				}
			}
		case "fin":
			s.Fin, s.Motif, s.Terminee = e.T, e.Motif, true
		case "refus":
			if len(s.Refus) < 32 {
				r := e.Motif
				if e.Commande != "" {
					r += " " + e.Commande
				}
				s.Refus = append(s.Refus, r)
			}
		case "tronque":
			s.Tronquee = true
		}
	}
	if sc.Err() != nil {
		s.Tronquee = true
	}
	if s.ID == "" {
		return nil, os.ErrInvalid
	}
	if s.Protocole == "" {
		s.Protocole = "telnet"
	}
	a, err := netip.ParseAddr(s.Src)
	s.Test = err != nil || !a.IsGlobalUnicast() || a.IsPrivate()
	s.Famille = Familles(s.Commandes)
	if len(s.Commandes) > 0 {
		s.Campagne = Empreinte(s.Commandes)
	}
	return s, nil
}

// Heuristiques de famille. Chaque règle porte son motif ; l'énoncé reste prudent.
var regles = []struct {
	famille, motif string
	re             *regexp.Regexp
}{
	{"Mirai", "sonde d'applet « /bin/busybox XXXXX »", regexp.MustCompile(`/bin/busybox [A-Z]{5,6}\b`)},
	{"Mirai", "marqueur « kami » ou « .nippon »", regexp.MustCompile(`\\x6b\\x61\\x6d\\x69|\.nippon`)},
	{"Mirai", "nom de chargeur « dvrHelper »", regexp.MustCompile(`dvrHelper|telnet\.loader`)},
	{"Gafgyt", "enchaînement « cd /tmp || cd /var/run || cd /mnt »", regexp.MustCompile(`cd /tmp \|\| cd /var/run \|\| cd /mnt`)},
	{"Gafgyt", "scripts « bins.sh » / « tftp1.sh »", regexp.MustCompile(`bins\.sh|tftp1\.sh|ftp1\.sh`)},
	{"Mozi", "fichier « Mozi.m » / « Mozi.a »", regexp.MustCompile(`Mozi\.[ma]\b`)},
}

// Familles rend les ressemblances, sans doublon de famille.
func Familles(cmds []string) []string {
	texte := strings.Join(cmds, "\n")
	vu := map[string]bool{}
	var out []string
	for _, r := range regles {
		if !vu[r.famille] && r.re.MatchString(texte) {
			vu[r.famille] = true
			out = append(out, "ressemble à "+r.famille+" ("+r.motif+")")
		}
	}
	return out
}

var (
	reIP     = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b`)
	reURL    = regexp.MustCompile(`[a-z]+://[^\s'"/]+`)
	reSonde  = regexp.MustCompile(`/bin/busybox [A-Z]{5,6}\b`)
	reAleaNm = regexp.MustCompile(`\b[a-zA-Z0-9]{8,}\b`)
)

// Normaliser : adresses, hôtes, sondes et noms aléatoires masqués (un même script venu de plusieurs relais).
func Normaliser(c string) string {
	c = reURL.ReplaceAllString(c, "<url>")
	c = reIP.ReplaceAllString(c, "<ip>")
	c = reSonde.ReplaceAllString(c, "/bin/busybox <sonde>")
	c = reAleaNm.ReplaceAllStringFunc(c, func(m string) string {
		if strings.ContainsAny(m, "0123456789") && strings.ContainsAny(strings.ToLower(m), "abcdefghijklmnopqrstuvwxyz") {
			return "<x>"
		}
		return m
	})
	return strings.Join(strings.Fields(c), " ")
}

// Empreinte d'un script normalisé.
func Empreinte(cmds []string) string {
	h := sha256.New()
	for _, c := range cmds {
		h.Write([]byte(Normaliser(c)))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ListeBlanche : noms et adresses jamais proposés (un script qui les cite ne doit rien faire bloquer, I6).
var ListeBlanche = []string{"debian.org", "ubuntu.com", "github.com", "githubusercontent.com", "google.com",
	"cloudflare.com", "secubox.in", "cybermind.fr", "openwrt.org", "busybox.net", "1.1.1.1", "8.8.8.8", "9.9.9.9"}

func blanche(v string) bool {
	v = strings.ToLower(v)
	for _, b := range ListeBlanche {
		if v == b || strings.HasSuffix(v, "."+b) {
			return true
		}
	}
	return false
}

// SeuilSources : un indicateur n'est proposé que vu depuis au moins ce nombre de sources distinctes.
const SeuilSources = 2

// Construire : rapport sur un ensemble de sessions (les plus récentes d'abord). `confirme` dit si une source a été
// vue par le NOYAU (ensemble vus4 de la redirection) : seules ces sources comptent pour le seuil d'un indicateur, la
// source écrite par le conteneur pouvant être forgée (I6). nil = toutes (tests).
func Construire(ss []Session, confirme func(string) bool) Rapport {
	if confirme == nil {
		confirme = func(string) bool { return true }
	}
	sort.Slice(ss, func(i, j int) bool { return ss[i].Debut > ss[j].Debut })
	signatures := Signatures(ss)
	camp := map[string]*Campagne{}
	campSrc := map[string]map[string]bool{}
	type agr struct {
		ind  Indicateur
		srcs map[string]bool
	}
	inds := map[string]*agr{}
	for _, s := range ss {
		if s.Test {
			continue
		}
		if s.Campagne != "" {
			c := camp[s.Campagne]
			if c == nil {
				c = &Campagne{ID: s.Campagne, Premiere: s.Debut, Famille: s.Famille}
				for _, x := range s.Commandes {
					if len(c.Script) < 200 {
						c.Script = append(c.Script, x)
					}
				}
				camp[s.Campagne] = c
				campSrc[s.Campagne] = map[string]bool{}
			}
			c.Sessions++
			campSrc[s.Campagne][s.Src] = true
			if s.Debut < c.Premiere {
				c.Premiere = s.Debut
			}
			if s.Debut > c.Derniere {
				c.Derniere = s.Debut
			}
		}
		vus := map[string]bool{}
		ioc := s.IoC
		if s.Signature != "" {
			// La signature est proposée comme indicateur d'OBSERVATION, au même seuil de 2 sources confirmées.
			ioc = append(append([]journal.IoC{}, ioc...), journal.IoC{Genre: "signature", Valeur: s.Signature})
		}
		for _, i := range ioc {
			valeur := i.Valeur
			genre := i.Genre
			switch genre {
			case "url", "hote", "ip", "signature":
			case "fichier":
				valeur = filepath.Base(valeur)
			default:
				continue
			}
			k := genre + "\x00" + valeur
			if vus[k] {
				continue
			}
			vus[k] = true
			a := inds[k]
			if a == nil {
				a = &agr{ind: Indicateur{Genre: genre, Valeur: valeur}, srcs: map[string]bool{}}
				inds[k] = a
			}
			a.ind.Sessions++
			if confirme(s.Src) {
				a.srcs[s.Src] = true
			}
		}
	}
	r := Rapport{Sessions: ss, Campagnes: []Campagne{}, Indicateurs: []Indicateur{}, Signatures: signatures}
	for id, c := range camp {
		c.Sources = len(campSrc[id])
		r.Campagnes = append(r.Campagnes, *c)
	}
	sort.Slice(r.Campagnes, func(i, j int) bool { return r.Campagnes[i].Derniere > r.Campagnes[j].Derniere })
	for _, a := range inds {
		i := a.ind
		i.Sources = len(a.srcs)
		i.Etat, i.Raison = "propose", ""
		hote, lisible := i.Valeur, true
		switch i.Genre {
		case "url":
			u, err := url.Parse(i.Valeur)
			lisible = err == nil && u.Hostname() != ""
			if lisible {
				hote = u.Hostname()
			}
		case "ip":
			if ap, err := netip.ParseAddrPort(i.Valeur); err == nil {
				hote = ap.Addr().String()
			}
			_, err := netip.ParseAddr(hote)
			lisible = err == nil
		}
		switch {
		case !lisible:
			i.Etat, i.Raison = "ecarte", "valeur illisible"
		case blanche(hote):
			i.Etat, i.Raison = "ecarte", "liste blanche"
		case nonRoutable(hote):
			i.Etat, i.Raison = "ecarte", "adresse non routable"
		case i.Genre == "hote":
			i.Etat, i.Raison = "ecarte", "nom de domaine seul : jamais proposé au ban"
		case i.Sources < SeuilSources:
			i.Etat, i.Raison = "ecarte", "moins de 2 sources confirmées par le noyau"
		}
		r.Indicateurs = append(r.Indicateurs, i)
	}
	sort.Slice(r.Indicateurs, func(i, j int) bool {
		if r.Indicateurs[i].Sessions != r.Indicateurs[j].Sessions {
			return r.Indicateurs[i].Sessions > r.Indicateurs[j].Sessions
		}
		return r.Indicateurs[i].Valeur < r.Indicateurs[j].Valeur
	})
	return r
}

func nonRoutable(h string) bool {
	if ap, err := netip.ParseAddrPort(h); err == nil {
		h = ap.Addr().String()
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// Lecteur garde en mémoire les sessions déjà lues : un fichier n'est relu que si sa taille ou sa date change
// (le battement de l'hôte ne relit pas des centaines de Mo toutes les minutes).
type Lecteur struct {
	cache map[string]entree
}

type entree struct {
	taille int64
	mtime  int64
	s      Session
}

// Dossier : lit toutes les captures d'un dossier (les plus récentes, bornées).
func (l *Lecteur) Dossier(d string) []Session {
	if l.cache == nil {
		l.cache = map[string]entree{}
	}
	ents, err := os.ReadDir(d)
	if err != nil {
		return nil
	}
	var noms []string
	for _, e := range ents {
		if e.Type().IsRegular() && nomValide.MatchString(e.Name()) {
			noms = append(noms, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(noms)))
	if len(noms) > MaxSessions {
		noms = noms[:MaxSessions]
	}
	garde := map[string]entree{}
	var out []Session
	for _, n := range noms {
		info, err := os.Lstat(filepath.Join(d, n))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if c, ok := l.cache[n]; ok && c.taille == info.Size() && c.mtime == info.ModTime().UnixNano() {
			garde[n] = c
			out = append(out, c.s)
			continue
		}
		if s, err := LireFichier(d, n); err == nil {
			garde[n] = entree{info.Size(), info.ModTime().UnixNano(), *s}
			out = append(out, *s)
		}
	}
	l.cache = garde
	return out
}

// Dossier sans cache.
func Dossier(d string) []Session { return (&Lecteur{}).Dossier(d) }

// evidValide : format de l'identifiant d'évidence (#4463).
var evidValide = regexp.MustCompile(`^EVID-(TEST-)?[0-9]{8}-[0-9a-f]{12}$`)
