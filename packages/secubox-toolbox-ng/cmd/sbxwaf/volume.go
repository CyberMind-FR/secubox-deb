// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// COMPTEURS DE VOLUME À FENÊTRES GLISSANTES (#4083, spec docs/superpowers/specs/2026-11-30-sbxwaf-anti-abus-design.md § 1 et § 5).
//
// sbxwaf ne comptait pas les requêtes HTTP dans le temps : un aspirateur sous les seuils de nftables (en paquets) et hors des chemins défiés
// n'était freiné qu'une fois reconnu par une règle. Ce fichier COMPTE, par seconde sur 60 s, quatre familles de clés :
//
//	source          : adresse IPv4, ou /64 IPv6                    — fenêtre 10 s
//	bloc            : /24 IPv4, ou /48 IPv6                         — fenêtre 60 s
//	empreinte_route : User-Agent + vhost + premier segment du chemin — fenêtre 60 s
//	vhost           : le vhost                                      — fenêtre 10 s
//
// LOT A = MODE `propose` SEULEMENT : un dépassement est une ligne de volume.jsonl (une par clé et par fenêtre, pas une par requête) et un
// total dans volume-etat.json. Rien n'est ralenti, défié ni banni (lots B et C).
//
// GARDE-FOUS : jamais une adresse en clair (condensés de 64 bits salés, sel tiré au démarrage et jamais écrit) ; jamais une adresse privée,
// le NC ni un hôte de confiance (l'appelant ne compte que hors `skip`) ; une plage protégée n'est pas comptée ; mémoire BORNÉE par famille :
// une table pleine est d'abord balayée des clés muettes depuis 60 s, puis se déclare SATURÉE (les clés nouvelles ne sont plus comptées, le
// doute profite au client) et le dit dans l'état.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// VolumeSeuils : requêtes au-delà desquelles une clé est signalée, sur la fenêtre de sa famille.
type VolumeSeuils struct {
	Source10         int `json:"source_10s"`
	Bloc60           int `json:"bloc_60s"`
	EmpreinteRoute60 int `json:"empreinte_route_60s"`
	Vhost10          int `json:"vhost_10s"`
}

// ProfilsVolume : préréglages de la spec (§ 4), à confirmer par le rejeu du journal de gk2.
var ProfilsVolume = map[string]VolumeSeuils{
	"maison": {Source10: 50, Bloc60: 600, EmpreinteRoute60: 300, Vhost10: 400},
	"pro":    {Source10: 100, Bloc60: 1200, EmpreinteRoute60: 600, Vhost10: 1000},
	"fai":    {Source10: 200, Bloc60: 3000, EmpreinteRoute60: 1500, Vhost10: 5000},
}

const (
	volumeFragments = 16
	volumeCases     = 60
	volumeMaxDefaut = 65536 // clés par famille
)

// anneauVolume : 60 cases d'une seconde ; `sec` dit à quelle seconde appartient chaque case (une case périmée vaut zéro).
type anneauVolume struct {
	n       [volumeCases]uint32
	sec     [volumeCases]int64
	dernier int64 // dernière seconde comptée
	signale int64 // seconde du dernier signalement (0 = jamais)
	rang    uint8 // #4084 : 1 DELAY, 2 CHALLENGE, 3 signal actord ; monte si la clé redépasse dans les 60 s
}

func (a *anneauVolume) ajouter(s int64) {
	i := s % volumeCases
	if a.sec[i] != s {
		a.sec[i], a.n[i] = s, 0
	}
	a.n[i]++
	a.dernier = s
}

// somme des `w` dernières secondes, `s` comprise.
func (a *anneauVolume) somme(s int64, w int) uint32 {
	var t uint32
	for k := int64(0); k < int64(w); k++ {
		j := s - k
		if j < 0 {
			break
		}
		if i := j % volumeCases; a.sec[i] == j {
			t += a.n[i]
		}
	}
	return t
}

type fragmentVolume struct {
	mu      sync.Mutex
	m       map[uint64]*anneauVolume
	balaye  int64 // seconde du dernier balayage
	satureA int64 // saturé jusqu'à cette seconde
}

type familleVolume struct {
	nom      string
	fenetre  int
	seuilA   atomic.Int64 // seuil courant, modifiable à chaud par volume.toml (#4086)
	maxFrag  int
	frags    [volumeFragments]fragmentVolume
	signaux  atomic.Uint64
	saturees atomic.Uint64
}

func nouvelleFamilleVolume(nom string, fenetre, seuil, max int) *familleVolume {
	f := &familleVolume{nom: nom, fenetre: fenetre, maxFrag: max / volumeFragments}
	f.seuilA.Store(int64(seuil))
	if f.maxFrag < 1 {
		f.maxFrag = 1
	}
	for i := range f.frags {
		f.frags[i].m = make(map[uint64]*anneauVolume)
	}
	return f
}

// compter : ajoute une requête ; rend le total de la fenêtre, le rang atteint et vrai si la clé franchit le seuil pour la première fois de
// la fenêtre. Le rang monte d'un cran (au plus 3) quand la clé redépasse moins de 60 s après son signalement précédent, sinon il repart à 1.
func (f *familleVolume) compter(cle uint64, s int64) (uint32, uint8, bool) {
	fr := &f.frags[cle%volumeFragments]
	fr.mu.Lock()
	defer fr.mu.Unlock()
	a := fr.m[cle]
	if a == nil {
		if len(fr.m) >= f.maxFrag && fr.balaye != s {
			fr.balaye = s
			for k, v := range fr.m {
				if s-v.dernier >= volumeCases {
					delete(fr.m, k)
				}
			}
		}
		if len(fr.m) >= f.maxFrag {
			if fr.satureA < s {
				f.saturees.Add(1)
			}
			fr.satureA = s + volumeCases
			return 0, 0, false
		}
		a = &anneauVolume{}
		fr.m[cle] = a
	}
	a.ajouter(s)
	t := a.somme(s, f.fenetre)
	if int64(t) > f.seuilA.Load() && (a.signale == 0 || s-a.signale >= int64(f.fenetre)) {
		if a.signale != 0 && s-a.signale <= volumeCases && a.rang > 0 {
			if a.rang < 3 {
				a.rang++
			}
		} else {
			a.rang = 1
		}
		a.signale = s
		f.signaux.Add(1)
		return t, a.rang, true
	}
	return t, a.rang, false
}

func (f *familleVolume) saturee(s int64) bool {
	for i := range f.frags {
		f.frags[i].mu.Lock()
		sat := f.frags[i].satureA >= s
		f.frags[i].mu.Unlock()
		if sat {
			return true
		}
	}
	return false
}

// Volume : les quatre familles, le journal des dépassements et l'état agrégé.
type Volume struct {
	Mode       string // "propose" (lot A) ; tout autre mode est refusé au démarrage
	Profil     string
	seuils     VolumeSeuils
	cfgMu      sync.RWMutex // Profil et seuils, changés à chaud par volume.toml (#4086)
	sel        [32]byte
	protegees  []*net.IPNet
	source     *familleVolume
	bloc       *familleVolume
	route      *familleVolume
	vhost      *familleVolume
	jmu        sync.Mutex
	journal    io.Writer
	depuis     time.Time
	maintenant func() time.Time
	// robots : vérification des robots d'indexation (crawlers.go, peut interroger le DNS) ; appelée hors du chemin de la requête, seulement
	// au franchissement d'un seuil par une source. Un robot vérifié n'est pas signalé.
	robots func(ip string) (string, bool)
	// #4084, mode auto seulement : pose de la mesure locale (MesuresWAF.PoserLocale) et signal au journal des menaces (actord).
	poser  func(ip, niveau, raison string, d time.Duration) bool
	signal func(ThreatRecord)
	// #4085, mode auto : route (ou vhost entier) mise sous défi par DefiCalcul.MarquerSurcharge.
	surcharge func(host, route string, d time.Duration)
}

// volumeDureeSurcharge : une route en surcharge reste défiée 10 min, prolongées tant qu'elle redépasse (spec § 3).
const volumeDureeSurcharge = 10 * time.Minute

// SetSurcharge branche le défi adaptatif des routes (mode auto seulement).
func (v *Volume) SetSurcharge(f func(host, route string, d time.Duration)) { v.surcharge = f }

// Durées des mesures locales (#4084, spec § 2).
const (
	volumeDureeDelay     = time.Minute
	volumeDureeChallenge = 10 * time.Minute
)

// SetAppliquer branche la décision graduée ; le mode passe à auto. Sans cet appel, le volume reste en propose (journal seulement).
func (v *Volume) SetAppliquer(poser func(ip, niveau, raison string, d time.Duration) bool, signal func(ThreatRecord)) {
	v.poser, v.signal, v.Mode = poser, signal, "auto"
}

// SetRobots : branche la vérification des robots d'indexation.
func (v *Volume) SetRobots(f func(ip string) (string, bool)) { v.robots = f }

// NewVolume : `max` = clés par famille (0 = défaut).
func NewVolume(profil string, seuils VolumeSeuils, max int, protegees []*net.IPNet, journal io.Writer) *Volume {
	if max <= 0 {
		max = volumeMaxDefaut
	}
	v := &Volume{Mode: "propose", Profil: profil, seuils: seuils, sel: nouveauSel(), protegees: protegees, journal: journal,
		depuis: time.Now(), maintenant: time.Now}
	v.source = nouvelleFamilleVolume("source", 10, seuils.Source10, max)
	v.bloc = nouvelleFamilleVolume("bloc", 60, seuils.Bloc60, max)
	v.route = nouvelleFamilleVolume("empreinte_route", 60, seuils.EmpreinteRoute60, max)
	v.vhost = nouvelleFamilleVolume("vhost", 10, seuils.Vhost10, max)
	return v
}

func (v *Volume) condense(parts ...string) uint64 {
	h := sha256.New()
	h.Write(v.sel[:])
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	var c [32]byte
	return binary.LittleEndian.Uint64(h.Sum(c[:0])[:8])
}

// blocDe : /24 IPv4, /48 IPv6.
func blocDe(a netip.Addr) netip.Addr {
	if a.Is4() || a.Is4In6() {
		b := a.Unmap().As4()
		b[3] = 0
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	for i := 6; i < 16; i++ {
		b[i] = 0
	}
	return netip.AddrFrom16(b)
}

// premierSegment : « /src/commit/x » → « src » ; racine → « / ».
func premierSegment(chemin string) string {
	c := strings.TrimLeft(chemin, "/")
	if i := strings.IndexAny(c, "/?"); i >= 0 {
		c = c[:i]
	}
	if c == "" {
		return "/"
	}
	if len(c) > 64 {
		c = c[:64]
	}
	return c
}

type ligneVolume struct {
	TS      string `json:"ts"`
	Mode    string `json:"mode"`
	Famille string `json:"famille"`
	Fenetre int    `json:"fenetre_s"`
	Seuil   int    `json:"seuil"`
	Compte  uint32 `json:"compte"`
	Rang    uint8  `json:"rang"`
	Action  string `json:"action,omitempty"`
	Cle     string `json:"cle"`
	Vhost   string `json:"vhost,omitempty"`
	Route   string `json:"route,omitempty"`
}

// Observer : une requête publique (hors `skip` de l'appelant). O(fenêtre), sans E/S sauf au franchissement d'un seuil.
func (v *Volume) Observer(ip, ua, vhost, chemin string) {
	if v == nil {
		return
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || adresseProtegee(ip, v.protegees) {
		return
	}
	a = a.Unmap()
	t := v.maintenant()
	s := t.Unix()
	vhost = strings.ToLower(vhost)
	route := premierSegment(chemin)
	cs := cleAdresse(&v.sel, a)
	cb := cleAdresse(&v.sel, blocDe(a))
	cr := v.condense("r", ua, vhost, route)
	cv := v.condense("v", vhost)
	if n, rang, ok := v.source.compter(cs, s); ok {
		if v.robots == nil {
			v.decider(t, ip, vhost, chemin, ua, n, rang, cs)
		} else {
			go func() { // DNS possible : jamais dans le chemin de la requête
				if nom, sur := v.robots(ip); sur && nom != "" {
					return
				}
				v.decider(t, ip, vhost, chemin, ua, n, rang, cs)
			}()
		}
	}
	if n, rang, ok := v.bloc.compter(cb, s); ok {
		v.ecrire(t, v.bloc, n, rang, "", cb, "", "")
	}
	if n, rang, ok := v.route.compter(cr, s); ok {
		v.ecrire(t, v.route, n, rang, v.defier(vhost, route), cr, vhost, route)
	}
	if n, rang, ok := v.vhost.compter(cv, s); ok {
		v.ecrire(t, v.vhost, n, rang, v.defier(vhost, ""), cv, vhost, "")
	}
}

// defier (#4085) : en auto, la route (vide = tout le vhost) passe sous défi pour les navigateurs sans laissez-passer ; rend l'action journalisée.
func (v *Volume) defier(vhost, route string) string {
	if v.Mode != "auto" || v.surcharge == nil {
		return ""
	}
	v.surcharge(vhost, route, volumeDureeSurcharge)
	return "DEFI_ROUTE"
}

// decider (#4084) : une SOURCE a dépassé. Rang 1 → DELAY 1 min ; rang 2 → CHALLENGE 10 min (un client sans page est seulement ralenti,
// MesuresWAF.Intercepte) ; rang 3 → CHALLENGE gardé et ligne `volume_excessif` au journal des menaces, que lit actord : le ban éventuel
// reste SA décision. En propose : la ligne de volume dit le rang, rien n'est appliqué.
func (v *Volume) decider(t time.Time, ip, vhost, chemin, ua string, n uint32, rang uint8, cle uint64) {
	action := ""
	if v.poser != nil {
		niveau, d := "DELAY", volumeDureeDelay
		if rang >= 2 {
			niveau, d = "CHALLENGE", volumeDureeChallenge
		}
		if v.poser(ip, niveau, "volume_excessif", d) {
			action = niveau
		}
		if rang >= 3 && v.signal != nil {
			v.signal(ThreatRecord{ClientIP: ip, Host: vhost, Method: "GET", Path: chemin, Category: "volume_excessif",
				Severity: "medium", RuleID: "volume-source-10s", Action: "detect", UA: ua, Mode: "detect",
				Signaux: map[string]int{"requetes_10s": int(n), "rang": int(rang)}})
			action += "+actord"
		}
	}
	v.ecrire(t, v.source, n, rang, action, cle, "", "")
}

func (v *Volume) ecrire(t time.Time, f *familleVolume, n uint32, rang uint8, action string, cle uint64, vhost, route string) {
	if v.journal == nil {
		return
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], cle)
	l, _ := json.Marshal(ligneVolume{TS: t.UTC().Format(time.RFC3339), Mode: v.Mode, Famille: f.nom, Fenetre: f.fenetre,
		Seuil: int(f.seuilA.Load()), Compte: n, Rang: rang, Action: action, Cle: hex.EncodeToString(b[:]), Vhost: vhost, Route: route})
	v.jmu.Lock()
	_, err := v.journal.Write(append(l, '\n'))
	v.jmu.Unlock()
	if err != nil {
		log.Printf("sbxwaf: volume — journal : %v", err)
	}
}

// EtatVolume : ce que lit le panneau (aucune clé, aucune adresse).
type EtatVolume struct {
	Mode    string                       `json:"mode"`
	Profil  string                       `json:"profil"`
	Seuils  VolumeSeuils                 `json:"seuils"`
	Depuis  string                       `json:"depuis"`
	EcritLe string                       `json:"ecrit_le"`
	Famille map[string]EtatFamilleVolume `json:"familles"`
}

type EtatFamilleVolume struct {
	Fenetre  int    `json:"fenetre_s"`
	Seuil    int    `json:"seuil"`
	Signaux  uint64 `json:"signaux"`
	Saturees uint64 `json:"saturations"`
	Saturee  bool   `json:"saturee"`
}

func (v *Volume) Etat() EtatVolume {
	t := v.maintenant()
	v.cfgMu.RLock()
	profil, seuils := v.Profil, v.seuils
	v.cfgMu.RUnlock()
	e := EtatVolume{Mode: v.Mode, Profil: profil, Seuils: seuils, Depuis: v.depuis.UTC().Format(time.RFC3339),
		EcritLe: t.UTC().Format(time.RFC3339), Famille: map[string]EtatFamilleVolume{}}
	for _, f := range []*familleVolume{v.source, v.bloc, v.route, v.vhost} {
		e.Famille[f.nom] = EtatFamilleVolume{Fenetre: f.fenetre, Seuil: int(f.seuilA.Load()), Signaux: f.signaux.Load(),
			Saturees: f.saturees.Load(), Saturee: f.saturee(t.Unix())}
	}
	return e
}

// EcrireEtat : écriture atomique (fichier temporaire puis renommage), 0640.
func (v *Volume) EcrireEtat(chemin string) error {
	b, err := json.MarshalIndent(v.Etat(), "", "  ")
	if err != nil {
		return err
	}
	tmp := chemin + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, chemin)
}

// journalAjout : écrivain qui ouvre le fichier en ajout, écrit et le referme à chaque appel (0640, sans suivre de lien).
type journalAjout string

func (j journalAjout) Write(b []byte) (int, error) {
	f, err := os.OpenFile(string(j), os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return 0, err
	}
	n, err := f.Write(b)
	if e := f.Close(); err == nil {
		err = e
	}
	return n, err
}
