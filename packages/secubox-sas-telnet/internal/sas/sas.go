// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package sas : la session telnet du sas (#4396) — plafonds, connexion simulée, boucle de commandes, capture.
// Rien ici n'ouvre de connexion sortante ni n'exécute de processus (test dans internal/garde).
package sas

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/arriereplan"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/conf"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/journal"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/telnet"
)

// MaxJournal : plafond d'un fichier de session.
const MaxJournal = 256 * 1024

// Serveur porte les plafonds partagés.
type Serveur struct {
	Conf    conf.Config
	Capture string     // dossier des sessions ; vide = pas d'écriture (tests)
	Sonde   netip.Addr // adresse de l'hôte (informative : une connexion muette ne laisse aucun fichier)
	Maint   func() time.Time
	Ouvrir  func(nom string) (io.WriteCloser, error)
	Pause   func(time.Duration)
	mu      sync.Mutex
	actives int
	parSrc  map[netip.Addr]int
	essais  map[netip.Addr]*essai
}

type essai struct {
	n, seuil int
	vu       time.Time
}

// Nouveau crée un serveur.
func Nouveau(c conf.Config, capture string, sonde netip.Addr) *Serveur {
	s := &Serveur{Conf: c, Capture: capture, Sonde: sonde, parSrc: map[netip.Addr]int{},
		essais: map[netip.Addr]*essai{}, Maint: time.Now, Pause: time.Sleep}
	s.Ouvrir = s.ouvrirFichier
	return s
}

func aleatoire(n int64) int64 {
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return 0
	}
	return v.Int64()
}

func identifiant() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// prendre réserve une place ; false = plafond atteint.
func (s *Serveur) prendre(src netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.actives >= s.Conf.SessionsMax || s.parSrc[src] >= s.Conf.SessionsParSource {
		return false
	}
	s.actives++
	s.parSrc[src]++
	return true
}

func (s *Serveur) rendre(src netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actives--
	if s.parSrc[src]--; s.parSrc[src] <= 0 {
		delete(s.parSrc, src)
	}
}

// accepter : identifiants acceptés quand la SOURCE a fait assez d'essais (1 à 3, tiré par source). Un robot de type
// Mirai essaie un couple par connexion : le compteur doit survivre à la connexion.
// CouplesCourants : identifiants des listes Mirai et dérivées, acceptés au premier essai en banzaï.
var CouplesCourants = map[string]bool{
	"root/xc3511": true, "root/vizxv": true, "root/admin": true, "admin/admin": true, "root/888888": true,
	"root/xmhdipc": true, "root/default": true, "root/juantech": true, "root/123456": true, "root/54321": true,
	"support/support": true, "root/": true, "admin/password": true, "root/root": true, "root/12345": true,
	"user/user": true, "admin/": true, "root/pass": true, "admin/admin1234": true, "root/1111": true,
	"admin/smcadmin": true, "admin/1111": true, "root/666666": true, "root/password": true, "root/1234": true,
	"root/klv123": true, "Administrator/admin": true, "service/service": true, "supervisor/supervisor": true,
	"guest/guest": true, "guest/12345": true, "admin1/password": true, "administrator/1234": true, "666666/666666": true,
	"888888/888888": true, "ubnt/ubnt": true, "root/klv1234": true, "root/Zte521": true, "root/hi3518": true,
	"root/jvbzd": true, "root/anko": true, "root/zlxx.": true, "root/7ujMko0vizxv": true, "root/7ujMko0admin": true,
	"root/system": true, "root/ikwb": true, "root/dreambox": true, "root/user": true, "root/realtek": true,
	"root/00000000": true, "admin/1111111": true, "admin/1234": true, "admin/12345": true, "admin/54321": true,
	"admin/123456": true, "admin/7ujMko0admin": true, "admin/pass": true, "admin/meinsm": true, "tech/tech": true,
	"mother/fucker": true, "default/": true, "default/default": true, "telnetadmin/telnetadmin": true,
}

// Decors : bannières et noms d'hôte de DVR et caméras ; texte seulement, aucun binaire.
var Decors = []struct{ Nom, BusyBox string }{
	{"(none)", "BusyBox v1.24.1 (2019-07-08 10:21:43 CST) built-in shell (ash)"},
	{"dvrdvs", "BusyBox v1.12.1 (2015-03-11 17:44:30 CST) built-in shell (ash)"},
	{"HiIpcam", "BusyBox v1.16.1 (2016-09-26 14:12:09 CST) built-in shell (ash)"},
	{"IPCAM", "BusyBox v1.20.2 (2017-05-22 09:31:57 CST) built-in shell (ash)"},
	{"NVR", "BusyBox v1.22.1 (2018-11-02 16:05:12 CST) built-in shell (ash)"},
	{"hikvision", "BusyBox v1.19.3 (2016-01-18 11:20:44 CST) built-in shell (ash)"},
}

func (s *Serveur) accepter(src netip.Addr, user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	maint := s.Maint()
	for a, e := range s.essais {
		if maint.Sub(e.vu) > time.Hour {
			delete(s.essais, a)
		}
	}
	if len(s.essais) > 4096 {
		s.essais = map[netip.Addr]*essai{}
	}
	e := s.essais[src]
	if e == nil {
		e = &essai{seuil: 1 + int(aleatoire(3))}
		s.essais[src] = e
	}
	e.vu = maint
	if user == "" {
		return false
	}
	e.n++
	return e.n >= e.seuil
}

func (s *Serveur) ouvrirFichier(nom string) (io.WriteCloser, error) {
	d := filepath.Join(s.Capture, "sessions")
	if err := os.MkdirAll(d, 0o750); err != nil {
		return nil, err
	}
	s.purger(d)
	return os.OpenFile(filepath.Join(d, nom), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
}

// purger : au-delà de 80 % du système de fichiers de capture, le quart le plus ancien des sessions part.
func (s *Serveur) purger(d string) {
	var st syscall.Statfs_t
	if syscall.Statfs(d, &st) != nil || st.Blocks == 0 {
		return
	}
	if float64(st.Bavail)/float64(st.Blocks) > 0.2 {
		return
	}
	ent, err := os.ReadDir(d)
	if err != nil {
		return
	}
	sort.Slice(ent, func(i, j int) bool { return ent[i].Name() < ent[j].Name() })
	for i := 0; i < len(ent)/4+1 && i < len(ent); i++ {
		if ent[i].Type().IsRegular() {
			_ = os.Remove(filepath.Join(d, ent[i].Name()))
		}
	}
}

// paresseux garde les écritures en mémoire tant que la session n'a rien envoyé.
type paresseux struct {
	ouvrir func() io.WriteCloser
	f      io.WriteCloser
	tampon []byte
}

func (p *paresseux) activer() {
	if p.f != nil {
		return
	}
	p.f = p.ouvrir()
	_, _ = p.f.Write(p.tampon)
	p.tampon = nil
}

func (p *paresseux) Write(b []byte) (int, error) {
	if p.f != nil {
		return p.f.Write(b)
	}
	if len(p.tampon) < 64*1024 {
		p.tampon = append(p.tampon, b...)
	}
	return len(b), nil
}

func (p *paresseux) Close() error {
	if p.f != nil {
		return p.f.Close()
	}
	return nil
}

type rien struct{}

func (rien) Write(b []byte) (int, error) { return len(b), nil }
func (rien) Close() error                { return nil }

// Servir traite une connexion jusqu'à sa fin.
func (s *Serveur) Servir(c net.Conn) {
	defer c.Close()
	// Défense en profondeur : une panique de l'émulateur ne fait tomber que cette session.
	defer func() { _ = recover() }()
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return
	}
	src := ap.Addr().Unmap()
	debut := s.Maint()
	fin := debut.Add(s.Conf.DureeMax)
	_ = c.SetDeadline(fin)
	if !s.prendre(src) {
		return // plafond : fermeture sans un octet
	}
	defer s.rendre(src)

	id := debut.UTC().Format("20060102T150405Z") + "-" + identifiant()
	// Fichier ouvert PARESSEUSEMENT, à la première ligne reçue : une connexion muette (sonde de l'hôte, balayage)
	// ne laisse aucun fichier.
	w := &paresseux{ouvrir: func() io.WriteCloser {
		if s.Capture == "" {
			return rien{}
		}
		f, err := s.Ouvrir(id + ".jsonl")
		if err != nil {
			return rien{}
		}
		return f
	}}
	defer w.Close()
	j := journal.Nouveau(w, id, MaxJournal)
	j.Maint = s.Maint
	j.Ecrire(journal.Evenement{Type: "debut", Src: src.String(), SrcPort: int(ap.Port()), Decor: s.Conf.Decor})
	motif := "fermeture"
	defer func() { j.Ecrire(journal.Evenement{Type: "fin", Motif: motif}) }()

	l := telnet.NouveauLecteur(c, 4096)
	lire := func() (string, bool) {
		d := s.Maint().Add(s.Conf.Inactivite)
		if d.After(fin) {
			d = fin
		}
		_ = c.SetReadDeadline(d)
		ligne, err := l.Ligne()
		if err == nil || ligne != "" {
			w.activer()
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				motif = "delai"
			}
			return ligne, false
		}
		return ligne, true
	}
	ecrire := func(t string) bool { _, err := c.Write([]byte(t)); return err == nil }

	// Connexion simulée : trois tentatives par connexion au plus.
	nom, banniere := Nom(s.Conf.Decor), "BusyBox v1.24.1 (2019-07-08 10:21:43 CST) built-in shell (ash)"
	if s.Conf.Mode == conf.ModeBanzai {
		d := Decors[aleatoire(int64(len(Decors)))]
		nom, banniere = d.Nom, d.BusyBox
	}
	if !ecrire("\r\n" + nom + " login: ") {
		return
	}
	connecte := false
	for i := 0; i < 3 && !connecte; i++ {
		user, ok := lire()
		if !ok {
			return
		}
		if !ecrire("Password: ") {
			return
		}
		mdp, ok := lire()
		if !ok {
			return
		}
		connecte = s.accepter(src, user) || (s.Conf.Mode == conf.ModeBanzai && CouplesCourants[user+"/"+mdp])
		j.Ecrire(journal.Evenement{Type: "login", Utilisateur: user, MotDePasse: mdp, Accepte: connecte})
		if !connecte {
			s.Pause(time.Duration(300+aleatoire(700)) * time.Millisecond)
			if !ecrire("\r\nLogin incorrect\r\n" + nom + " login: ") {
				return
			}
		}
	}
	if !connecte {
		motif = "login_refuse"
		return
	}
	sh, err := arriereplan.Ouvrir(s.Conf.ArrierePlan, s.Conf.Decor)
	if err != nil {
		motif = "arriere_plan_indisponible"
		return
	}
	if !ecrire("\r\n\r\n" + banniere + "\r\n\r\n" + sh.Invite()) {
		return
	}
	for n := 0; n < s.Conf.CommandesMax; n++ {
		ligne, ok := lire()
		if !ok {
			return
		}
		r := sh.Executer(ligne)
		j.Ecrire(journal.Evenement{Type: "commande", Commande: ligne, Reponse: r.Sortie, IoC: r.IoC})
		if r.Fermer {
			motif = "sortie"
			return
		}
		if !ecrire(r.Sortie + sh.Invite()) {
			return
		}
	}
	motif = "commandes_max"
}

// Nom d'hôte affiché selon le décor.
func Nom(decor string) string {
	if decor == "mips" {
		return "DVR"
	}
	return "(none)"
}
