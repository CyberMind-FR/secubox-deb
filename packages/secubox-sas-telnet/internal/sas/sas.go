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
	if !ecrire("\r\n" + Nom(s.Conf.Decor) + " login: ") {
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
		connecte = s.accepter(src, user)
		j.Ecrire(journal.Evenement{Type: "login", Utilisateur: user, MotDePasse: mdp, Accepte: connecte})
		if !connecte {
			s.Pause(time.Duration(300+aleatoire(700)) * time.Millisecond)
			if !ecrire("\r\nLogin incorrect\r\n" + Nom(s.Conf.Decor) + " login: ") {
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
	if !ecrire("\r\n\r\nBusyBox v1.24.1 (2019-07-08 10:21:43 CST) built-in shell (ash)\r\n\r\n" + sh.Invite()) {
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
