// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// SBX Vivarium (#4675) — relais Tor TRANSPARENT en PASS-THROUGH PUR : dès que le robot établit une connexion vers une
// destination publique, le puits ouvre Tor vers CETTE destination (circuit ISOLÉ par C2) et splice les deux sens, SANS
// lire d'abord, SANS jouer le serveur, SANS rien fabriquer. Le vrai C2 est au bout (server-first capté). Plusieurs C2
// distincts sont relayés isolés. Deux plafonds durs (C2 distincts, tentatives Tor) + garde anti-balayage (dialogue bidi).
// Chemin réel sur gk6 : l'acceptant « autre-tcp » (19999, canal=false), jamais de CanalC2.

// bancTransparent : OrigDst renvoie les destinations d'origine du robot, dans l'ordre des connexions ; réglage
// transparent dans <Run>/c2.json. Pas de CanalC2 : on dialogue l'acceptant « autre-tcp », canal=false.
func bancTransparent(t *testing.T, id, reglage string, dests []string,
	tor func(context.Context, string, netip.AddrPort, string) (net.Conn, error)) *banc {
	var i atomic.Int64
	return nouveauBancAvec(t, id, func(b *banc) {
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) {
			n := int(i.Add(1) - 1)
			return netip.MustParseAddrPort(dests[min(n, len(dests)-1)]), nil
		}
		b.p.ContactsMin = 1 // tests historiques : relais dès le premier contact (la retente a ses propres tests)
		if tor != nil {
			b.p.ComposerTor = tor
		}
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(reglage), 0o644)
	})
}

// dialAcceptant : une connexion sur l'acceptant ; écrit envoi (éventuellement vide) puis lit une ligne.
func dialAcceptant(t *testing.T, b *banc, envoi string) string {
	t.Helper()
	c, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if envoi != "" {
		c.Write([]byte(envoi))
	}
	x, _ := bufio.NewReader(c).ReadString('\n')
	return x
}

// pipeEcho : faux C2 « robot-first » — répond « ORDRE <ligne> » à chaque ligne. Rend le côté amont (celui que
// ComposerTor rendrait). Dialogue bidirectionnel.
func pipeEcho() net.Conn {
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		r := bufio.NewReader(srv)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if _, e := srv.Write([]byte("ORDRE " + l)); e != nil {
				return
			}
		}
	}()
	return cli
}

// pipeBanner : faux C2 « server-first » — PARLE le premier (bannière), puis répond « ORDRE <ligne> ». Prouve que le
// hello du C2 revient au robot sans que le robot ait parlé d'abord.
func pipeBanner(banner string) net.Conn {
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		srv.Write([]byte(banner))
		r := bufio.NewReader(srv)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if _, e := srv.Write([]byte("ORDRE " + l)); e != nil {
				return
			}
		}
	}()
	return cli
}

// fauxSOCKSIsole : faux SOCKS de Tor qui EXIGE l'authentification nom/mot de passe (RFC 1929) — c'est l'isolation de
// flux Tor. Mémorise, par destination, le NOM d'isolation reçu (circuits.Store(dest, user)), pour vérifier que deux C2
// distincts ont des circuits distincts. Répond à la sonde estTor (« GET ») par la bannière de Tor.
func fauxSOCKSIsole(t *testing.T) (string, *sync.Map) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	circuits := &sync.Map{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 3)
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				if string(b) == "GET" {
					c.Write([]byte("HTTP/1.0 501 Tor is not an HTTP Proxy\r\n\r\n"))
					return
				}
				if b[0] != 5 || b[2] != 2 { // greeting {5,1,2} : nom/mot de passe obligatoire
					return
				}
				c.Write([]byte{5, 2})
				h := make([]byte, 2)
				if _, err := io.ReadFull(c, h); err != nil || h[0] != 1 {
					return
				}
				user := make([]byte, int(h[1]))
				io.ReadFull(c, user)
				pl := make([]byte, 1)
				io.ReadFull(c, pl)
				io.ReadFull(c, make([]byte, int(pl[0])))
				c.Write([]byte{1, 0}) // authentification acceptée
				req := make([]byte, 10)
				if _, err := io.ReadFull(c, req); err != nil || req[1] != 1 {
					return
				}
				dest := netip.AddrPortFrom(netip.AddrFrom4([4]byte(req[4:8])), uint16(req[8])<<8|uint16(req[9]))
				circuits.Store(dest.String(), string(user))
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				r := bufio.NewReader(c)
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					c.Write([]byte("ORDRE " + l))
				}
			}(c)
		}
	}()
	return ln.Addr().String(), circuits
}

// Plusieurs C2 distincts : chacun est relayé dans son PROPRE circuit Tor (nom d'isolation distinct), enregistré à part.
func TestRelaisTransparentMultiC2Isoles(t *testing.T) {
	socks, circuits := fauxSOCKSIsole(t)
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"` + socks + `","duree_max":5}}`
	dests := []string{"8.8.4.4:9111", "8.8.8.8:9222"}
	b := bancTransparent(t, "p-multi", reg, dests, nil) // ComposerTor réel : isolation par nom/mot de passe SOCKS
	if r := dialAcceptant(t, b, "AAAA\n"); r != "ORDRE AAAA\n" {
		t.Fatalf("C2 n°1 relayé : %q", r)
	}
	if r := dialAcceptant(t, b, "BBBB\n"); r != "ORDRE BBBB\n" {
		t.Fatalf("C2 n°2 relayé : %q", r)
	}
	lignes := attendreLignes(t, b.p, "p-multi", 2)
	relais := 0
	for _, l := range lignes {
		if l.Verdict == "relaye" && strings.HasPrefix(l.Raison, "c2_tor_transparent") {
			relais++
		}
	}
	if relais != 2 {
		t.Fatalf("deux C2 distincts relayés, vu %d : %+v", relais, lignes)
	}
	u1, _ := circuits.Load("8.8.4.4:9111")
	u2, _ := circuits.Load("8.8.8.8:9222")
	if u1 == nil || u2 == nil || u1 == u2 {
		t.Fatalf("circuits Tor non isolés : %v vs %v", u1, u2)
	}
	if u1 != isolationTor(netip.MustParseAddrPort("8.8.4.4:9111")) ||
		u2 != isolationTor(netip.MustParseAddrPort("8.8.8.8:9222")) {
		t.Fatalf("nom d'isolation inattendu : %v %v", u1, u2)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}

// Server-first : le vrai C2 parle le premier (bannière) ; le robot la reçoit sans avoir parlé, répond, dialogue bidi
// relayé de bout en bout. Prouve qu'aucune lecture préalable ni bannière locale n'est exigée.
func TestRelaisTransparentServerFirstCapte(t *testing.T) {
	tor := func(_ context.Context, _ string, dest netip.AddrPort, iso string) (net.Conn, error) {
		if iso == "" {
			t.Error("transparent : le circuit Tor doit être isolé (nom non vide)")
		}
		return pipeBanner("HELLO-C2\n"), nil
	}
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9058","duree_max":5}}`
	b := bancTransparent(t, "p-sf", reg, []string{"8.8.4.4:9111"}, tor)
	c, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	r := bufio.NewReader(c)
	if line, _ := r.ReadString('\n'); line != "HELLO-C2\n" { // reçu SANS avoir parlé
		t.Fatalf("server-first : le robot doit recevoir le hello du vrai C2 : %q", line)
	}
	c.Write([]byte("PONG\n")) // le robot répond : dialogue bidirectionnel
	c.Close()
	l := attendreLignes(t, b.p, "p-sf", 1)[0]
	e := lireEchange(t, b, "p-sf", l)
	if l.Verdict != "relaye" || !strings.HasPrefix(l.Raison, "c2_tor_transparent") || e.Mode != "relais_tor" ||
		e.Envoyes == 0 {
		t.Fatalf("server-first relayé de bout en bout : ligne %+v échange %+v", l, e)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}

// Balayage / Tor n'établit pas : rien relayé, aucun créneau de C2 consommé, aucun audit, AUCUNE réponse fabriquée ;
// et le créneau reste libre — un vrai C2 contacté ensuite est bien relayé.
func TestRelaisTransparentBalayageTorEchecNonRelaye(t *testing.T) {
	mort := netip.MustParseAddrPort("8.8.4.4:9111")
	tor := func(_ context.Context, _ string, dest netip.AddrPort, _ string) (net.Conn, error) {
		if dest == mort {
			return nil, ErrSocks // port fermé / C2 mort : Tor ne joint pas la destination
		}
		return pipeEcho(), nil
	}
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9058","duree_max":5}}`
	b := bancTransparent(t, "p-bal", reg, []string{mort.String(), "8.8.8.8:9222"}, tor)
	if r := dialAcceptant(t, b, "SCAN\n"); r != "" { // le puits ne répond JAMAIS à la place du C2
		t.Fatalf("balayage : aucune réponse fabriquée attendue, reçu %q", r)
	}
	l := attendreLignes(t, b.p, "p-bal", 1)[0]
	if l.Verdict != "puits" || !strings.HasPrefix(l.Raison, "c2_refus_") {
		t.Fatalf("Tor échoue : non relayé, pas d'audit : %+v", l)
	}
	// Créneau de C2 resté libre : le vrai C2 suivant est relayé.
	if r := dialAcceptant(t, b, "REAL\n"); r != "ORDRE REAL\n" {
		t.Fatalf("un balayage ne doit pas bloquer un vrai C2 : %q", r)
	}
	lignes := attendreLignes(t, b.p, "p-bal", 2)
	if lignes[1].Verdict != "relaye" {
		t.Fatalf("le vrai C2 doit être relayé : %+v", lignes[1])
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}

// Un C2 mort (Tor échoue) ne bloque pas les autres : le C2 suivant, joignable, est relayé normalement.
func TestRelaisTransparentC2MortNeBloquePas(t *testing.T) {
	mort := netip.MustParseAddrPort("8.8.4.4:9111")
	var appels atomic.Int64
	tor := func(_ context.Context, _ string, dest netip.AddrPort, _ string) (net.Conn, error) {
		appels.Add(1)
		if dest == mort {
			return nil, errors.New("C2 mort")
		}
		return pipeEcho(), nil
	}
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9058","duree_max":5}}`
	b := bancTransparent(t, "p-mort", reg, []string{mort.String(), "9.9.9.9:9333"}, tor)
	dialAcceptant(t, b, "X\n") // C2 mort : contenu
	if r := dialAcceptant(t, b, "VIVE\n"); r != "ORDRE VIVE\n" {
		t.Fatalf("C2 vivant relayé malgré un C2 mort avant : %q", r)
	}
	if appels.Load() != 2 {
		t.Fatalf("chaque C2 tenté indépendamment : %d", appels.Load())
	}
	lignes := attendreLignes(t, b.p, "p-mort", 2)
	if lignes[0].Verdict != "puits" || lignes[1].Verdict != "relaye" {
		t.Fatalf("mort contenu, vivant relayé : %+v", lignes)
	}
}

// Tor indisponible (SOCKS absent) : repli de CONNECTIVITÉ seulement, AUCUNE émulation de C2 — le puits ne répond pas à
// la place du C2 (mode « rien »). Le robot n'obtient aucune réponse, rien ne sort en clair.
func TestRelaisTransparentTorIndisponibleContenu(t *testing.T) {
	old := acceptantDelai
	acceptantDelai = 400 * time.Millisecond
	defer func() { acceptantDelai = old }()
	reg := `{"reponse":"echo","relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:1","duree_max":5}}`
	b := bancTransparent(t, "p-ti", reg, []string{"8.8.4.4:9111"}, nil) // socks injoignable
	if r := dialAcceptant(t, b, "HELLO\n"); r != "" {                   // JAMAIS d'écho : le puits ne joue pas le C2
		t.Fatalf("Tor indisponible : aucune réponse fabriquée, reçu %q", r)
	}
	l := attendreLignes(t, b.p, "p-ti", 1)[0]
	e := lireEchange(t, b, "p-ti", l)
	if l.Verdict != "puits" || e.Mode != "simulateur" || e.Reponse != ReponseRien ||
		!strings.HasPrefix(e.Relais, "refus_") || b.sorties.Load() != 0 {
		t.Fatalf("repli de connectivité sans émulation attendu : ligne %+v échange %+v", l, e)
	}
}

// Destination privée : jamais transparente (Permise faux), jamais de Tor.
func TestRelaisTransparentDestPriveeRefusee(t *testing.T) {
	var appels atomic.Int64
	tor := func(_ context.Context, _ string, _ netip.AddrPort, _ string) (net.Conn, error) {
		appels.Add(1)
		return nil, errors.New("jamais")
	}
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9058"}}`
	b := bancTransparent(t, "p-priv", reg, []string{"192.168.1.5:9111"}, tor)
	dialAcceptant(t, b, "XXXX\n")
	attendreLignes(t, b.p, "p-priv", 1)
	if appels.Load() != 0 {
		t.Fatalf("destination privée relayée par Tor : %d", appels.Load())
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie pour une destination privée")
	}
}

// Les deux plafonds durs par passage, au niveau des compteurs (sans réseau) : tentatives Tor et C2 distincts retenus ;
// compteur par destination distincte (reconnexion = pas de nouveau budget), un C2 nouveau au-delà du plafond refusé.
func TestTransparentPlafonds(t *testing.T) {
	p := &Puits{etats: map[string]*etatPassage{}}
	// Tentatives Tor : TransparentTentativesMax au plus.
	for i := 0; i < TransparentTentativesMax; i++ {
		if !p.tenterTransparent("p1") {
			t.Fatalf("tentative %d refusée avant le plafond", i)
		}
	}
	if p.tenterTransparent("p1") {
		t.Fatal("au-delà du plafond de tentatives : contenu, jamais de Tor")
	}
	if !p.tenterTransparent("p2") {
		t.Fatal("un autre passage a son propre budget de tentatives")
	}
	// C2 distincts : TransparentC2Max retenus, puis un C2 NOUVEAU est contenu ; une reconnexion ne reconsomme rien.
	q := &Puits{etats: map[string]*etatPassage{}}
	var dests []netip.AddrPort
	for i := 0; i < TransparentC2Max; i++ {
		d := netip.AddrPortFrom(netip.AddrFrom4([4]byte{8, 8, 8, byte(i)}), 9000)
		dests = append(dests, d)
		if !q.placeTransparent("p", d) || !q.retenirTransparent("p", d) {
			t.Fatalf("C2 distinct %d doit être retenu", i)
		}
	}
	neuf := netip.AddrPortFrom(netip.AddrFrom4([4]byte{8, 8, 8, 200}), 9000)
	if q.placeTransparent("p", neuf) {
		t.Fatal("C2 nouveau au-delà du plafond : contenu AVANT Tor")
	}
	if q.retenirTransparent("p", neuf) {
		t.Fatal("C2 nouveau au-delà du plafond : jamais retenu")
	}
	if !q.placeTransparent("p", dests[0]) || !q.retenirTransparent("p", dests[0]) {
		t.Fatal("reconnexion d'un C2 déjà retenu : toujours relayée, sans nouveau budget")
	}
}

// transparentPermis : destination publique obligatoire ; avec C2Autorise (DeviceLab), autorisation root de mode
// « transparent » SANS destination fixe ; un fichier de mode « relais » (destination fixe) n'autorise jamais le transparent.
func TestTransparentPermisAutorisationRoot(t *testing.T) {
	dir := t.TempDir()
	var vus []string
	p := &Puits{etats: map[string]*etatPassage{}, C2Autorise: dir,
		Log: func(f string, a ...any) { vus = append(vus, f) }}
	dest := netip.MustParseAddrPort("8.8.4.4:4444")
	r := &ReglageRelais{Actif: true, Mode: ModeRelaisTransparent, Socks: "127.0.0.1:9059"}
	id := "20261211120000-0123abcd"
	ecrire := func(passage, mode, d string) {
		os.WriteFile(filepath.Join(dir, "c2-autorise-"+id+".json"),
			[]byte(`{"passage":"`+passage+`","destination":"`+d+`","mode":"`+mode+`"}`), 0o640)
	}
	// Destination privée : jamais, même armé.
	ecrire(id, "transparent", "")
	if p.transparentPermis(id, netip.MustParseAddrPort("10.0.0.9:4444"), r) {
		t.Fatal("destination privée : jamais transparente")
	}
	// Autorisation absente.
	os.Remove(filepath.Join(dir, "c2-autorise-"+id+".json"))
	if p.transparentPermis(id, dest, r) {
		t.Fatal("autorisation root absente : refus")
	}
	// Mode « relais » (destination fixe) : n'autorise pas le transparent.
	ecrire(id, "relais", dest.String())
	if p.transparentPermis(id, dest, r) {
		t.Fatal("autorisation de mode « relais » : n'autorise jamais le transparent")
	}
	// Autre passage.
	ecrire("20261211110000-ffffffff", "transparent", "")
	if p.transparentPermis(id, dest, r) {
		t.Fatal("autorisation d'un autre passage : refus")
	}
	// Mode « transparent », passage courant, aucune destination fixe : autorisé.
	ecrire(id, "transparent", "")
	if !p.transparentPermis(id, dest, r) {
		t.Fatal("autorisation transparente du passage courant : relais")
	}
	// Lien symbolique : jamais suivi.
	cible := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(cible, []byte(`{"passage":"`+id+`","mode":"transparent"}`), 0o640)
	os.Remove(filepath.Join(dir, "c2-autorise-"+id+".json"))
	os.Symlink(cible, filepath.Join(dir, "c2-autorise-"+id+".json"))
	if p.transparentPermis(id, dest, r) {
		t.Fatal("lien symbolique : jamais suivi")
	}
	if len(vus) == 0 {
		t.Fatal("refus non journalisés")
	}
	// Mode autre que transparent : transparentPermis faux quel que soit le fichier.
	if p.transparentPermis(id, dest, &ReglageRelais{Actif: true, Mode: ModeRelaisPassage, Socks: "127.0.0.1:9059"}) {
		t.Fatal("transparentPermis ne vaut que pour le mode transparent")
	}
}

// reglageC2 : mode transparent lu de c2.json, sans destination ni liste (la cible est décidée au runtime).
func TestReglageC2Transparent(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FichierReglageC2),
		[]byte(`{"reponse":"echo","relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9058","vivant":["8.8.8.8:80"]}}`), 0o640)
	p := &Puits{Run: dir}
	r := p.reglageC2()
	if r.Relais == nil || r.Relais.Mode != ModeRelaisTransparent || r.Relais.Destination != "" ||
		len(r.Relais.Destinations) != 0 {
		t.Fatalf("réglage transparent : pas de destination ni liste : %+v", r.Relais)
	}
}

// #4666 : une destination n'atteint Tor qu'une fois retentée ; un balayage (un contact par cible) n'use aucune
// tentative ; la table des destinations est bornée ; un C2 déjà retenu passe toujours.
func TestTransparentRetente(t *testing.T) {
	p := &Puits{etats: map[string]*etatPassage{}}
	c2 := netip.MustParseAddrPort("85.1.2.3:25565")
	if ok, _ := p.retenteTransparent("p", c2); ok {
		t.Fatal("premier contact : contenu, jamais de Tor")
	}
	if ok, _ := p.retenteTransparent("p", c2); !ok {
		t.Fatal("second contact de la même destination : Tor permis")
	}
	for i := 0; i < 50; i++ {
		d := netip.AddrPortFrom(netip.AddrFrom4([4]byte{11, 0, byte(i), 1}), uint16(1000+i))
		if ok, _ := p.retenteTransparent("p", d); ok {
			t.Fatalf("cible de balayage %d (un seul contact) : jamais de Tor", i)
		}
	}
	if p.etat("p").relaisTentatives != 0 {
		t.Fatal("la garde de retente ne consomme aucune tentative Tor")
	}
	q := &Puits{etats: map[string]*etatPassage{}}
	for i := 0; i < TransparentVusMax; i++ {
		q.retenteTransparent("p", netip.AddrPortFrom(netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), 1}), 80))
	}
	neuf := netip.MustParseAddrPort("12.0.0.1:80")
	if ok, plein := q.retenteTransparent("p", neuf); ok || !plein {
		t.Fatal("table pleine : une destination nouvelle n'est jamais relayée")
	}
	if len(q.etat("p").relaisVus) != TransparentVusMax {
		t.Fatal("table des destinations bornée")
	}
	r := &Puits{etats: map[string]*etatPassage{}}
	r.retenirTransparent("p", c2)
	if ok, _ := r.retenteTransparent("p", c2); !ok {
		t.Fatal("C2 déjà retenu : reconnexion relayée dès le premier contact")
	}
}

// #4666 : bout en bout, seuil réel : premier contact contenu (aucune réponse, raison premier_contact), le second relayé.
func TestRelaisTransparentRetenteBoutEnBout(t *testing.T) {
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9","duree_max":5}}`
	b := bancTransparent(t, "p-retente", reg, []string{"8.8.4.4:9111"},
		func(context.Context, string, netip.AddrPort, string) (net.Conn, error) { return pipeEcho(), nil })
	b.p.ContactsMin = 0 // seuil réel
	if r := dialAcceptant(t, b, "AAAA\n"); r != "" {
		t.Fatalf("premier contact : aucune réponse fabriquée, rien relayé : %q", r)
	}
	if r := dialAcceptant(t, b, "BBBB\n"); r != "ORDRE BBBB\n" {
		t.Fatalf("second contact : relayé vers le vrai C2 : %q", r)
	}
	lignes := attendreLignes(t, b.p, "p-retente", 2)
	// Ordre des lignes non garanti : chaque ligne s'écrit à la FIN de sa connexion (le 1er contact peut finir après).
	premier, relaye := false, false
	for _, l := range lignes {
		premier = premier || strings.HasPrefix(l.Raison, "c2_transparent_premier_contact_")
		relaye = relaye || l.Verdict == "relaye"
	}
	if !premier || !relaye {
		t.Fatalf("raisons attendues premier_contact et relaye : %+v", lignes)
	}
}
