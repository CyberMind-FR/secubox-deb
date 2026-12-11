// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// SBX Vivarium (#4675) — relais Tor TRANSPARENT : la connexion que le robot établit RÉELLEMENT est relayée dès le 1er
// passage, sur l'acceptant (19999, canal=false, le seul écouteur câblé sur le banc). Tor n'est composé QU'APRÈS avoir
// vu des octets du robot ; un balayage / une connexion muette n'atteint jamais Tor ; un seul C2 par passage.

// bancTransparent : OrigDst fixe (la destination d'origine du robot), réglage transparent dans <Run>/c2.json. Pas de
// CanalC2 : on dialogue l'acceptant « autre-tcp », canal=false — le chemin réel sur gk6.
func bancTransparent(t *testing.T, id, reglage, dest string,
	tor func(context.Context, string, netip.AddrPort) (net.Conn, error)) *banc {
	return nouveauBancAvec(t, id, func(b *banc) {
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort(dest), nil }
		if tor != nil {
			b.p.ComposerTor = tor
		}
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(reglage), 0o644)
	})
}

func dialAcceptant(t *testing.T, b *banc, envoi string) string {
	t.Helper()
	c, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	c.Write([]byte(envoi))
	x, _ := bufio.NewReader(c).ReadString('\n')
	return x
}

// Échange vivant : le robot émet des octets → Tor composé, deux sens relayés et enregistrés (comme les autres modes).
func TestRelaisTransparentEtabliRelaye(t *testing.T) {
	socks, demande := fauxSOCKS(t)
	reg := `{"reponse":"echo","relais":{"actif":true,"mode":"transparent","socks":"` + socks + `","duree_max":5,"octets_max":4096}}`
	b := bancTransparent(t, "p-tr", reg, "8.8.4.4:9111", nil) // ComposerTor réel vers le faux SOCKS local
	if r := dialAcceptant(t, b, "REGISTER arm\n"); r != "ORDRE REGISTER arm\n" {
		t.Fatalf("le robot doit recevoir la réponse du vrai C2 (relayé) : %q", r)
	}
	if demande.Load() != netip.MustParseAddrPort("8.8.4.4:9111") {
		t.Fatalf("destination relayée par Tor : %v (doit être celle du robot)", demande.Load())
	}
	l := attendreLignes(t, b.p, "p-tr", 1)[0]
	e := lireEchange(t, b, "p-tr", l)
	if l.Verdict != "relaye" || !strings.HasPrefix(l.Raison, "c2_tor_transparent") || e.Mode != "relais_tor" ||
		e.Relais != "ok" || e.Recus == 0 || e.Envoyes == 0 {
		t.Fatalf("relais transparent établi : ligne %+v échange %+v", l, e)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}

// Balayage / connexion muette : aucun octet du robot → JAMAIS de Tor, aucun créneau, verdict « balayage », rien sorti.
func TestRelaisTransparentBalayageJamaisDeTor(t *testing.T) {
	old := acceptantDelai
	acceptantDelai = 300 * time.Millisecond
	defer func() { acceptantDelai = old }()
	var appels atomic.Int64
	tor := func(context.Context, string, netip.AddrPort) (net.Conn, error) {
		appels.Add(1)
		return nil, errors.New("jamais appelé")
	}
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9050"}}`
	b := bancTransparent(t, "p-bal", reg, "8.8.4.4:9111", tor)
	c, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond) // laisse le puits accepter puis tenter la lecture du premier octet
	c.Close()                          // rien envoyé : EOF → premier paquet vide
	l := attendreLignes(t, b.p, "p-bal", 1)[0]
	if appels.Load() != 0 {
		t.Fatalf("Tor composé pour un balayage : %d appel(s)", appels.Load())
	}
	if l.Verdict != "puits" || !strings.Contains(l.Raison, "transparent_balayage") {
		t.Fatalf("balayage attendu : %+v", l)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie pour un balayage")
	}
}

// Un seul C2 par passage (TransparentMax = 1) : la 1re connexion vivante est relayée, la 2de reste au simulateur.
func TestRelaisTransparentUnSeulC2ParPassage(t *testing.T) {
	socks, _ := fauxSOCKS(t)
	reg := `{"reponse":"ligne","relais":{"actif":true,"mode":"transparent","socks":"` + socks + `","duree_max":5}}`
	b := bancTransparent(t, "p-un", reg, "8.8.4.4:9111", nil)
	if r := dialAcceptant(t, b, "AAAA\n"); r != "ORDRE AAAA\n" {
		t.Fatalf("1re connexion : relayée attendue : %q", r)
	}
	attendreLignes(t, b.p, "p-un", 1)
	// 2de connexion vivante : créneau déjà pris → simulateur (réponse « ligne » = \n), jamais un second C2 relayé.
	if r := dialAcceptant(t, b, "BBBB\n"); r != "\n" {
		t.Fatalf("2de connexion : simulateur attendu (un seul C2 par passage) : %q", r)
	}
	lignes := attendreLignes(t, b.p, "p-un", 2)
	relais := 0
	for _, l := range lignes {
		if l.Verdict == "relaye" {
			relais++
		}
	}
	if relais != 1 {
		t.Fatalf("exactement un flux relayé par passage, vu %d : %+v", relais, lignes)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}

// Destination privée : jamais transparente (Permise faux), jamais de Tor ; le simulateur répond.
func TestRelaisTransparentDestPriveeRefusee(t *testing.T) {
	var appels atomic.Int64
	tor := func(context.Context, string, netip.AddrPort) (net.Conn, error) {
		appels.Add(1)
		return nil, errors.New("jamais")
	}
	reg := `{"reponse":"echo","relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9050"}}`
	b := bancTransparent(t, "p-priv", reg, "192.168.1.5:9111", tor)
	if r := dialAcceptant(t, b, "XXXX\n"); r != "XXXX\n" { // echo du simulateur
		t.Fatalf("destination privée : simulateur attendu : %q", r)
	}
	attendreLignes(t, b.p, "p-priv", 1)
	if appels.Load() != 0 {
		t.Fatalf("destination privée relayée par Tor : %d", appels.Load())
	}
}

// Tor indisponible : repli simulateur, jamais en clair ; le premier envoi du robot n'est pas perdu (rejoué).
func TestRelaisTransparentTorIndisponibleSimulateur(t *testing.T) {
	reg := `{"reponse":"echo","relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:1"}}`
	b := bancTransparent(t, "p-ti", reg, "8.8.4.4:9111", nil)
	if r := dialAcceptant(t, b, "HELLO\n"); r != "HELLO\n" { // echo, le premier envoi est rejoué au simulateur
		t.Fatalf("Tor indisponible : simulateur (echo) attendu : %q", r)
	}
	l := attendreLignes(t, b.p, "p-ti", 1)[0]
	e := lireEchange(t, b, "p-ti", l)
	if l.Verdict != "puits" || e.Mode != "simulateur" || !strings.HasPrefix(e.Relais, "refus_") || b.sorties.Load() != 0 {
		t.Fatalf("repli simulateur attendu : ligne %+v échange %+v", l, e)
	}
}

// prendreTransparent : un seul créneau (TransparentMax) par passage, jamais plus ; passages distincts indépendants.
func TestPrendreTransparentPlafond(t *testing.T) {
	p := &Puits{etats: map[string]*etatPassage{}}
	if !p.prendreTransparent("p1") || p.prendreTransparent("p1") {
		t.Fatal("un seul créneau transparent par passage")
	}
	if !p.prendreTransparent("p2") {
		t.Fatal("un autre passage a son propre créneau")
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
