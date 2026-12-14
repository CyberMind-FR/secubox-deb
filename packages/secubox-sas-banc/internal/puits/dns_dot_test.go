// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// bancDoT : relais transparent armé sur le banc, le robot vise 9.9.9.9:853 ; résolution Tor simulée.
func bancDoT(t *testing.T, id string) *banc {
	t.Helper()
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9050","duree_max":5}}`
	b := bancTransparent(t, id, reg, []string{"9.9.9.9:853"},
		func(context.Context, string, netip.AddrPort, string) (net.Conn, error) { return pipeEcho(), nil })
	b.p.SurBanc = true
	b.p.ResoudreTor = func(_ context.Context, _, nom string) (netip.Addr, error) {
		if nom == "cnc.exemple.xyz" {
			return netip.MustParseAddr("93.184.216.34"), nil
		}
		return netip.Addr{}, ErrSocks
	}
	return b
}

// questionDoT : une requête A sur une connexion TLS (préfixe de longueur), rend l'adresse répondue.
func questionDoT(t *testing.T, c net.Conn, nom string) netip.Addr {
	t.Helper()
	q := requeteDNS(nom, 1)
	var lg [2]byte
	binary.BigEndian.PutUint16(lg[:], uint16(len(q)))
	if _, err := c.Write(append(lg[:], q...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, lg[:]); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, binary.BigEndian.Uint16(lg[:]))
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	return adresseRendue(t, rep)
}

func TestDoTInterceptéRésoluParTor(t *testing.T) {
	b := bancDoT(t, "p-dot")
	brut, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	brut.SetDeadline(time.Now().Add(10 * time.Second))
	c := tls.Client(brut, &tls.Config{InsecureSkipVerify: true, ServerName: "dns.quad9.net"}) //nolint:gosec // robot qui ne vérifie pas
	defer c.Close()
	if a := questionDoT(t, c, "cnc.exemple.xyz"); a != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("DoT intercepté : vraie adresse par Tor attendue, %v", a)
	}
	if a := questionDoT(t, c, "inconnu.exemple.xyz"); a != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("échec Tor : l'adresse du puits, %v", a)
	}
	c.Close()
	lignes := attendreLignes(t, b.p, "p-dot", 3)
	vu := map[string]string{}
	for _, l := range lignes {
		vu[l.Dest+"|"+l.Raison] = l.Verdict
	}
	if vu["cnc.exemple.xyz|dns_tor"] != "relaye" || vu["inconnu.exemple.xyz|dns_tor_echec"] != "puits" {
		t.Fatalf("noms du DoT journalisés : %+v", lignes)
	}
	trouve := false
	for _, l := range lignes {
		if l.Proto == "tcp" && strings.HasPrefix(l.Raison, "c2_dot_intercepte_") {
			trouve = true
		}
	}
	if !trouve {
		t.Fatalf("connexion DoT journalisée comme interceptée : %+v", lignes)
	}
}

func TestDoTCertificatRefuséPuisRelayé(t *testing.T) {
	b := bancDoT(t, "p-dot-refus")
	brut, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	brut.SetDeadline(time.Now().Add(10 * time.Second))
	c := tls.Client(brut, &tls.Config{ServerName: "dns.quad9.net"}) // robot qui VÉRIFIE le certificat
	if err := c.Handshake(); err == nil {
		t.Fatal("un robot qui vérifie doit refuser le certificat du puits")
	}
	c.Close()
	attendreLignes(t, b.p, "p-dot-refus", 1)
	// Reconnexion : plus d'interception, relais transparent normal (ici le faux C2 en écho).
	if r := dialAcceptant(t, b, "HELLO\n"); r != "ORDRE HELLO\n" {
		t.Fatalf("après un refus, la reconnexion part par le relais transparent : %q", r)
	}
	l := attendreLignes(t, b.p, "p-dot-refus", 2)
	if !strings.HasPrefix(l[0].Raison, "c2_dot_refus_") || l[1].Verdict != "relaye" {
		t.Fatalf("refus puis relais attendus : %+v / %+v", l[0], l[1])
	}
}

func TestDoTNonArméRelaisInchangé(t *testing.T) {
	b := bancDoT(t, "p-dot-hors")
	b.p.SurBanc = false // hors banc : jamais d'interception ni de résolution Tor
	if r := dialAcceptant(t, b, "HELLO\n"); r != "ORDRE HELLO\n" {
		t.Fatalf("hors banc : comportement transparent inchangé : %q", r)
	}
	if l := attendreLignes(t, b.p, "p-dot-hors", 1); l[0].Verdict != "relaye" {
		t.Fatalf("hors banc : relais transparent normal, jamais d'interception : %+v", l[0])
	}
}

// Entrées hostiles : longueur 0 ou > 4096 ferment la connexion ; au plus dotRequetesMax requêtes servies.
func TestDoTEntréesHostiles(t *testing.T) {
	for _, lg := range []uint16{0, dotRequeteMax + 1} {
		b := bancDoT(t, "p-dot-hostile")
		brut, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
		if err != nil {
			t.Fatal(err)
		}
		brut.SetDeadline(time.Now().Add(10 * time.Second))
		c := tls.Client(brut, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // robot qui ne vérifie pas
		var x [2]byte
		binary.BigEndian.PutUint16(x[:], lg)
		c.Write(x[:])
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatalf("longueur %d : connexion fermée sans réponse", lg)
		}
		c.Close()
	}
	b := bancDoT(t, "p-dot-max")
	brut, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	brut.SetDeadline(time.Now().Add(10 * time.Second))
	c := tls.Client(brut, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // robot qui ne vérifie pas
	defer c.Close()
	for i := 0; i < dotRequetesMax; i++ {
		questionDoT(t, c, "cnc.exemple.xyz")
	}
	q := requeteDNS("cnc.exemple.xyz", 1)
	var x [2]byte
	binary.BigEndian.PutUint16(x[:], uint16(len(q)))
	c.Write(append(x[:], q...))
	if _, err := io.ReadFull(c, x[:]); err == nil {
		t.Fatal("au-delà de dotRequetesMax : plus de réponse")
	}
}
