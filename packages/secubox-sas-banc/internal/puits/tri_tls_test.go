// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func dialHTTPS(t *testing.T, b *banc, envoi string) string {
	t.Helper()
	c, err := net.Dial("tcp4", b.p.Lies["https"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	c.Write([]byte(envoi))
	x, _ := bufio.NewReader(c).ReadString('\n')
	return x
}

// #4666 : un C2 non TLS sur 443 (ordercatgo) est relayé au vrai C2 en transparent armé.
func TestTriTLSC2EnClairRelaye(t *testing.T) {
	socks, _ := fauxSOCKSIsole(t)
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"` + socks + `","duree_max":5}}`
	b := bancTransparent(t, "p-443", reg, []string{"8.8.4.4:443"}, nil)
	b.p.SurBanc = true // gk6
	if r := dialHTTPS(t, b, "AAAA\n"); r != "ORDRE AAAA\n" {
		t.Fatalf("C2 en clair sur 443 non relayé : %q", r)
	}
	relais := false
	for _, l := range attendreLignes(t, b.p, "p-443", 1) {
		relais = relais || l.Verdict == "relaye" && strings.HasPrefix(l.Raison, "c2_tor_transparent")
	}
	if !relais || b.sorties.Load() != 0 {
		t.Fatalf("relais transparent attendu (sorties hors Tor %d)", b.sorties.Load())
	}
}

// Un vrai client TLS reste servi par le puits HTTPS, même en transparent armé.
func TestTriTLSPoigneeResteAuPuits(t *testing.T) {
	socks, _ := fauxSOCKSIsole(t)
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"` + socks + `","duree_max":5}}`
	b := bancTransparent(t, "p-443tls", reg, []string{"8.8.4.4:443"}, nil)
	b.p.SurBanc = true // gk6
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp4", b.p.Lies["https"].String(),
		&tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("poignée TLS refusée : %v", err)
	}
	c.Close()
}

// Hors transparent : aucun tri, le flux non TLS reste au serveur HTTPS (rien relayé).
func TestTriTLSHorsTransparentInchange(t *testing.T) {
	b := bancTransparent(t, "p-443off", `{}`, []string{"8.8.4.4:443"}, nil)
	b.p.SurBanc = true // gk6
	if r := dialHTTPS(t, b, "AAAA\n"); strings.HasPrefix(r, "ORDRE") {
		t.Fatalf("relayé hors transparent : %q", r)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}

// Hors banc (gk2) : même transparent armé, aucun tri ni relais.
func TestTriTLSHorsBancInchange(t *testing.T) {
	socks, _ := fauxSOCKSIsole(t)
	reg := `{"relais":{"actif":true,"mode":"transparent","socks":"` + socks + `","duree_max":5}}`
	b := bancTransparent(t, "p-443gk2", reg, []string{"8.8.4.4:443"}, nil)
	if r := dialHTTPS(t, b, "AAAA\n"); strings.HasPrefix(r, "ORDRE") {
		t.Fatalf("relayé hors banc : %q", r)
	}
}

// C2 « serveur d'abord » : client muet 3 s → corps C2, bannière du vrai C2 reçue par Tor.
func TestTriTLSClientMuetRelaye(t *testing.T) {
	b := bancTransparent(t, "p-443muet", `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9","duree_max":5}}`,
		[]string{"8.8.4.4:443"}, func(context.Context, string, netip.AddrPort, string) (net.Conn, error) {
			return pipeBanner("BONJOUR\n"), nil
		})
	b.p.SurBanc = true
	c, err := net.Dial("tcp4", b.p.Lies["https"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if x, _ := bufio.NewReader(c).ReadString('\n'); x != "BONJOUR\n" {
		t.Fatalf("bannière du C2 non relayée : %q", x)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}
