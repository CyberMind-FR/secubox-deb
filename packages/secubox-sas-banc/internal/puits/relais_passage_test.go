// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// #4671 : relais Tor PAR PASSAGE, liste des C2 de l'échantillon écrite par l'orchestrateur dans c2.json.

func TestRelaisPassageVersUnC2DeLaListe(t *testing.T) {
	socks, demande := fauxSOCKS(t)
	reg := `{"reponse":"echo","relais":{"actif":true,"mode":"passage","destination":"8.8.8.8:1",` +
		`"destinations":["9.9.9.9:23","8.8.4.4:9111"],"socks":"` + socks + `","duree_max":5,"octets_max":4096}}`
	b := bancRelais(t, "p-pass", reg, "8.8.4.4:9111", nil)
	if rep := dialoguer(t, b, "HELLO\n"); rep[0] != "ORDRE HELLO\n" {
		t.Fatalf("C2 de la liste non relayé : %q", rep)
	}
	if demande.Load() != netip.MustParseAddrPort("8.8.4.4:9111") {
		t.Fatalf("destination SOCKS : %v", demande.Load())
	}
	attendreLignes(t, b.p, "p-pass", 1)
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}

func TestRelaisPassageDestinationFixeIgnoree(t *testing.T) {
	var appels atomic.Int64
	tor := func(context.Context, string, netip.AddrPort, string) (net.Conn, error) {
		appels.Add(1)
		return nil, errors.New("x")
	}
	// La destination fixe n'a aucun effet en mode passage : seule la liste du passage compte.
	reg := `{"reponse":"echo","relais":{"actif":true,"mode":"passage","destination":"8.8.4.4:9111",` +
		`"destinations":["9.9.9.9:23"],"socks":"127.0.0.1:9050"}}`
	b := bancRelais(t, "p-fixe-ignoree", reg, "8.8.4.4:9111", tor)
	if r := dialoguer(t, b, "root\n"); r[0] != "root\n" || appels.Load() != 0 {
		t.Fatalf("destination fixe relayée en mode passage : %q, %d appel(s)", r, appels.Load())
	}
	attendreLignes(t, b.p, "p-fixe-ignoree", 1)
}

func TestRelaisPassageListeVideOuPriveeSansRelais(t *testing.T) {
	for _, liste := range []string{`[]`, `["10.0.0.1:23","127.0.0.1:80","192.168.1.1:23","203.0.113.9:80","x"]`} {
		p := &Puits{Run: t.TempDir()}
		reg := `{"reponse":"rien","relais":{"actif":true,"mode":"passage","destinations":` + liste +
			`,"socks":"127.0.0.1:9058"}}`
		os.WriteFile(filepath.Join(p.Run, FichierReglageC2), []byte(reg), 0o644)
		if r := p.reglageC2(); r.Relais != nil {
			t.Fatalf("liste %s : relais armé %+v", liste, r.Relais)
		}
	}
}

func TestRelaisPassageBorneEtDoublons(t *testing.T) {
	p := &Puits{Run: t.TempDir()}
	reg := `{"reponse":"rien","relais":{"actif":true,"mode":"passage","destinations":["1.1.1.1:1","1.1.1.1:1",` +
		`"10.1.1.1:2","1.1.1.2:2","1.1.1.3:3","1.1.1.4:4","1.1.1.5:5","1.1.1.6:6"],"socks":"127.0.0.1:9058"}}`
	os.WriteFile(filepath.Join(p.Run, FichierReglageC2), []byte(reg), 0o644)
	r := p.reglageC2()
	if r.Relais == nil || len(r.Relais.Destinations) != RelaisPassageMax || r.Relais.Destination != "" {
		t.Fatalf("borne : %+v", r.Relais)
	}
	want := []string{"1.1.1.1:1", "1.1.1.2:2", "1.1.1.3:3", "1.1.1.4:4"}
	for i, w := range want {
		if r.Relais.Destinations[i] != w {
			t.Fatalf("liste %v, attendu %v", r.Relais.Destinations, want)
		}
	}
	if relaisMax(r.Relais) != RelaisPassageMax+1 {
		t.Fatalf("relaisMax %d", relaisMax(r.Relais))
	}
}

func TestRelaisFixeRetrocompatible(t *testing.T) {
	p := &Puits{Run: t.TempDir()}
	reg := `{"reponse":"rien","relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"127.0.0.1:9058"}}`
	os.WriteFile(filepath.Join(p.Run, FichierReglageC2), []byte(reg), 0o644)
	r := p.reglageC2()
	if r.Relais == nil || r.Relais.Destination != "8.8.4.4:9111" || len(r.Relais.Destinations) != 0 ||
		!destVisee(r.Relais, netip.MustParseAddrPort("8.8.4.4:9111")) {
		t.Fatalf("relais fixe : %+v", r.Relais)
	}
}
