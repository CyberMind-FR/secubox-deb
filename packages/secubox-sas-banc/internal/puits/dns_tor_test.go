// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

const regTransparentDNS = `{"relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9050","duree_max":5}}`

// puitsDNS : puits avec passage « p-dns », réglage donné, résolution Tor simulée (adresse rendue, appels comptés).
func puitsDNS(t *testing.T, reglage string, surBanc bool, rend netip.Addr) (*Puits, *atomic.Int64) {
	t.Helper()
	p := Nouveau("127.0.0.1", t.TempDir(), t.TempDir())
	p.init()
	p.SurBanc = surBanc
	os.WriteFile(filepath.Join(p.Run, "passage"), []byte("p-dns\n"), 0o644)
	if reglage != "" {
		os.WriteFile(filepath.Join(p.Run, FichierReglageC2), []byte(reglage), 0o644)
	}
	var n atomic.Int64
	p.ResoudreTor = func(_ context.Context, socks, nom string) (netip.Addr, error) {
		n.Add(1)
		if socks != "127.0.0.1:9050" {
			return netip.Addr{}, errors.New("socks inattendu")
		}
		if !rend.IsValid() {
			return netip.Addr{}, ErrSocks
		}
		return rend, nil
	}
	return p, &n
}

// adresseRendue : l'adresse A d'une réponse (16 derniers octets : enregistrement A compressé).
func adresseRendue(t *testing.T, rep []byte) netip.Addr {
	t.Helper()
	if len(rep) < 4 || rep[7] != 1 {
		t.Fatalf("une réponse A attendue : % x", rep)
	}
	return netip.AddrFrom4([4]byte(rep[len(rep)-4:]))
}

var puitsAdr = netip.MustParseAddr("10.101.0.1")

func TestDNSTorNonArmeRendLePuits(t *testing.T) {
	reel := netip.MustParseAddr("93.184.216.34")
	for _, cas := range []struct {
		nom     string
		reglage string
		surBanc bool
	}{
		{"sans réglage", "", true},
		{"mode passage", `{"relais":{"actif":true,"mode":"passage","socks":"127.0.0.1:9050"}}`, true},
		{"relais coupé", `{"relais":{"actif":false,"mode":"transparent","socks":"127.0.0.1:9050"}}`, true},
		{"hors banc", regTransparentDNS, false},
	} {
		p, n := puitsDNS(t, cas.reglage, cas.surBanc, reel)
		rep, _, err := p.repondreDNS(requeteDNS("cnc.exemple.xyz", 1), puitsAdr)
		if err != nil || adresseRendue(t, rep) != puitsAdr || n.Load() != 0 {
			t.Fatalf("%s : l'adresse du puits, aucune résolution Tor (%v, %d appels)", cas.nom, err, n.Load())
		}
	}
}

func TestDNSTorArmeRendLaVraieAdresse(t *testing.T) {
	reel := netip.MustParseAddr("93.184.216.34")
	p, n := puitsDNS(t, regTransparentDNS, true, reel)
	for i := 0; i < 3; i++ {
		rep, nom, err := p.repondreDNS(requeteDNS("CNC.Exemple.xyz", 1), puitsAdr)
		if err != nil || nom != "cnc.exemple.xyz" || adresseRendue(t, rep) != reel {
			t.Fatalf("armé : la vraie adresse par Tor attendue (%v)", err)
		}
	}
	if n.Load() != 1 {
		t.Fatalf("même nom : une seule résolution Tor, puis la table du passage (%d)", n.Load())
	}
	l := attendreLignes(t, p, "p-dns", 3)
	if l[0].Verdict != "relaye" || l[0].Raison != "dns_tor" || l[0].Dest != "cnc.exemple.xyz" {
		t.Fatalf("nom résolu journalisé : %+v", l[0])
	}
	// AAAA : jamais résolue, aucune réponse (le clone retombe sur l'IPv4).
	rep, _, _ := p.repondreDNS(requeteDNS("cnc.exemple.xyz", 28), puitsAdr)
	if rep[7] != 0 || n.Load() != 1 {
		t.Fatal("AAAA : aucune réponse, aucune résolution Tor")
	}
}

func TestDNSTorAdressePriveeOuEchecRendLePuits(t *testing.T) {
	for _, rend := range []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("127.0.0.1"), {}} {
		p, _ := puitsDNS(t, regTransparentDNS, true, rend)
		rep, _, err := p.repondreDNS(requeteDNS("cnc.exemple.xyz", 1), puitsAdr)
		if err != nil || adresseRendue(t, rep) != puitsAdr {
			t.Fatalf("%v : jamais rendue, repli sur le puits", rend)
		}
		if l := attendreLignes(t, p, "p-dns", 1); l[0].Raison != "dns_tor_echec" {
			t.Fatalf("échec journalisé : %+v", l[0])
		}
	}
}

func TestDNSTorPlafondEtNomsRefuses(t *testing.T) {
	p, n := puitsDNS(t, regTransparentDNS, true, netip.MustParseAddr("93.184.216.34"))
	for i := 0; i < DNSTorMax; i++ {
		p.repondreDNS(requeteDNS(fmt.Sprintf("n%d.exemple.xyz", i), 1), puitsAdr)
	}
	rep, _, _ := p.repondreDNS(requeteDNS("de-trop.exemple.xyz", 1), puitsAdr)
	if adresseRendue(t, rep) != puitsAdr || n.Load() != DNSTorMax {
		t.Fatalf("au-delà de DNSTorMax noms : le puits, plus aucune résolution (%d)", n.Load())
	}
	q, m := puitsDNS(t, regTransparentDNS, true, netip.MustParseAddr("93.184.216.34"))
	for _, nom := range []string{"cachee.onion", "nas.local", "1.0.0.10.in-addr.arpa", "sansp oint", "localhost"} {
		rep, _, err := q.repondreDNS(requeteDNS(nom, 1), puitsAdr)
		if err == nil && adresseRendue(t, rep) != puitsAdr {
			t.Fatalf("%q : jamais demandé à Tor", nom)
		}
	}
	if m.Load() != 0 {
		t.Fatalf("noms spéciaux : aucune résolution Tor (%d)", m.Load())
	}
}

// resoudreTor contre un faux SOCKS Tor : preuve estTor, puis RESOLVE (0xF0) du nom exact.
func TestResoudreTorProtocole(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var vu atomic.Value
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				b, _ := r.Peek(1)
				if len(b) == 1 && b[0] == 'G' {
					c.Write([]byte("HTTP/1.0 501 Tor is not an HTTP Proxy\r\n\r\n"))
					return
				}
				h := make([]byte, 3)
				io.ReadFull(r, h)
				c.Write([]byte{5, 0})
				q := make([]byte, 5)
				io.ReadFull(r, q)
				nom := make([]byte, int(q[4])+2)
				io.ReadFull(r, nom)
				vu.Store(fmt.Sprintf("%x:%s", q[1], nom[:len(nom)-2]))
				c.Write([]byte{5, 0, 0, 1, 93, 184, 216, 34, 0, 0})
			}(c)
		}
	}()
	a, err := resoudreTor(context.Background(), ln.Addr().String(), "cnc.exemple.xyz")
	if err != nil || a != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("RESOLVE : %v %v", a, err)
	}
	if vu.Load() != "f0:cnc.exemple.xyz" {
		t.Fatalf("commande SOCKS RESOLVE 0xF0 du nom exact attendue : %v", vu.Load())
	}
	if _, err := resoudreTor(context.Background(), "10.0.0.1:9050", "cnc.exemple.xyz"); err == nil {
		t.Fatal("SOCKS non local : refusé")
	}
}

// DNS/TCP : même borne de résolutions simultanées que l'UDP (sémaphore plein : le puits, sans Tor).
func TestDNSTorTCPBorneSimultanees(t *testing.T) {
	p, n := puitsDNS(t, regTransparentDNS, true, netip.MustParseAddr("93.184.216.34"))
	for i := 0; i < dnsTorSimultanes; i++ {
		p.semDNS <- struct{}{}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go p.servirDNSTCP(ln, puitsAdr)
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := requeteDNS("cnc.exemple.xyz", 1)
	c.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...))
	var lg [2]byte
	if _, err := io.ReadFull(c, lg[:]); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, int(lg[0])<<8|int(lg[1]))
	io.ReadFull(c, rep)
	if adresseRendue(t, rep) != puitsAdr || n.Load() != 0 {
		t.Fatalf("sémaphore plein : le puits, aucune résolution Tor (%d)", n.Load())
	}
}
