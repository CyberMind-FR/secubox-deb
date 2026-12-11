// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// fauxSOCKS : serveur SOCKS5 minimal en boucle locale qui, au lieu de sortir, relie la connexion à un faux C2 (qui
// répond « ORDRE <ligne reçue> »). Note la destination demandée.
func fauxSOCKS(t *testing.T) (string, *atomic.Value) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	demande := &atomic.Value{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 10)
				io.ReadFull(c, b[:3])
				if string(b[:3]) == "GET" {
					c.Write([]byte("HTTP/1.0 501 Tor is not an HTTP Proxy\r\n\r\n"))
					return
				}
				c.Write([]byte{5, 0})
				io.ReadFull(c, b[:10])
				demande.Store(netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), uint16(b[8])<<8|uint16(b[9])))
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
	return ln.Addr().String(), demande
}

func dialoguer(t *testing.T, b *banc, lignes ...string) []string {
	t.Helper()
	c, err := net.Dial("tcp4", b.p.Lies["canal-c2"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(c)
	var out []string
	for _, l := range lignes {
		c.Write([]byte(l))
		x, _ := r.ReadString('\n')
		out = append(out, x)
	}
	return out
}

func bancRelais(t *testing.T, id, reglage string, dest string, tor func(context.Context, string, netip.AddrPort, string) (net.Conn, error)) *banc {
	return nouveauBancAvec(t, id, func(b *banc) {
		b.p.CanalC2 = portLibre(t) // le relais n'existe que sur l'écouteur de canal (#4650)
		b.p.Garde = boucleLocaleAdmise
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort(dest), nil }
		if tor != nil {
			b.p.ComposerTor = tor
		}
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(reglage), 0o644)
	})
}

func lireEchange(t *testing.T, b *banc, id string, l Ligne) Echange {
	t.Helper()
	var e Echange
	x, err := os.ReadFile(filepath.Join(b.p.Etat, "passages", id, l.Echange))
	if err != nil || json.Unmarshal(x, &e) != nil {
		t.Fatalf("échange : %v %+v", err, l)
	}
	return e
}

func TestRelaisTorDeuxSensEnregistre(t *testing.T) {
	socks, demande := fauxSOCKS(t)
	reg := `{"reponse":"echo","relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"` + socks + `","duree_max":5,"octets_max":4096}}`
	// Le vrai composerTor exige 127.0.0.1 : le faux SOCKS y est, sur un port quelconque.
	b := bancRelais(t, "p-tor", reg, "8.8.4.4:9111", nil)
	rep := dialoguer(t, b, "REGISTER linux arm64\n", "PONG\n")
	if rep[0] != "ORDRE REGISTER linux arm64\n" || rep[1] != "ORDRE PONG\n" {
		t.Fatalf("le robot doit recevoir les ordres du C2 : %q", rep)
	}
	if demande.Load() != netip.MustParseAddrPort("8.8.4.4:9111") {
		t.Fatalf("destination SOCKS : %v", demande.Load())
	}
	l := attendreLignes(t, b.p, "p-tor", 1)[0]
	e := lireEchange(t, b, "p-tor", l)
	// Script orienté : concaténation par sens, dans l'ordre (le tri HTTP rend les 4 premiers octets à part).
	sens := map[string]string{}
	ordre := ""
	for _, g := range e.Segments {
		if g.Sens == "envoye" && g.Origine != OrigineRelais {
			t.Fatalf("⬇️ relayé sans origine relais : %+v", g)
		}
		sens[g.Sens] += string(g.Donnees)
		if ordre == "" || ordre[len(ordre)-1:] != g.Sens[:1] {
			ordre += g.Sens[:1]
		}
	}
	if l.Verdict != "relaye" || e.Mode != "relais_tor" || e.Relais != "ok" || ordre != "rere" ||
		sens["recu"] != "REGISTER linux arm64\nPONG\n" || sens["envoye"] != "ORDRE REGISTER linux arm64\nORDRE PONG\n" {
		t.Fatalf("ligne %+v échange %+v", l, e)
	}
	// Second flux vers le même C2 et flux vers un autre : simulateur (une seule connexion relayée par passage).
	if r := dialoguer(t, b, "ENCORE\n"); r[0] != "ENCORE\n" {
		t.Fatalf("second flux relayé : %q", r)
	}
	attendreLignes(t, b.p, "p-tor", 2)
	if b.sorties.Load() != 0 {
		t.Fatal("sortie hors Tor")
	}
}

func TestRelaisTorAutreDestinationResteAuPuits(t *testing.T) {
	var appels atomic.Int64
	tor := func(context.Context, string, netip.AddrPort, string) (net.Conn, error) {
		appels.Add(1)
		return nil, errors.New("x")
	}
	reg := `{"reponse":"echo","relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"127.0.0.1:9050"}}`
	b := bancRelais(t, "p-autre", reg, "1.1.1.1:23", tor)
	if r := dialoguer(t, b, "root\n"); r[0] != "root\n" || appels.Load() != 0 {
		t.Fatalf("autre destination : %q, %d appel(s) Tor", r, appels.Load())
	}
	attendreLignes(t, b.p, "p-autre", 1) // écriture finie avant le nettoyage du test
}

func TestRelaisTorIndisponibleJamaisEnClair(t *testing.T) {
	reg := `{"reponse":"ligne","relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"127.0.0.1:1"}}`
	b := bancRelais(t, "p-ind", reg, "8.8.4.4:9111", nil)
	if r := dialoguer(t, b, "REGISTER\n"); r[0] != "\n" {
		t.Fatalf("simulateur attendu : %q", r)
	}
	l := attendreLignes(t, b.p, "p-ind", 1)[0]
	e := lireEchange(t, b, "p-ind", l)
	if l.Verdict != "puits" || e.Mode != "simulateur" || e.Relais != "refus_tor_indisponible" || b.sorties.Load() != 0 {
		t.Fatalf("%+v %+v", l, e)
	}
}

func TestRelaisTorSocksNonLocalRefuse(t *testing.T) {
	if _, err := composerTor(context.Background(), "10.10.0.11:9050", netip.MustParseAddrPort("8.8.4.4:1"), ""); !errors.Is(err, ErrSocksNonLocal) {
		t.Fatalf("SOCKS non local accepté : %v", err)
	}
	reg := `{"relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"192.168.1.1:9050"}}`
	b := bancRelais(t, "p-nl", reg, "8.8.4.4:9111", nil)
	dialoguer(t, b, "AAAA\n")
	if e := lireEchange(t, b, "p-nl", attendreLignes(t, b.p, "p-nl", 1)[0]); e.Relais != "refus_socks_non_local" {
		t.Fatalf("%+v", e)
	}
}

func TestRelaisTorDestinationPriveeRefusee(t *testing.T) {
	var appels atomic.Int64
	tor := func(context.Context, string, netip.AddrPort, string) (net.Conn, error) {
		appels.Add(1)
		return nil, errors.New("x")
	}
	reg := `{"relais":{"actif":true,"destination":"192.168.1.1:9111","socks":"127.0.0.1:9050"}}`
	b := bancRelais(t, "p-priv", reg, "192.168.1.1:9111", tor)
	b.p.Garde = Permise
	dialoguer(t, b, "AAAA\n")
	attendreLignes(t, b.p, "p-priv", 1)
	if appels.Load() != 0 {
		t.Fatal("destination privée relayée")
	}
}

func TestRelaisTorBorneOctets(t *testing.T) {
	socks, _ := fauxSOCKS(t)
	reg := `{"relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"` + socks + `","duree_max":3,"octets_max":10}}`
	b := bancRelais(t, "p-borne", reg, "8.8.4.4:9111", nil)
	dialoguer(t, b, "0123456789ABCDEF\n")
	e := lireEchange(t, b, "p-borne", attendreLignes(t, b.p, "p-borne", 1)[0])
	if e.Recus > 10 || e.Envoyes > 10 {
		t.Fatalf("bornes dépassées : %+v", e)
	}
}

// Mandataire SOCKS local qui n'est pas Tor (ssh -D…) : refusé, rien ne sort.
func TestRelaisSocksPasTorRefuse(t *testing.T) {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer ln.Close()
	var connect atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 3)
				io.ReadFull(c, b)
				if b[0] == 5 {
					connect.Add(1)
				}
			}(c)
		}
	}()
	reg := `{"reponse":"ligne","relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"` + ln.Addr().String() + `"}}`
	b := bancRelais(t, "p-pastor", reg, "8.8.4.4:9111", nil)
	if r := dialoguer(t, b, "REGISTER\n"); r[0] != "\n" {
		t.Fatalf("simulateur attendu : %q", r)
	}
	e := lireEchange(t, b, "p-pastor", attendreLignes(t, b.p, "p-pastor", 1)[0])
	if e.Relais != "refus_socks_pas_tor" || connect.Load() != 0 {
		t.Fatalf("%+v, %d CONNECT", e, connect.Load())
	}
}

// Le C2 répond APRÈS la fin d'envoi du robot : la réponse est encore enregistrée (demi-fermeture).
func TestRelaisTorReponseApresFinRobot(t *testing.T) {
	socks, _ := fauxSOCKS(t)
	reg := `{"relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"` + socks + `","duree_max":3}}`
	b := bancRelais(t, "p-demi", reg, "8.8.4.4:9111", nil)
	c, _ := net.Dial("tcp4", b.p.Lies["canal-c2"].String())
	c.Write([]byte("REGISTER fin\n"))
	c.(*net.TCPConn).CloseWrite()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	x, _ := io.ReadAll(c)
	c.Close()
	e := lireEchange(t, b, "p-demi", attendreLignes(t, b.p, "p-demi", 1)[0])
	if string(x) != "ORDRE REGISTER fin\n" || e.Envoyes != int64(len(x)) {
		t.Fatalf("%q %+v", x, e)
	}
}

// #4650 : une seule connexion relayée par défaut ; une seconde seulement si le réglage le dit (connexions=2), jamais
// une troisième ; une valeur hors bornes vaut 1.
func TestRelaisTorConnexionsPlafond(t *testing.T) {
	p := &Puits{etats: map[string]*etatPassage{}}
	dest := netip.MustParseAddrPort("8.8.4.4:4444")
	r := &ReglageRelais{Actif: true, Destination: dest.String(), Socks: "127.0.0.1:9059"}
	if !p.prendreRelaisTor("p1", dest, r) || p.prendreRelaisTor("p1", dest, r) {
		t.Fatal("défaut : une seule connexion relayée")
	}
	r.Connexions = 2
	if !p.prendreRelaisTor("p1", dest, r) || p.prendreRelaisTor("p1", dest, r) {
		t.Fatal("connexions=2 : exactement une seconde, jamais une troisième")
	}
	r.Connexions = 9
	if !p.prendreRelaisTor("p2", dest, r) || p.prendreRelaisTor("p2", dest, r) {
		t.Fatal("hors bornes : 1")
	}
}

// #4650 (C1) : instance DeviceLab (C2Autorise posé) : relais seulement si l'autorisation root du passage COURANT
// existe (fichier régulier, jamais par lien) et nomme la même destination ; sinon simulateur, et c'est journalisé.
func TestRelaisTorExigeAutorisationRoot(t *testing.T) {
	dir := t.TempDir()
	var vus []string
	p := &Puits{etats: map[string]*etatPassage{}, C2Autorise: dir,
		Log: func(f string, a ...any) { vus = append(vus, fmt.Sprintf(f, a...)) }}
	dest := netip.MustParseAddrPort("8.8.4.4:4444")
	r := &ReglageRelais{Actif: true, Destination: dest.String(), Socks: "127.0.0.1:9059"}
	id := "20261210120000-0123abcd"
	ecrire := func(nom, passage, d string) {
		os.WriteFile(filepath.Join(dir, nom), []byte(`{"passage":"`+passage+`","destination":"`+d+`","mode":"relais","arme_a":1}`), 0o640)
	}
	if p.prendreRelaisTor(id, dest, r) {
		t.Fatal("fichier absent : jamais de relais")
	}
	ecrire("c2-autorise-"+id+".json", id, "8.8.8.8:4444")
	if p.prendreRelaisTor(id, dest, r) {
		t.Fatal("autre destination : jamais de relais")
	}
	ecrire("c2-autorise-20261210110000-ffffffff.json", "20261210110000-ffffffff", dest.String())
	os.Remove(filepath.Join(dir, "c2-autorise-"+id+".json"))
	if p.prendreRelaisTor(id, dest, r) {
		t.Fatal("autorisation d'un ancien passage : jamais de relais")
	}
	cible := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(cible, []byte(`{"passage":"`+id+`","destination":"8.8.4.4:4444"}`), 0o640)
	os.Symlink(cible, filepath.Join(dir, "c2-autorise-"+id+".json"))
	if p.prendreRelaisTor(id, dest, r) {
		t.Fatal("lien : jamais suivi")
	}
	os.Remove(filepath.Join(dir, "c2-autorise-"+id+".json"))
	// I2 : une autorisation sans "mode":"relais" (ou d'un autre mode) n'autorise jamais le relais.
	for _, corps := range []string{`{"passage":"` + id + `","destination":"8.8.4.4:4444"}`,
		`{"passage":"` + id + `","destination":"8.8.4.4:4444","mode":"canal"}`} {
		os.WriteFile(filepath.Join(dir, "c2-autorise-"+id+".json"), []byte(corps), 0o640)
		if p.prendreRelaisTor(id, dest, r) {
			t.Fatalf("autorisation sans mode relais : jamais de relais (%s)", corps)
		}
	}
	os.WriteFile(filepath.Join(dir, "c2-canal-"+id+".json"),
		[]byte(`{"passage":"`+id+`","destination":"8.8.4.4:4444","mode":"canal"}`), 0o640)
	os.Remove(filepath.Join(dir, "c2-autorise-"+id+".json"))
	if p.prendreRelaisTor(id, dest, r) {
		t.Fatal("armement du canal (rejeu, émule) : jamais de relais")
	}
	ecrire("c2-autorise-"+id+".json", id, dest.String())
	if !p.prendreRelaisTor(id, dest, r) {
		t.Fatal("autorisation du passage courant, même destination : relais")
	}
	if len(vus) < 4 {
		t.Fatalf("refus non journalisés : %v", vus)
	}
	if p.prendreRelaisTor("../x", dest, r) {
		t.Fatal("identifiant hors motif")
	}
}
