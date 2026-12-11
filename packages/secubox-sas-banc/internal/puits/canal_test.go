// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"errors"
	"fmt"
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

func portLibre(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func bancCanal(t *testing.T, id, reglage string, tor func(context.Context, string, netip.AddrPort, string) (net.Conn, error)) *banc {
	return nouveauBancAvec(t, id, func(b *banc) {
		b.p.CanalC2 = portLibre(t)
		b.p.Garde = boucleLocaleAdmise
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort("8.8.4.4:9111"), nil }
		if tor != nil {
			b.p.ComposerTor = tor
		}
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(reglage), 0o644)
	})
}

func envoyer(t *testing.T, adr string, donnees []byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp4", adr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(donnees)
	c.(*net.TCPConn).CloseWrite()
	x, _ := io.ReadAll(c)
	return x
}

func TestCanalEnregistreTexteNonTronque(t *testing.T) {
	b := bancCanal(t, "p-canal", `{"reponse":"echo"}`, nil)
	// 4 Ko de 'A' (un segment par lecture) fois 40 = 160 Ko : bien au-delà de 64 × 512 octets de l'échange.
	total := 160 << 10
	rep := envoyer(t, b.p.Lies["canal-c2"].String(), []byte(strings.Repeat("A", total)))
	if len(rep) == 0 {
		t.Fatal("pas d'écho")
	}
	l := attendreLignes(t, b.p, "p-canal", 1)[0]
	e := lireEchange(t, b, "p-canal", l)
	if e.Omis == 0 || e.Canal != CanalClair {
		t.Fatalf("l'échange borné doit omettre des segments : %+v", e)
	}
	nom := strings.TrimSuffix(l.Echange, ".echange.json") + ".canal.txt"
	chemin := filepath.Join(b.p.Etat, "passages", "p-canal", nom)
	x, err := os.ReadFile(chemin)
	if err != nil {
		t.Fatal(err)
	}
	// Reçu : tous les 'A' sur les lignes « > », renvoyés (echo) sur « < ».
	recu, envoye := 0, 0
	for _, ln := range strings.Split(string(x), "\n") {
		switch {
		case strings.HasPrefix(ln, "> "):
			recu += strings.Count(ln, "A")
		case strings.HasPrefix(ln, "< "):
			envoye += strings.Count(ln, "A")
		}
	}
	if recu != total || envoye != len(rep) {
		t.Fatalf("canal.txt tronqué : recu %d/%d envoye %d/%d", recu, total, envoye, len(rep))
	}
	if st, _ := os.Stat(chemin); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
}

func TestCanalDetecteHandshakeTLS(t *testing.T) {
	b := bancCanal(t, "p-tls", `{}`, nil)
	envoyer(t, b.p.Lies["canal-c2"].String(), []byte("\x16\x03\x01\x00\x05hello"))
	e := lireEchange(t, b, "p-tls", attendreLignes(t, b.p, "p-tls", 1)[0])
	if e.Canal != CanalChiffre || e.Recus != 10 {
		t.Fatalf("%+v", e)
	}
	b2 := bancCanal(t, "p-clair", `{}`, nil)
	envoyer(t, b2.p.Lies["canal-c2"].String(), []byte("REGISTER\n"))
	if e := lireEchange(t, b2, "p-clair", attendreLignes(t, b2.p, "p-clair", 1)[0]); e.Canal != CanalClair || e.Recus != 9 {
		t.Fatalf("%+v", e)
	}
}

func TestRelaisSeulementSurCanalC2(t *testing.T) {
	var appels atomic.Int64
	tor := func(context.Context, string, netip.AddrPort, string) (net.Conn, error) {
		appels.Add(1)
		return nil, errors.New("x")
	}
	reg := `{"reponse":"ligne","relais":{"actif":true,"destination":"8.8.4.4:9111","socks":"127.0.0.1:9050"}}`
	b := bancCanal(t, "p-seul", reg, tor)
	// 19999 : jamais de relais, même réglé et destination identique.
	envoyer(t, b.p.Lies["autre-tcp"].String(), []byte("REGISTER\n"))
	attendreLignes(t, b.p, "p-seul", 1)
	if appels.Load() != 0 {
		t.Fatal("l'acceptant 19999 a relayé")
	}
	// Canal : la tentative de relais a lieu.
	envoyer(t, b.p.Lies["canal-c2"].String(), []byte("REGISTER\n"))
	attendreLignes(t, b.p, "p-seul", 2)
	if appels.Load() != 1 {
		t.Fatalf("le canal doit tenter le relais : %d", appels.Load())
	}
}

func TestCanalDesactiveParDefaut(t *testing.T) {
	b := nouveauBanc(t, "p-off")
	if _, ok := b.p.Lies["canal-c2"]; ok {
		t.Fatal("écouteur de canal ouvert sans -canal-c2")
	}
}

func capturerLog() (func(string, ...any), func() string) {
	var mu sync.Mutex
	var b strings.Builder
	return func(f string, a ...any) { mu.Lock(); fmt.Fprintf(&b, f+"\n", a...); mu.Unlock() },
		func() string { mu.Lock(); defer mu.Unlock(); return b.String() }
}

func TestCanalClientMuetLibereSaPlace(t *testing.T) {
	old := acceptantDelai
	acceptantDelai = time.Second
	t.Cleanup(func() { acceptantDelai = old })
	b := bancCanal(t, "p-muet", `{}`, nil)
	c, err := net.Dial("tcp4", b.p.Lies["canal-c2"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	// Le puits doit fermer de lui-même (échéance), sans que le client n'envoie ni ne ferme.
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("connexion muette non fermée par le puits : %v", err)
	}
}

func TestCanalPlafondMarqueur(t *testing.T) {
	old := CanalOctetsMax
	CanalOctetsMax = 1000
	t.Cleanup(func() { CanalOctetsMax = old })
	b := bancCanal(t, "p-plaf", `{}`, nil)
	envoyer(t, b.p.Lies["canal-c2"].String(), []byte(strings.Repeat("A", 5000)))
	l := attendreLignes(t, b.p, "p-plaf", 1)[0]
	x, _ := os.ReadFile(filepath.Join(b.p.Etat, "passages", "p-plaf", strings.TrimSuffix(l.Echange, ".echange.json")+".canal.txt"))
	if strings.Count(string(x), "--- tronqué") != 1 || strings.Count(string(x), "A") != 1000 {
		t.Fatalf("marqueur/plafond : %d A, %d marqueur(s)", strings.Count(string(x), "A"), strings.Count(string(x), "--- tronqué"))
	}
	if e := lireEchange(t, b, "p-plaf", l); e.CanalTronque != "plafond" {
		t.Fatalf("%+v", e)
	}
}

func TestCanalErreurEcritureJournaleeEtMarquee(t *testing.T) {
	logf, lu := capturerLog()
	conv := nouvelleConversation(1, "simulateur", "rien")
	conv.journal = logf
	f := conv.ouvrirCanal(t.TempDir(), "c2/x.bin") // dossier c2 absent : pas de fichier
	if f != nil {
		t.Fatal("ouverture inattendue")
	}
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "c2"), 0o750)
	f = conv.ouvrirCanal(d, "c2/x.bin")
	f.Close() // les écritures suivantes échouent
	conv.noter("recu", []byte("abc"))
	conv.noter("recu", []byte("def"))
	if conv.e.CanalTronque != "ecriture" || strings.Count(lu(), "écriture impossible") != 1 {
		t.Fatalf("marque %q, journal %q", conv.e.CanalTronque, lu())
	}
}

func TestCaptureRefuseeJournalisee(t *testing.T) {
	logf, lu := capturerLog()
	p := Nouveau("127.0.0.1", t.TempDir(), t.TempDir())
	p.Log = logf
	p.init()
	if f, _ := p.enregistrerC2(HorsPassage, "8.8.4.4", 1); f != nil || !strings.Contains(lu(), "aucun passage") {
		t.Fatalf("hors passage : %q", lu())
	}
	p.etat("p-x").c2 = C2FichiersMax
	if f, _ := p.enregistrerC2("p-x", "8.8.4.4", 1); f != nil || !strings.Contains(lu(), "emplacements épuisés") {
		t.Fatalf("201e : %q", lu())
	}
}
