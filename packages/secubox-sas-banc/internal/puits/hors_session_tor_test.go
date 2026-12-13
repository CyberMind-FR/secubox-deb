// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const reglageCollecte = `{"reponse":"rien","relais":{"actif":true,"mode":"transparent","socks":"127.0.0.1:9058"}}`

// torFactice : faux SOCKS Tor — toute destination aboutit au serveur srv ; note destinations et jetons d'isolation.
type torFactice struct {
	mu    sync.Mutex
	dests []netip.AddrPort
	isol  []string
	appel atomic.Int64
}

func (f *torFactice) composer(srv *httptest.Server, echec bool) func(context.Context, string, netip.AddrPort, string) (net.Conn, error) {
	return func(ctx context.Context, _ string, d netip.AddrPort, iso string) (net.Conn, error) {
		f.appel.Add(1)
		f.mu.Lock()
		f.dests, f.isol = append(f.dests, d), append(f.isol, iso)
		f.mu.Unlock()
		if echec {
			return nil, ErrSocks
		}
		var dl net.Dialer
		return dl.DialContext(ctx, "tcp4", srv.Listener.Addr().String())
	}
}

// bancCollecte : banc (gk6 si surBanc) avec collecte armée selon reglage ; OrigDst rend dests dans l'ordre.
func bancCollecte(t *testing.T, reglage string, surBanc bool, dests []string, tor *torFactice, srv *httptest.Server,
	echec bool) *banc {
	var i atomic.Int64
	return nouveauBancAvec(t, "p1", func(b *banc) {
		b.p.SurBanc = surBanc
		b.p.Debit = 1 << 30
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) {
			n := int(i.Add(1) - 1)
			return netip.MustParseAddrPort(dests[min(n, len(dests)-1)]), nil
		}
		b.p.ComposerTor = tor.composer(srv, echec)
		if reglage != "" {
			os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(reglage), 0o644)
		}
	})
}

func serveurCharge(corps func(r *http.Request) []byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			http.Error(w, "q", http.StatusTeapot)
			return
		}
		w.Write(corps(r))
	}))
}

func TestBornesHorsSessionConstantes(t *testing.T) {
	if HorsSessionMax != 8 || HorsSessionSimultanesMax != 2 || HorsSessionTailleMax != 16<<20 ||
		HorsSessionDelai.Seconds() != 60 || HorsSessionDestMax != 4 {
		t.Fatal("bornes hors session modifiées")
	}
}

func TestHorsSessionCollecteParTor(t *testing.T) {
	srv := serveurCharge(func(*http.Request) []byte { return []byte("\x7fELF charge pair mozi") })
	defer srv.Close()
	tor := &torFactice{}
	b := bancCollecte(t, reglageCollecte, true, []string{"1.2.3.4:8088"}, tor, srv, false)
	r, _, err := b.getBrut(t, "http", "1.2.3.4:8088", "/Mozi.m")
	if err != nil || r.StatusCode != http.StatusNotFound {
		t.Fatalf("le clone ne reçoit rien : %v %v", r, err)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie directe interdite")
	}
	if len(tor.dests) != 1 || tor.dests[0].String() != "1.2.3.4:8088" || tor.isol[0] != isolationTor(tor.dests[0]) {
		t.Fatalf("Tor isolé par destination attendu : %v %v", tor.dests, tor.isol)
	}
	l := attendreLignes(t, b.p, "p1", 1)
	if l[0].Verdict != "relaye" || l[0].Raison != "hors_session_tor;Mozi.m" || !strings.HasPrefix(l[0].Fichier, "charges/") {
		t.Fatalf("ligne : %+v", l[0])
	}
	if _, err := os.Stat(filepath.Join(b.p.dossier("p1"), l[0].Fichier)); err != nil {
		t.Fatal("zip AES absent", err)
	}
	m, _ := filepath.Glob(filepath.Join(b.p.dossier("p1"), "charges", ".tmp-*"))
	if len(m) != 0 {
		t.Fatal("clair resté sur disque", m)
	}
	// même contenu, autre nom : dédoublonné (déjà connue)
	b.getBrut(t, "http", "1.2.3.4:8088", "/i")
	l = attendreLignes(t, b.p, "p1", 2)
	if l[1].Raison != "hors_session_tor_deja_connue;i" || l[1].Fichier != l[0].Fichier {
		t.Fatalf("dédoublonnage : %+v", l[1])
	}
}

func TestHorsSessionNonArmee(t *testing.T) {
	srv := serveurCharge(func(*http.Request) []byte { return []byte("x") })
	defer srv.Close()
	for _, cas := range []struct {
		nom     string
		reglage string
		banc    bool
		dest    string
	}{
		{"sans_reglage", "", true, "1.2.3.4:80"},
		{"relais_fixe", `{"relais":{"actif":true,"destination":"1.2.3.4:80","socks":"127.0.0.1:9058"}}`, true, "1.2.3.4:80"},
		{"hors_banc", reglageCollecte, false, "1.2.3.4:80"},
		{"privee", reglageCollecte, true, "192.168.1.10:80"},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			tor := &torFactice{}
			b := bancCollecte(t, cas.reglage, cas.banc, []string{cas.dest}, tor, srv, false)
			r, _, _ := b.getBrut(t, "http", "1.2.3.4", "/Mozi.m")
			if r == nil || r.StatusCode != http.StatusNotFound || tor.appel.Load() != 0 || b.sorties.Load() != 0 {
				t.Fatalf("rien ne doit sortir : %v tor=%d", r, tor.appel.Load())
			}
			l := attendreLignes(t, b.p, "p1", 1)
			if l[0].Verdict != "puits" || l[0].Raison != RaisonHorsSession {
				t.Fatalf("%+v", l[0])
			}
		})
	}
}

func TestHorsSessionRequeteJamaisRelayee(t *testing.T) {
	srv := serveurCharge(func(*http.Request) []byte { return []byte("x") })
	defer srv.Close()
	tor := &torFactice{}
	b := bancCollecte(t, reglageCollecte, true, []string{"1.2.3.4:80"}, tor, srv, false)
	b.getBrut(t, "http", "1.2.3.4", "/agent/poll?token=abc")
	if tor.appel.Load() != 0 {
		t.Fatal("une requête avec paramètres ne part jamais")
	}
}

func TestHorsSessionTorEchecSansRepli(t *testing.T) {
	srv := serveurCharge(func(*http.Request) []byte { return []byte("x") })
	defer srv.Close()
	tor := &torFactice{}
	b := bancCollecte(t, reglageCollecte, true, []string{"1.2.3.4:80"}, tor, srv, true)
	if _, _, err := b.getBrut(t, "http", "1.2.3.4", "/Mozi.m"); err == nil {
		t.Fatal("connexion coupée attendue")
	}
	if b.sorties.Load() != 0 {
		t.Fatal("repli en clair interdit")
	}
	l := attendreLignes(t, b.p, "p1", 1)
	if l[0].Verdict != "refuse" || l[0].Raison != "hors_session_tor_tor_connexion" {
		t.Fatalf("%+v", l[0])
	}
	m, _ := filepath.Glob(filepath.Join(b.p.dossier("p1"), "charges", "*"))
	if len(m) != 0 {
		t.Fatal("aucune charge attendue", m)
	}
}

func TestHorsSessionBorneTentatives(t *testing.T) {
	var n atomic.Int64
	srv := serveurCharge(func(*http.Request) []byte { return []byte{byte(n.Add(1))} })
	defer srv.Close()
	tor := &torFactice{}
	b := bancCollecte(t, reglageCollecte, true, []string{"1.2.3.4:80"}, tor, srv, false)
	for i := 0; i < HorsSessionMax+2; i++ {
		b.getBrut(t, "http", "1.2.3.4", "/m"+string(rune('a'+i)))
	}
	if tor.appel.Load() != HorsSessionMax {
		t.Fatalf("Tor appelé %d fois", tor.appel.Load())
	}
	l := attendreLignes(t, b.p, "p1", HorsSessionMax+2)
	if l[HorsSessionMax].Raison != "hors_session_tor_borne_tentatives" || l[HorsSessionMax].Verdict != "refuse" {
		t.Fatalf("%+v", l[HorsSessionMax])
	}
}

func TestHorsSessionBorneDestinations(t *testing.T) {
	var n atomic.Int64
	srv := serveurCharge(func(*http.Request) []byte { return []byte{byte(n.Add(1))} })
	defer srv.Close()
	tor := &torFactice{}
	dests := []string{"1.2.3.4:80", "1.2.3.5:80", "1.2.3.6:80", "1.2.3.7:80", "1.2.3.8:80", "1.2.3.4:80"}
	b := bancCollecte(t, reglageCollecte, true, dests, tor, srv, false)
	for range dests {
		b.getBrut(t, "http", "x", "/m")
	}
	l := attendreLignes(t, b.p, "p1", len(dests))
	if l[4].Raison != "hors_session_tor_borne_destinations" {
		t.Fatalf("5e destination : %+v", l[4])
	}
	if l[5].Verdict != "relaye" {
		t.Fatalf("destination déjà retenue : %+v", l[5])
	}
}

func TestHorsSessionBorneSimultanes(t *testing.T) {
	p := Nouveau("127.0.0.1", t.TempDir(), t.TempDir())
	p.init()
	d := netip.MustParseAddrPort("1.2.3.4:80")
	if p.prendreHorsSession("p1", d) != "" || p.prendreHorsSession("p1", d) != "" {
		t.Fatal("deux à la fois admis")
	}
	if r := p.prendreHorsSession("p1", d); r != "borne_simultanes" {
		t.Fatal(r)
	}
	p.rendreHorsSession("p1")
	if p.prendreHorsSession("p1", d) != "" {
		t.Fatal("place rendue")
	}
}

func TestHorsSessionBorneTaille(t *testing.T) {
	gros := make([]byte, HorsSessionTailleMax+1)
	srv := serveurCharge(func(*http.Request) []byte { return gros })
	defer srv.Close()
	tor := &torFactice{}
	b := bancCollecte(t, reglageCollecte, true, []string{"1.2.3.4:80"}, tor, srv, false)
	b.getBrut(t, "http", "1.2.3.4", "/gros")
	l := attendreLignes(t, b.p, "p1", 1)
	if l[0].Raison != "hors_session_tor_trop_grand" {
		t.Fatalf("%+v", l[0])
	}
	m, _ := filepath.Glob(filepath.Join(b.p.dossier("p1"), "charges", "*"))
	if len(m) != 0 {
		t.Fatal("rien ne doit rester", m)
	}
}

func TestHorsSessionPortRefuse(t *testing.T) {
	srv := serveurCharge(func(*http.Request) []byte { return []byte("x") })
	defer srv.Close()
	tor := &torFactice{}
	b := bancCollecte(t, reglageCollecte, true, []string{"1.2.3.4:25"}, tor, srv, false)
	b.getBrut(t, "http", "1.2.3.4", "/Mozi.m")
	l := attendreLignes(t, b.p, "p1", 1)
	if l[0].Verdict != "refuse" || l[0].Raison != "hors_session_tor_port" || tor.appel.Load() != 0 {
		t.Fatalf("port 25 : %+v tor=%d", l[0], tor.appel.Load())
	}
}

func TestHorsSessionHoteRefuse(t *testing.T) {
	srv := serveurCharge(func(*http.Request) []byte { return []byte("x") })
	defer srv.Close()
	for _, h := range []string{"a_b!c", strings.Repeat("a", 254), "[2001:db8::1]"} {
		tor := &torFactice{}
		b := bancCollecte(t, reglageCollecte, true, []string{"1.2.3.4:80"}, tor, srv, false)
		b.getBrut(t, "http", h, "/Mozi.m")
		l := attendreLignes(t, b.p, "p1", 1)
		if l[0].Raison != "hors_session_tor_hote" || tor.appel.Load() != 0 {
			t.Fatalf("%q : %+v", h, l[0])
		}
	}
	if !hoteValide("") || !hoteValide("peer.example.net") || !hoteValide("1.2.3.4") || hoteValide("::1") {
		t.Fatal("hoteValide")
	}
}

// Deux rangements simultanés du même contenu : un seul « collecté », l'autre « connue ».
func TestRangerMemeShaSimultane(t *testing.T) {
	p := Nouveau("127.0.0.1", t.TempDir(), t.TempDir())
	p.init()
	e := p.etat("p1")
	var wg sync.WaitGroup
	var connues atomic.Int64
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := p.ranger(context.Background(), "p1", e, HorsSessionDelai, func(_ context.Context, w io.Writer) error {
				_, err := w.Write([]byte("meme contenu"))
				return err
			})
			if err != nil {
				t.Error(err)
				return
			}
			if c.connue {
				connues.Add(1)
			}
			c.fermer()
		}()
	}
	wg.Wait()
	if connues.Load() != 1 {
		t.Fatalf("connues = %d, attendu 1", connues.Load())
	}
}
