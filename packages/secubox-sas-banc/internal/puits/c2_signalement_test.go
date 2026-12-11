// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func lireAlertes(t *testing.T, p *Puits, id string) []alerte {
	t.Helper()
	f, err := os.Open(filepath.Join(p.dossier(id), "alertes.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []alerte
	s := bufio.NewScanner(f)
	for s.Scan() {
		var a alerte
		if err := json.Unmarshal(s.Bytes(), &a); err != nil {
			t.Fatalf("alerte illisible : %q", s.Text())
		}
		out = append(out, a)
	}
	return out
}

func demandesGarde(t *testing.T, p *Puits) []map[string]string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(p.Run, "alertes-garde", "*.json"))
	var out []map[string]string
	for _, f := range m {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var d map[string]string
		if json.Unmarshal(b, &d) != nil {
			t.Fatalf("demande garde illisible : %q", b)
		}
		out = append(out, d)
	}
	return out
}

func attendreAlertes(t *testing.T, p *Puits, id string, n int) []alerte {
	t.Helper()
	for i := 0; i < 100; i++ {
		if a := lireAlertes(t, p, id); len(a) >= n {
			return a
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("moins de %d alerte(s) : %+v", n, lireAlertes(t, p, id))
	return nil
}

// Une tâche rapportée par le robot (iothunt result task=…) déclenche une alerte + une demande de notification garde.
func TestSignalementTacheIothunt(t *testing.T) {
	b := nouveauBanc(t, "p-sig")
	requeteIothunt(t, b, "POST", "/agent/result?agent_id=00ff&task=scan_1&rc=0", []byte("ok"))
	a := attendreAlertes(t, b.p, "p-sig", 1)
	if a[0].Type != SignalTache || a[0].Detail != "scan_1" || a[0].Passage != "p-sig" {
		t.Fatalf("alerte : %+v", a[0])
	}
	d := demandesGarde(t, b.p)
	if len(d) != 1 || d[0]["type"] != SignalTache || d[0]["texte"] == "" {
		t.Fatalf("demande garde : %+v", d)
	}
}

// Débit borné : deux tâches du même type dans la fenêtre => une seule alerte.
func TestSignalementDebitBorne(t *testing.T) {
	b := nouveauBanc(t, "p-sig2")
	for i := 0; i < 3; i++ {
		requeteIothunt(t, b, "POST", "/agent/result?agent_id=00ff&task=scan_1&rc=0", []byte("ok"))
	}
	attendreLignes(t, b.p, "p-sig2", 3)
	time.Sleep(60 * time.Millisecond)
	if a := lireAlertes(t, b.p, "p-sig2"); len(a) != 1 {
		t.Fatalf("débit non borné : %+v", a)
	}
}

// Dormant : checkin/poll sans tâche => silence (aucune alerte).
func TestSignalementDormantSilence(t *testing.T) {
	b := nouveauBanc(t, "p-sig3")
	requeteIothunt(t, b, "GET", "/agent/checkin?agent_id=00ff", nil)
	requeteIothunt(t, b, "GET", "/agent/poll?agent_id=00ff", nil)
	attendreLignes(t, b.p, "p-sig3", 2)
	time.Sleep(40 * time.Millisecond)
	if a := lireAlertes(t, b.p, "p-sig3"); len(a) != 0 {
		t.Fatalf("silence attendu : %+v", a)
	}
}

// Un announce_peer DHT (nouveau pair/C2 annoncé) déclenche une alerte, même en observation (V4 non armé).
func TestSignalementPairDHT(t *testing.T) {
	b := nouveauBanc(t, "p-sig4")
	u, _ := net.Dial("udp4", b.p.Lies["autre-udp"].String())
	defer u.Close()
	u.Write([]byte("d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest +
		"4:porti6881e5:token2:xxe1:q13:announce_peer1:t2:aa1:y1:qe"))
	a := attendreAlertes(t, b.p, "p-sig4", 1)
	if a[0].Type != SignalPair {
		t.Fatalf("alerte : %+v", a[0])
	}
}

// Un module poussé par le C2 (relais vivant par Tor) déclenche une alerte module_pousse.
func TestSignalementModulePousse(t *testing.T) {
	reel := []byte("ELF module réel")
	c2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(reel) }))
	defer c2.Close()
	c2ap := netip.MustParseAddrPort(c2.Listener.Addr().String())
	cible := netip.MustParseAddrPort("8.8.4.4:8081")
	b := nouveauBancAvec(t, "p-sig5", func(b *banc) {
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) { return cible, nil }
		b.p.ComposerTor = func(ctx context.Context, _ string, _ netip.AddrPort, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", c2ap.String())
		}
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2),
			[]byte(`{"relais":{"actif":true,"socks":"127.0.0.1:9058"},"vivant":["8.8.4.4:8081"]}`), 0o644)
	})
	requeteIothunt(t, b, "GET", "/agent/install?token=X", nil)
	a := attendreAlertes(t, b.p, "p-sig5", 1)
	if a[0].Type != SignalModule || a[0].Detail == "" {
		t.Fatalf("alerte : %+v", a[0])
	}
}
