// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func deadlineCourte() time.Time { return time.Now().Add(300 * time.Millisecond) }

var (
	noeudTest = strings.Repeat("\xab", 20)
	hashTest  = strings.Repeat("\x01", 20)
)

func TestKRPCRequetesDHT(t *testing.T) {
	cas := []struct {
		pkt, krpc, hash string
	}{
		{"d1:ad2:id20:" + noeudTest + "e1:q4:ping1:t2:aa1:y1:qe", "q_ping", ""},
		{"d1:ad2:id20:" + noeudTest + "6:target20:" + hashTest + "e1:q9:find_node1:t2:aa1:y1:qe", "q_find_node", ""},
		{"d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "e1:q9:get_peers1:t2:aa1:y1:qe", "q_get_peers",
			strings.Repeat("01", 20)},
		{"d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "4:porti6881e5:token2:xxe1:q13:announce_peer1:t2:aa1:y1:qe",
			"q_announce_peer", strings.Repeat("01", 20)},
		{"d1:ad2:id20:" + noeudTest + "e1:q6:vote!!1:t2:aa1:y1:qe", "q_autre", ""},
		{"d1:rd2:id20:" + noeudTest + "e1:t2:aa1:y1:re", "r", ""},
	}
	for _, c := range cas {
		k, ok := decoderKRPC([]byte(c.pkt))
		if !ok || k.Type != c.krpc || k.InfoHash != c.hash || k.Noeud != strings.Repeat("ab", 20) {
			t.Fatalf("%q : %+v %v", c.pkt, k, ok)
		}
	}
	k, ok := decoderKRPC([]byte("d1:eli201e5:Errore1:t2:aa1:y1:ee"))
	if !ok || k.Type != "e" || k.Noeud != "" {
		t.Fatalf("erreur : %+v", k)
	}
}

func TestKRPCRefuseMalForme(t *testing.T) {
	for _, pkt := range []string{"", "x", "d", "de", "i1e", "d1:y1:qe" + "x", "d1:y1:z" + "e", "d1:q4:pinge",
		"d1:ad2:id3:abce1:q4:ping1:y1:qe" + "", "d1:ad2:id20:" + noeudTest, "d99999999999:xe",
		"l" + strings.Repeat("l", 100) + strings.Repeat("e", 101), "d2:id20:" + noeudTest + "2:id1:xe"} {
		if k, ok := decoderKRPC([]byte(pkt)); ok && k.Noeud != "" && len(k.Noeud) != 40 {
			t.Fatalf("%q : %+v", pkt, k)
		}
	}
	if _, ok := decoderKRPC([]byte("d1:ad2:id3:abce1:q4:ping1:y1:qe")); !ok {
		t.Fatal("id court : la requête reste typée")
	}
	if _, ok := decoderKRPC([]byte("d1:y1:qe" + "x")); ok {
		t.Fatal("octets après le dictionnaire acceptés")
	}
	if _, ok := decoderKRPC([]byte("l" + strings.Repeat("l", 100) + strings.Repeat("e", 101))); ok {
		t.Fatal("profondeur non bornée")
	}
}

func FuzzKRPC(f *testing.F) {
	f.Add([]byte("d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "e1:q9:get_peers1:t2:aa1:y1:qe"))
	f.Add([]byte("d1:rd2:id20:" + noeudTest + "5:nodes26:" + strings.Repeat("z", 26) + "e1:t2:aa1:y1:re"))
	f.Add([]byte("li-1ei0e3:abce"))
	f.Fuzz(func(t *testing.T, b []byte) {
		k, ok := decoderKRPC(b)
		if !ok {
			return
		}
		if len(k.Type) > 20 || (k.Noeud != "" && len(k.Noeud) != 40) || (k.InfoHash != "" && len(k.InfoHash) != 40) {
			t.Fatalf("%+v", k)
		}
	})
}

// L'acceptant UDP rend la destination d'origine (marque nft) et décode la DHT ; aucune réponse, aucune sortie.
func TestAcceptantUDPDestinationEtDHT(t *testing.T) {
	b := nouveauBancAvec(t, "p-dht", func(b *banc) {
		b.p.OrigUDP = func([]byte) (netip.Addr, bool) { return netip.MustParseAddr("198.51.100.4"), true }
	})
	u, err := net.Dial("udp4", b.p.Lies["autre-udp"].String())
	if err != nil {
		t.Fatal(err)
	}
	pkt := "d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "e1:q9:get_peers1:t2:aa1:y1:qe"
	u.Write([]byte(pkt))
	u.Write([]byte("pas de la dht"))
	l := attendreLignes(t, b.p, "p-dht", 2)
	if l[0].Dest != "198.51.100.4" || l[0].Proto != "udp" || l[0].Verdict != "puits" || l[0].Krpc != "q_get_peers" ||
		l[0].Raison != "dht_q_get_peers" || l[0].Noeud != strings.Repeat("ab", 20) || l[0].InfoHash != strings.Repeat("01", 20) ||
		l[0].Octets != int64(len(pkt)) {
		t.Fatalf("dht : %+v", l[0])
	}
	if l[1].Dest != "198.51.100.4" || l[1].Krpc != "" || l[1].Raison != "" {
		t.Fatalf("autre : %+v", l[1])
	}
	u.SetReadDeadline(deadlineCourte())
	if n, _ := u.Read(make([]byte, 64)); n != 0 {
		t.Fatal("le puits a répondu à la DHT")
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie réseau")
	}
}
