// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func pontAttendu(t *testing.T, ip4 []byte) {
	t.Helper()
	a := netip.AddrFrom4([4]byte(ip4))
	if !a.IsPrivate() || a.String()[:len("10.101.0.")] != "10.101.0." {
		t.Fatalf("adresse hors pont 10.101.0.0/24 désignée : %v", a)
	}
}

// decoderR : décode une réponse KRPC et rend son dictionnaire « r ».
func decoderR(t *testing.T, b []byte) map[string]any {
	t.Helper()
	d := &bdec{b: b}
	v, ok := d.valeur(0)
	if !ok || d.i != len(b) {
		t.Fatalf("réponse illisible : %q", b)
	}
	m, _ := v.(map[string]any)
	if y, _ := m["y"].(string); y != "r" {
		t.Fatalf("pas une réponse : %q", b)
	}
	if tid, _ := m["t"].(string); tid != "aa" {
		t.Fatalf("transaction id non rejoué : %q", b)
	}
	r, _ := m["r"].(map[string]any)
	if r == nil {
		t.Fatalf("dictionnaire r absent : %q", b)
	}
	return r
}

func dialoguerDHT(t *testing.T, b *banc, pkt string) []byte {
	t.Helper()
	u, err := net.Dial("udp4", b.p.Lies["autre-udp"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.Write([]byte(pkt))
	u.SetReadDeadline(deadlineCourte())
	rep := make([]byte, 2048)
	n, _ := u.Read(rep)
	return rep[:n]
}

// V4 armé : get_peers reçoit une réponse `values` qui ne désigne QUE le pont (10.101.0.0/24), jamais un pair public ;
// un jeton est présent ; aucune sortie réelle.
func TestV4GetPeersReponsePontSeulement(t *testing.T) {
	b := nouveauBancAvec(t, "p-v4", func(b *banc) {
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(`{"reponse":"rien","v4":true}`), 0o644)
	})
	pkt := "d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "e1:q9:get_peers1:t2:aa1:y1:qe"
	rep := dialoguerDHT(t, b, pkt)
	if len(rep) == 0 {
		t.Fatal("aucune réponse V4 armée")
	}
	r := decoderR(t, rep)
	if _, ok := r["token"].(string); !ok {
		t.Fatalf("token absent : %+v", r)
	}
	vals, ok := r["values"].([]any)
	if !ok || len(vals) == 0 {
		t.Fatalf("values absentes : %+v", r)
	}
	for _, v := range vals {
		s, _ := v.(string)
		if len(s) != 6 {
			t.Fatalf("pair compact non 6 octets : %q", s)
		}
		pontAttendu(t, []byte(s[:4]))
	}
	l := attendreLignes(t, b.p, "p-v4", 1)[0]
	if l.Raison != "dht_q_get_peers_pont" || l.Krpc != "q_get_peers" {
		t.Fatalf("journal : %+v", l)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie réelle pour une réponse DHT")
	}
}

// V4 armé : find_node reçoit des `nodes` compacts ne désignant que le pont.
func TestV4FindNodeReponsePont(t *testing.T) {
	b := nouveauBancAvec(t, "p-v4b", func(b *banc) {
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(`{"v4":true}`), 0o644)
	})
	pkt := "d1:ad2:id20:" + noeudTest + "6:target20:" + hashTest + "e1:q9:find_node1:t2:aa1:y1:qe"
	rep := dialoguerDHT(t, b, pkt)
	r := decoderR(t, rep)
	nodes, ok := r["nodes"].(string)
	if !ok || len(nodes)%26 != 0 || len(nodes) == 0 {
		t.Fatalf("nodes compacts invalides : %q", nodes)
	}
	for i := 0; i < len(nodes); i += 26 {
		pontAttendu(t, []byte(nodes[i+20:i+24])) // 20 id + 4 IP
	}
}

// V4 armé : announce_peer est acquitté (r:{id}) et ENREGISTRÉ, jamais propagé (aucune sortie réelle).
func TestV4AnnouncePeerAcquitteEtEnregistre(t *testing.T) {
	b := nouveauBancAvec(t, "p-v4c", func(b *banc) {
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(`{"v4":true}`), 0o644)
	})
	pkt := "d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest +
		"4:porti6881e5:token2:xxe1:q13:announce_peer1:t2:aa1:y1:qe"
	rep := dialoguerDHT(t, b, pkt)
	r := decoderR(t, rep)
	if _, ok := r["id"].(string); !ok {
		t.Fatalf("acquittement sans id : %+v", r)
	}
	l := attendreLignes(t, b.p, "p-v4c", 1)[0]
	if l.Krpc != "q_announce_peer" || l.InfoHash == "" || l.Raison != "dht_q_announce_peer_pont" {
		t.Fatalf("announce non enregistré : %+v", l)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie réelle")
	}
}

// V4 NON armé (défaut) : aucune réponse — observation seule, #4661 inchangé.
func TestV4NonArmeObservationSeule(t *testing.T) {
	b := nouveauBanc(t, "p-v4d")
	pkt := "d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "e1:q9:get_peers1:t2:aa1:y1:qe"
	if rep := dialoguerDHT(t, b, pkt); len(rep) != 0 {
		t.Fatalf("réponse sans armement V4 : %q", rep)
	}
	l := attendreLignes(t, b.p, "p-v4d", 1)[0]
	if l.Raison != "dht_q_get_peers" {
		t.Fatalf("observation : %+v", l)
	}
}
