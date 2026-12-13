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

// fauxNoeudDHT : un faux « vrai » nœud DHT sur 127.0.0.1 qui répond `reponse` à toute requête. Rend son AddrPort.
func fauxNoeudDHT(t *testing.T, reponse string) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 0 {
				pc.WriteTo([]byte(reponse), src)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func armerV5(t *testing.T, passage string, noeud netip.AddrPort) *banc {
	t.Helper()
	return nouveauBancAvec(t, passage, func(b *banc) {
		b.p.SurBanc = true             // gk6 : marqueur de banc présent (le dépôt de test n'en a pas)
		b.p.Garde = boucleLocaleAdmise // 127.0.0.1 = le faux nœud « public »
		b.p.OrigUDPPort = func([]byte) (netip.AddrPort, bool) { return noeud, true }
		// Pas d'usurpation de source en test (CAP_NET_ADMIN absent) : réponse rendue en clair depuis le puits.
		b.p.RepondreSource = func(pc net.PacketConn, uc *net.UDPConn, src *net.UDPAddr, srcAddr net.Addr, _ netip.AddrPort, rep []byte) bool {
			return b.p.repondreUDP(pc, uc, src, srcAddr, rep)
		}
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(`{"reponse":"rien","v5":true}`), 0o644)
	})
}

// V5 armé : une requête de lecture (get_peers) est RELAYÉE au vrai nœud, et sa réponse RÉELLE revient au clone.
func TestV5AdhesionRelaieGetPeers(t *testing.T) {
	rep := "d1:rd2:id20:" + noeudTest + "5:token2:zz6:valuesl6:\x01\x01\x01\x01\x1a\x1beee1:t2:aa1:y1:re"
	noeud := fauxNoeudDHT(t, rep)
	b := armerV5(t, "p-v5", noeud)
	pkt := "d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "e1:q9:get_peers1:t2:aa1:y1:qe"
	got := dialoguerDHT(t, b, pkt)
	if string(got) != rep {
		t.Fatalf("réponse réelle non rendue au clone : %q", got)
	}
	l := attendreLignes(t, b.p, "p-v5", 1)[0]
	if l.Raison != "dht_q_get_peers_adhesion" || l.Verdict != "relaye" {
		t.Fatalf("journal adhésion : %+v", l)
	}
	if l.Dest != masquerAddrPort(noeud) {
		t.Fatalf("adresse non masquée : %q", l.Dest)
	}
	if b.sorties.Load() == 0 {
		t.Fatal("aucune sortie réelle alors que l'adhésion relaie")
	}
}

// announce_peer n'est JAMAIS relayé (pas de republication) : aucune sortie réelle, retombe sur l'observation/V4.
func TestV5AnnouncePeerJamaisRelaye(t *testing.T) {
	noeud := fauxNoeudDHT(t, "d1:rd2:id20:"+noeudTest+"e1:t2:aa1:y1:re")
	b := armerV5(t, "p-v5a", noeud)
	pkt := "d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest +
		"4:porti6881e5:token2:xxe1:q13:announce_peer1:t2:aa1:y1:qe"
	dialoguerDHT(t, b, pkt)
	l := attendreLignes(t, b.p, "p-v5a", 1)[0]
	if l.Raison == "dht_q_announce_peer_adhesion" || l.Verdict == "relaye" {
		t.Fatalf("announce_peer relayé (interdit) : %+v", l)
	}
	if b.sorties.Load() != 0 {
		t.Fatalf("sortie réelle pour announce_peer : %d", b.sorties.Load())
	}
}

// Défense en profondeur : hors banc (SurBanc faux), même V5 armé ne relaie rien — gk2 ne rejoint jamais la vraie DHT.
func TestV5HorsBancPasDeRelai(t *testing.T) {
	noeud := fauxNoeudDHT(t, "d1:rd2:id20:"+noeudTest+"e1:t2:aa1:y1:re")
	b := nouveauBancAvec(t, "p-v5h", func(b *banc) {
		b.p.SurBanc = false // hors banc
		b.p.Garde = boucleLocaleAdmise
		b.p.OrigUDPPort = func([]byte) (netip.AddrPort, bool) { return noeud, true }
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(`{"v5":true}`), 0o644)
	})
	pkt := "d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "e1:q9:get_peers1:t2:aa1:y1:qe"
	dialoguerDHT(t, b, pkt)
	if b.sorties.Load() != 0 {
		t.Fatalf("sortie réelle hors banc : %d", b.sorties.Load())
	}
}

// V5 non armé (défaut) : rien n'est relayé, observation seule.
func TestV5NonArmePasDeRelai(t *testing.T) {
	noeud := fauxNoeudDHT(t, "d1:rd2:id20:"+noeudTest+"e1:t2:aa1:y1:re")
	b := nouveauBancAvec(t, "p-v5b", func(b *banc) {
		b.p.Garde = boucleLocaleAdmise
		b.p.OrigUDPPort = func([]byte) (netip.AddrPort, bool) { return noeud, true }
	})
	pkt := "d1:ad2:id20:" + noeudTest + "9:info_hash20:" + hashTest + "e1:q9:get_peers1:t2:aa1:y1:qe"
	if got := dialoguerDHT(t, b, pkt); len(got) != 0 {
		t.Fatalf("réponse sans armement V5 : %q", got)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie réelle sans armement")
	}
}

// Jamais vers une adresse privée/pont : refusé par la garde, aucune sortie.
func TestV5JamaisVersPrive(t *testing.T) {
	prive := netip.MustParseAddrPort("10.101.0.2:6881")
	b := nouveauBancAvec(t, "p-v5c", func(b *banc) {
		b.p.SurBanc = true
		b.p.OrigUDPPort = func([]byte) (netip.AddrPort, bool) { return prive, true }
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(`{"v5":true}`), 0o644)
	})
	pkt := "d1:ad2:id20:" + noeudTest + "e1:q9:find_node1:t2:aa1:y1:qe"
	dialoguerDHT(t, b, pkt)
	if b.sorties.Load() != 0 {
		t.Fatalf("sortie vers une adresse privée : %d", b.sorties.Load())
	}
}

// Borne de pairs : au-delà d'AdhesionPairsMax nœuds distincts, plus de relai (canal borné).
func TestV5BornePairs(t *testing.T) {
	if ok := (&Puits{Garde: boucleLocaleAdmise, etats: map[string]*etatPassage{}}).bornePairsOK(t); !ok {
		t.Fatal("borne pairs")
	}
}

func (p *Puits) bornePairsOK(t *testing.T) bool {
	t.Helper()
	for i := 0; i < AdhesionPairsMax; i++ {
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 6881)
		if !p.adhesionAutorise("p", ap) {
			t.Fatalf("pair %d refusé sous la borne", i)
		}
	}
	trop := netip.MustParseAddrPort("203.0.113.9:6881")
	return !p.adhesionAutorise("p", trop) // un nœud distinct de plus : refusé
}
