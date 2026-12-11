// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bytes"
	"fmt"
	"net/netip"
)

// SBX Vivarium, V4 (#4663) — DHT privée (Mozi). Le décodeur (c2_dht.go) OBSERVE toujours. Quand V4 est ARMÉ pour le
// passage (v4=true dans c2.json), le puits RÉPOND en plus aux find_node/get_peers, mais NE DÉSIGNE QUE des adresses du
// pont (10.101.0.0/24 : le puits, le clone), JAMAIS un pair public : le robot Mozi croit trouver des pairs, et ne
// trouve que le vivarium. announce_peer est ENREGISTRÉ (journal) et acquitté, JAMAIS propagé. Réponse envoyée au seul
// émetteur sur le pont (jamais une sortie réelle). Sans armement : observation seule (#4661 inchangé).
//
// Invariant : aucune adresse hors 10.101.0.0/24 n'est jamais désignée. Réponse bornée (krpcReponseMax).

const (
	krpcReponseMax = 1024
	krpcTIDMax     = 32 // transaction id rejoué au plus sur 32 octets
)

// idPontDHT : identifiant de nœud (20 octets) du pont — jamais l'id d'un vrai nœud ; stable, reconnaissable.
var idPontDHT = []byte("secubox-sas-banc-pont")[:20]

// pontDHT : les SEULES adresses jamais désignées — toutes dans 10.101.0.0/24. Le puits (acceptant) et le clone.
var pontDHT = []netip.AddrPort{
	netip.MustParseAddrPort("10.101.0.1:19999"),
	netip.MustParseAddrPort("10.101.0.2:19999"),
}

// tokenPontDHT : jeton get_peers (opaque, non vérifié par Mozi) ; court et fixe.
var tokenPontDHT = []byte("sbxt")

// bStr : chaîne bencode « <len>:<octets> ».
func bStr(w *bytes.Buffer, s []byte) {
	fmt.Fprintf(w, "%d:", len(s))
	w.Write(s)
}

// nœudsPont : info compacte des nœuds du pont (26 octets chacun : 20 id + 4 IP + 2 port).
func noeudsPont() []byte {
	var b bytes.Buffer
	for _, ap := range pontDHT {
		b.Write(idPontDHT)
		a := ap.Addr().As4()
		b.Write(a[:])
		b.WriteByte(byte(ap.Port() >> 8))
		b.WriteByte(byte(ap.Port()))
	}
	return b.Bytes()
}

// pairsPont : pairs compacts (6 octets : 4 IP + 2 port) du pont, pour les `values` de get_peers.
func pairsPont() [][]byte {
	out := make([][]byte, 0, len(pontDHT))
	for _, ap := range pontDHT {
		a := ap.Addr().As4()
		out = append(out, []byte{a[0], a[1], a[2], a[3], byte(ap.Port() >> 8), byte(ap.Port())})
	}
	return out
}

// reponseKRPC : réponse KRPC bornée à un query Mozi, ou nil (type non géré, transaction id absent ou trop long). Ne
// désigne QUE des adresses du pont. L'appelant ne l'envoie qu'au seul émetteur sur le pont, et seulement si V4 est armé.
func reponseKRPC(k KRPC) []byte {
	if k.t == "" || len(k.t) > krpcTIDMax {
		return nil
	}
	var w bytes.Buffer
	w.WriteString("d1:rd2:id")
	bStr(&w, idPontDHT)
	switch k.Type {
	case "q_find_node":
		w.WriteString("5:nodes")
		bStr(&w, noeudsPont())
	case "q_get_peers":
		w.WriteString("5:token")
		bStr(&w, tokenPontDHT)
		w.WriteString("6:valuesl")
		for _, p := range pairsPont() {
			bStr(&w, p)
		}
		w.WriteString("e")
	case "q_ping", "q_announce_peer":
		// réponse minimale r:{id} : garde le robot vivant / acquitte l'annonce (jamais propagée)
	default:
		return nil
	}
	w.WriteString("e1:t")
	bStr(&w, []byte(k.t))
	w.WriteString("1:y1:re")
	if w.Len() > krpcReponseMax {
		return nil
	}
	return w.Bytes()
}
