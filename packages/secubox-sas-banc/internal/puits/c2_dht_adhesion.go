// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"net"
	"net/netip"
	"strconv"
	"time"
)

// origineAdhesion : destination d'origine complète (IP:port) d'un datagramme de l'écouteur « autre » (IP_RECVORIGDSTADDR,
// TPROXY). Sans lecteur posé (non-linux, tests qui ne l'injectent pas) : pas d'origine, donc pas de relai.
func (p *Puits) origineAdhesion(oob []byte) (netip.AddrPort, bool) {
	if p.OrigUDPPort == nil {
		return netip.AddrPort{}, false
	}
	return p.OrigUDPPort(oob)
}

// repondreSource : rend la réponse DHT réelle au clone en usurpant la source (le nœud interrogé) si un émetteur
// transparent est posé ; sinon repli sur repondreUDP (source = le puits), suffisant pour les tests.
func (p *Puits) repondreSource(pc net.PacketConn, uc *net.UDPConn, src *net.UDPAddr, srcAddr net.Addr, source netip.AddrPort, rep []byte) bool {
	if p.RepondreSource != nil {
		return p.RepondreSource(pc, uc, src, srcAddr, source, rep)
	}
	return p.repondreUDP(pc, uc, src, srcAddr, rep)
}

// masquerAddrPort : « <hote>:<port> » — l'IP du nœud réel n'est jamais affichée en clair (design : adresses masquées).
func masquerAddrPort(ap netip.AddrPort) string {
	return "<hote>:" + strconv.Itoa(int(ap.Port()))
}

// SBX Vivarium, V5 (#4666, Partie B) — ADHÉSION RÉELLE à la DHT Mozi en UDP direct depuis le banc (gk6). Quand V5 est
// ARMÉ pour le passage (v5=true dans c2.json, geste administrateur, gk6 uniquement), le puits RELAIE les requêtes KRPC
// du clone (ping / find_node / get_peers) vers le VRAI nœud que le clone visait (IP:port d'origine, récupéré par
// TPROXY), et rend la réponse réelle au clone. Le robot trouve alors de vrais pairs et reçoit ses VRAIS ordres (que le
// décodeur de config, c2_dht.go/c2_dht_config.go, lit) ; la collecte des charges (Partie A) se déclenche sur ces ordres.
//
// FRONTIÈRE DE CONFINEMENT (non négociable) :
//   - OBSERVE + REÇOIT seulement : announce_peer n'est JAMAIS relayé (aucune republication de la config, aucun nœud bot
//     fonctionnel annoncé à la vraie DHT) ; on ne répond jamais à la requête d'un tiers avec des données réelles ;
//     aucun ordre n'est exécuté ; aucune attaque n'est relayée.
//   - Seule une destination PUBLIQUE (Permise) est jointe ; jamais le pont 10.101.0.0/24 ni une adresse privée.
//   - Borné par passage : AdhesionPairsMax pairs distincts, AdhesionDatagrammesMax datagrammes sortants, un délai de
//     lecture court par requête (la vie du clone borne le reste).
//   - gk6 : l'armement (v5) n'est posé que là où le marqueur de banc existe (refusé par le ctl hors banc).

const (
	// AdhesionPairsMax : nœuds DHT RÉELS distincts joints au plus pour un passage (canal borné, pas de balayage).
	AdhesionPairsMax = 32
	// AdhesionDatagrammesMax : datagrammes relayés sortants au plus pour un passage (anti-amplification / anti-inondation).
	AdhesionDatagrammesMax = 256
	// adhesionReponseMax : octets lus au plus d'une réponse DHT réelle (un message KRPC tient dans ~1,5 Kio).
	adhesionReponseMax = 2048
	// adhesionDelai : attente au plus d'une réponse réelle par requête relayée.
	adhesionDelai = 3 * time.Second
)

// adhesionRelayable : seules les requêtes de LECTURE de la DHT sont relayées. announce_peer (écriture / publication) ne
// l'est JAMAIS : la relayer ferait du banc un nœud bot fonctionnel qui republie la config — interdit.
func adhesionRelayable(typ string) bool {
	switch typ {
	case "q_ping", "q_find_node", "q_get_peers":
		return true
	default:
		return false
	}
}

// adhesionAutorise : réserve (sous verrou) le droit de relayer un datagramme de plus vers `dest` pour ce passage, dans
// les bornes (pairs distincts, datagrammes). Faux = borne atteinte, on ne relaie pas (observation).
func (p *Puits) adhesionAutorise(id string, dest netip.AddrPort) bool {
	if id == HorsPassage {
		return false
	}
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.adhesionPairs == nil {
		e.adhesionPairs = map[netip.AddrPort]bool{}
	}
	if !e.adhesionPairs[dest] && len(e.adhesionPairs) >= AdhesionPairsMax {
		return false
	}
	if e.adhesionDatagrammes >= AdhesionDatagrammesMax {
		return false
	}
	e.adhesionPairs[dest] = true
	e.adhesionDatagrammes++
	return true
}

// relayerDHT : relaie une requête KRPC de lecture du clone vers le vrai nœud `dest` et rend la réponse réelle (bornée),
// ou nil. `dest` DOIT être publique (Permise) ; sinon aucune sortie. La sortie passe par ComposerUDP (seule sortie UDP
// du puits), un délai court la borne. Jamais appelée pour announce_peer (voir adhesionRelayable).
func (p *Puits) relayerDHT(id string, dest netip.AddrPort, requete []byte) []byte {
	// Défense en profondeur (gk6) : le puits refuse l'adhésion réelle si le marqueur de banc est absent, même si un
	// c2.json portait v5:true (état copié, régression). Indépendant de la grille d'armement de vivarium.py.
	if !p.SurBanc {
		return nil
	}
	if !p.Garde(dest.Addr()) || dest.Port() == 0 || len(requete) == 0 || len(requete) > krpcOctetsMax {
		return nil
	}
	if !p.adhesionAutorise(id, dest) {
		return nil
	}
	pc, err := p.ComposerUDP()
	if err != nil {
		return nil
	}
	defer pc.Close()
	pc.SetDeadline(time.Now().Add(adhesionDelai))
	serveur := net.UDPAddrFromAddrPort(dest)
	if _, err := pc.WriteTo(requete, serveur); err != nil {
		return nil
	}
	buf := make([]byte, adhesionReponseMax)
	for {
		n, src, err := pc.ReadFrom(buf)
		if err != nil {
			return nil
		}
		u, ok := src.(*net.UDPAddr)
		if !ok {
			continue
		}
		a, ok := netip.AddrFromSlice(u.IP)
		if !ok || a.Unmap() != dest.Addr() { // seule la réponse DU nœud interrogé est rendue au clone
			continue
		}
		if n <= 0 {
			return nil
		}
		return buf[:n]
	}
}
