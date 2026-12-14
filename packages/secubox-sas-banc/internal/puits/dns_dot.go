// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

// DNS chiffré (DoT, port 853) répondu par le banc (#4666). Constat gk6 13/12 (88441e29) : le robot résout son C2 par
// DoT vers un résolveur public ; relayé tel quel, le nom du C2 reste invisible. Quand le relais transparent est ARMÉ
// (mêmes conditions que la résolution Tor, dnsTorPermis), une connexion vers :853 est INTERCEPTÉE : le puits termine le
// TLS (certificat autosigné du puits), lit les requêtes DNS, les résout par Tor (adresseDNSTor, mêmes bornes) et répond.
// Le nom demandé est journalisé. Si le robot refuse le certificat (poignée de main en échec), ce serveur DoT est noté
// pour le passage : ses connexions suivantes repartent par le relais transparent normal (jamais de robot cassé).

const (
	dotPort         = 853
	dotRequetesMax  = 16 // requêtes au plus par connexion interceptée
	dotRequeteMax   = 4096
	dotPoigneeDelai = 10 * time.Second
	dotRefusMax     = 64 // serveurs DoT refusés notés au plus par passage
)

// connFlux : net.Conn dont la lecture vient de r (flux du robot, octets déjà lus compris) ; écriture, adresses,
// échéances et fermeture : la connexion du robot.
type connFlux struct {
	net.Conn
	r io.Reader
}

func (c connFlux) Read(b []byte) (int, error) { return c.r.Read(b) }

// dotIntercepte : connexion vers :853, relais transparent armé (dnsTorPermis), serveur DoT jamais refusé ce passage.
func (p *Puits) dotIntercepte(id string, dest netip.AddrPort) bool {
	if dest.Port() != dotPort || p.tlsConf == nil {
		return false
	}
	if _, ok := p.dnsTorPermis(id); !ok {
		return false
	}
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	return !e.dotRefus[dest]
}

func (p *Puits) noterDotRefus(id string, dest netip.AddrPort) {
	e := p.etat(id)
	p.mu.Lock()
	if e.dotRefus == nil {
		e.dotRefus = map[netip.AddrPort]bool{}
	}
	plein := len(e.dotRefus) >= dotRefusMax && !e.dotRefus[dest]
	if !plein {
		e.dotRefus[dest] = true
	}
	p.mu.Unlock()
	if plein {
		p.journalPuits("puits : table des refus DoT pleine (passage %s), %s reste intercepté", id, masquerAddrPort(dest))
	}
	p.retenteTransparent(id, dest) // ce contact compte : la reconnexion suivante est relayée sans attendre
}

// servirDoT : TLS terminé par le puits, requêtes DNS sur TCP (préfixe de longueur), réponses de repondreDNS (Tor si
// armé, sinon le puits). enreg reçoit les octets (chiffrés) envoyés par le robot, comme pour tout échange C2. Rend
// (octets lus du robot, verdict, raison).
func (p *Puits) servirDoT(c net.Conn, flux io.Reader, enreg io.Writer, id string, dest netip.AddrPort) (int64, string, string) {
	compte := &compteur{r: io.TeeReader(flux, enreg)}
	t := tls.Server(connFlux{Conn: c, r: compte}, p.tlsConf)
	c.SetDeadline(time.Now().Add(dotPoigneeDelai))
	if err := t.Handshake(); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// Robot muet ou trop lent : rien de conclu sur le certificat, rien n'est noté (pas de relais déclenché).
			return compte.n, "puits", "c2_dot_delai_"
		}
		p.noterDotRefus(id, dest)
		p.journalPuits("puits : DoT intercepté refusé par le robot (passage %s : %v), relais transparent ensuite", id, err)
		return compte.n, "puits", "c2_dot_refus_"
	}
	c.SetDeadline(time.Now().Add(acceptantDelai))
	for i := 0; i < dotRequetesMax; i++ {
		var lg [2]byte
		if _, err := io.ReadFull(t, lg[:]); err != nil {
			break
		}
		l := int(binary.BigEndian.Uint16(lg[:]))
		if l == 0 || l > dotRequeteMax {
			break
		}
		req := make([]byte, l)
		if _, err := io.ReadFull(t, req); err != nil {
			break
		}
		rep, _, err := p.repondreDNSPour(id, req, p.adresseDNS)
		if err != nil {
			break
		}
		binary.BigEndian.PutUint16(lg[:], uint16(len(rep)))
		if _, err := t.Write(append(lg[:], rep...)); err != nil {
			break
		}
	}
	t.Close()
	return compte.n, "puits", "c2_dot_intercepte_"
}

// compteur : octets lus du robot (chiffrés), pour la ligne du journal.
type compteur struct {
	r io.Reader
	n int64
}

func (c *compteur) Read(b []byte) (int, error) {
	k, err := c.r.Read(b)
	c.n += int64(k)
	return k, err
}
