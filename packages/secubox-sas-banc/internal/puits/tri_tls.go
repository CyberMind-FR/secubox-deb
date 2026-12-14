// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

// C2 en clair sur le port 443 (#4666, terrain gk6 14/12) : ordercatgo (Mirai) parle un protocole binaire NON TLS vers
// <C2>:443. Le serveur HTTPS du puits l'avalait (« first record does not look like a TLS handshake ») : aucun échange
// réel n'était relayé. En relais TRANSPARENT armé seulement, on regarde le premier octet : 0x16 (poignée de main TLS)
// reste au serveur HTTPS du puits ; tout autre début de flux (ou un client muet, C2 « serveur d'abord ») part au corps
// C2 commun (traiterC2 : retente, plafonds, Tor isolé). Hors transparent armé : comportement inchangé, aucun tri.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// octetTLS : premier octet d'un enregistrement TLS « handshake ».
const octetTLS = 0x16

// ecouteurTriTLS : enveloppe l'écouteur 443 ; Accept rend les seules connexions TLS (ou toutes, hors transparent).
type ecouteurTriTLS struct {
	net.Listener
	p     *Puits
	ch    chan net.Conn
	ferme chan struct{}
	une   sync.Once
	semC2 chan struct{} // borne propre aux sessions C2 : elles ne prennent jamais les places TLS du 443
}

func (p *Puits) trierTLS(ln net.Listener) net.Listener {
	l := &ecouteurTriTLS{Listener: ln, p: p, ch: make(chan net.Conn), ferme: make(chan struct{}),
		semC2: make(chan struct{}, max(1, ConnexionsMax/2))} // la moitié au plus : le TLS garde sa part
	go l.boucle()
	return l
}

func (l *ecouteurTriTLS) boucle() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				l.Close()
				return
			}
			l.p.journalPuits("puits : écouteur 443 : %v", err)
			time.Sleep(time.Second)
			continue
		}
		go l.aiguiller(c)
	}
}

// aiguiller : TLS (ou hors transparent) → serveur HTTPS ; sinon corps C2, connexion fermée ensuite.
func (l *ecouteurTriTLS) aiguiller(c net.Conn) {
	if !l.p.SurBanc {
		l.remettre(c)
		return
	}
	if ap, err := l.p.OrigDst(c); err == nil {
		id := l.p.Passage()
		if l.p.transparentPermis(id, ap, l.p.reglageC2().Relais) {
			tete := make([]byte, 2)
			c.SetReadDeadline(time.Now().Add(triDelai))
			n, err := io.ReadFull(c, tete)
			c.SetReadDeadline(time.Time{})
			flux := io.MultiReader(bytes.NewReader(tete[:n]), c)
			if n == 0 && err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				c.Close() // fermé aussitôt : rien à enregistrer
				return
			}
			// TLS = 0x16 puis version 0x03 ; un client muet (C2 « serveur d'abord ») part au corps C2.
			if n != 2 || tete[0] != octetTLS || tete[1] != 0x03 {
				defer c.Close()
				select {
				case l.semC2 <- struct{}{}:
					defer func() { <-l.semC2 }()
				default:
					return // sessions C2 au plafond : connexion fermée
				}
				l.p.journalPuits("puits : flux non TLS vers %s (passage %s), corps C2", ap, id)
				l.p.traiterC2(c, flux, ap.Addr().String(), int(ap.Port()), false)
				return
			}
			c = connFlux{Conn: c, r: flux}
		}
	}
	l.remettre(c)
}

func (l *ecouteurTriTLS) remettre(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.ferme:
		c.Close()
	}
}

func (l *ecouteurTriTLS) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.ferme:
		return nil, net.ErrClosed
	}
}

func (l *ecouteurTriTLS) Close() error {
	l.une.Do(func() { close(l.ferme); l.Listener.Close() })
	return nil
}
