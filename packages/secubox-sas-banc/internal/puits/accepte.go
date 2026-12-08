// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"errors"
	"io"
	"net"
	"time"
)

// Acceptant (port 19999) : tout flux TCP/UDP qui n'est ni DNS ni téléchargement. Accepté, compté, journalisé ;
// JAMAIS relayé : aucun chemin de ce fichier n'appelle composer/ComposerUDP.

const (
	acceptantDelai = 20 * time.Second
	acceptantMax   = 1 << 20
)

func (p *Puits) servirAutreTCP(ln net.Listener) {
	p.accepter(ln, func(c net.Conn) {
		dest, port := "inconnu", 0
		if ap, err := p.OrigDst(c); err == nil {
			// Connexion de données FTP passive (redirigée ici par nft) : remise à la session qui l'attend.
			if a := p.prendrePASV(adresseDe(c.RemoteAddr()), int(ap.Port())); a != nil {
				a.conn <- c // tampon de 1, une seule remise par attente
				select {
				case <-a.fini: // la session a fini avec la connexion
				case <-time.After(3 * time.Minute):
				}
				return
			}
			dest, port = ap.Addr().String(), int(ap.Port())
		}
		c.SetDeadline(time.Now().Add(acceptantDelai))
		n, _ := io.Copy(io.Discard, io.LimitReader(c, acceptantMax))
		p.Journaliser(p.Passage(), "tcp", dest, port, n, "puits")
	})
}

// servirAutreUDP : la destination d'origine d'un datagramme redirigé n'est pas disponible (REDIRECT ne la rend pas
// par getsockopt en UDP) : dest = « inconnu », port = 0, octets = taille du datagramme.
func (p *Puits) servirAutreUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.Journaliser(p.Passage(), "udp", "inconnu", 0, int64(n), "puits")
	}
}
