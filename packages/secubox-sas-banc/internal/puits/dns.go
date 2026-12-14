// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// RepondreDNS : toute question A (IN) reçoit l'adresse du puits ; AAAA et autres : NOERROR sans réponse (le clone
// retombe sur l'IPv4). Rend la réponse et le nom demandé ; erreur si la requête est illisible (rien n'est répondu).
func RepondreDNS(req []byte, puits netip.Addr) ([]byte, string, error) {
	if len(req) < 12 || req[2]&0x80 != 0 || binary.BigEndian.Uint16(req[4:6]) != 1 {
		return nil, "", errors.New("requête DNS illisible")
	}
	i := 12
	var labels []string
	for {
		if i >= len(req) {
			return nil, "", errors.New("nom tronqué")
		}
		l := int(req[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(req) {
			return nil, "", errors.New("étiquette invalide")
		}
		labels = append(labels, string(req[i:i+l]))
		i += l
	}
	if i+4 > len(req) {
		return nil, "", errors.New("question tronquée")
	}
	qtype, qclass := binary.BigEndian.Uint16(req[i:]), binary.BigEndian.Uint16(req[i+2:])
	fin := i + 4
	nom := strings.ToLower(strings.Join(labels, "."))
	if len(nom) > 253 {
		return nil, "", errors.New("nom trop long")
	}
	r := make([]byte, 0, fin+16)
	r = append(r, req[0], req[1], 0x80|req[2]&0x79|0x04, 0x80, 0, 1, 0, 0, 0, 0, 0, 0)
	r = append(r, req[12:fin]...)
	if qtype == 1 && qclass == 1 && puits.Is4() {
		binary.BigEndian.PutUint16(r[6:8], 1)
		a := puits.As4()
		r = append(r, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, a[0], a[1], a[2], a[3])
	}
	return r, nom, nil
}

func (p *Puits) servirDNSUDP(pc net.PacketConn, puits netip.Addr) {
	buf := make([]byte, 512)
	for {
		n, de, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		req := append([]byte(nil), buf[:n]...)
		// Résolution Tor possible (#4666) : jamais bloquer la boucle UDP ; au plus dnsTorSimultanes en cours, sinon
		// réponse immédiate (l'adresse du puits, comme avant).
		select {
		case p.semDNS <- struct{}{}:
			go func() {
				defer func() { <-p.semDNS }()
				rep, nom, err := p.repondreDNS(req, puits)
				if err != nil {
					return
				}
				p.noterDNS(adresseDe(de), nom)
				pc.WriteTo(rep, de)
			}()
		default:
			rep, nom, err := RepondreDNS(req, puits)
			p.Journaliser(p.Passage(), "dns", nom, 53, int64(n), "puits")
			if err != nil {
				continue
			}
			p.noterDNS(adresseDe(de), nom)
			pc.WriteTo(rep, de)
		}
	}
}

func (p *Puits) servirDNSTCP(ln net.Listener, puits netip.Addr) {
	p.accepter(ln, func(c net.Conn) {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		var t [2]byte
		if _, err := io.ReadFull(c, t[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint16(t[:]))
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		// Même borne que l'UDP (#4666) : au plus dnsTorSimultanes résolutions Tor en cours ; sinon, le puits.
		var rep []byte
		var nom string
		var err error
		select {
		case p.semDNS <- struct{}{}:
			rep, nom, err = p.repondreDNS(req, puits)
			<-p.semDNS
		default:
			rep, nom, err = RepondreDNS(req, puits)
			p.Journaliser(p.Passage(), "dns", nom, 53, int64(len(req)), "puits")
		}
		if err != nil {
			return
		}
		p.noterDNS(adresseDe(c.RemoteAddr()), nom)
		binary.BigEndian.PutUint16(t[:], uint16(len(rep)))
		c.Write(append(t[:], rep...))
	})
}

// accepter : boucle d'acceptation bornée à ConnexionsMax flux simultanés (le surplus est fermé aussitôt).
func (p *Puits) accepter(ln net.Listener, f func(net.Conn)) {
	sem := make(chan struct{}, ConnexionsMax)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				defer c.Close()
				f(c)
			}()
		default:
			c.Close()
		}
	}
}
