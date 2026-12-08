// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// TFTP côté clone : seul RRQ (lecture) est relayé ; WRQ et le reste vont au puits. La destination d'origine d'un
// datagramme redirigé n'est pas connue : la cible est le dernier nom demandé au DNS du puits par ce clone ; sans nom
// récent, rien n'est relayé. Le transfert vers le clone part de la socket d'écoute (le conntrack de la redirection
// rend la réponse comme venant du port 69 demandé ; les ACK du clone y reviennent).

type sessionsTFTP struct {
	mu sync.Mutex
	m  map[string]chan []byte
}

func tftpErreur(code uint16, msg string) []byte {
	b := []byte{0, 5, byte(code >> 8), byte(code)}
	return append(append(b, msg...), 0)
}

// lireRRQ : (fichier, ok) d'un RRQ en mode octet ou netascii.
func lireRRQ(b []byte) (string, bool) {
	if len(b) < 4 || binary.BigEndian.Uint16(b) != 1 {
		return "", false
	}
	champs := bytes.SplitN(b[2:], []byte{0}, 3)
	if len(champs) < 3 || len(champs[0]) == 0 || len(champs[0]) > 255 {
		return "", false
	}
	return string(champs[0]), true
}

func (p *Puits) servirTFTP(pc net.PacketConn) {
	s := &sessionsTFTP{m: map[string]chan []byte{}}
	buf := make([]byte, 1024)
	for {
		n, de, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		s.mu.Lock()
		ch, actif := s.m[de.String()]
		s.mu.Unlock()
		if actif {
			select {
			case ch <- pkt:
			default:
			}
			continue
		}
		id := p.Passage()
		fichier, rrq := lireRRQ(pkt)
		if !rrq {
			p.Journaliser(id, "tftp", "inconnu", 69, int64(n), "puits")
			pc.WriteTo(tftpErreur(2, "acces refuse"), de)
			continue
		}
		s.mu.Lock()
		if len(s.m) >= 64 {
			s.mu.Unlock()
			continue
		}
		ch = make(chan []byte, 8)
		s.m[de.String()] = ch
		s.mu.Unlock()
		go func() {
			defer func() { s.mu.Lock(); delete(s.m, de.String()); s.mu.Unlock() }()
			p.sessionTFTP(pc, de, ch, id, fichier)
		}()
	}
}

func (p *Puits) sessionTFTP(pc net.PacketConn, de net.Addr, ch chan []byte, id, fichier string) {
	hote := p.nomRecent(adresseDe(de))
	dest := hote + "/" + strings.TrimPrefix(fichier, "/")
	if id == HorsPassage || hote == "" {
		p.Journaliser(id, "tftp", dest, 69, 0, "puits")
		pc.WriteTo(tftpErreur(1, "introuvable"), de)
		return
	}
	if !p.reserver(id) {
		p.Journaliser(id, "tftp", dest, 69, 0, "refuse")
		return // sans réponse
	}
	ctx, annule := context.WithTimeout(context.Background(), DelaiRelais)
	corps, err := p.telechargerTFTP(ctx, p.etat(id), hote, fichier)
	annule()
	if err == nil {
		_, err = p.ranger(id, corps)
	}
	if err != nil {
		p.Journaliser(id, "tftp", dest, 69, 0, "refuse")
		return
	}
	p.Journaliser(id, "tftp", dest, 69, int64(len(corps)), "relaye")
	for bloc := 1; ; bloc++ {
		debut := (bloc - 1) * 512
		if debut > len(corps) || bloc > 0xffff {
			return
		}
		fin := min(debut+512, len(corps))
		pkt := append([]byte{0, 3, byte(bloc >> 8), byte(bloc)}, corps[debut:fin]...)
		recu := false
		for essai := 0; essai < 4 && !recu; essai++ {
			pc.WriteTo(pkt, de)
			limite := time.After(3 * time.Second)
		attente:
			for {
				select {
				case a := <-ch:
					if len(a) >= 4 && binary.BigEndian.Uint16(a) == 4 && int(binary.BigEndian.Uint16(a[2:])) == bloc {
						recu = true
						break attente
					}
				case <-limite:
					break attente
				}
			}
		}
		if !recu || fin-debut < 512 {
			return
		}
	}
}

// telechargerTFTP : RRQ octet vers l'adresse vérifiée ; réponses acceptées seulement de cette adresse.
func (p *Puits) telechargerTFTP(ctx context.Context, e *etatPassage, hote, fichier string) ([]byte, error) {
	ip, err := p.cible(ctx, hote)
	if err != nil {
		return nil, err
	}
	if !p.Garde(ip) {
		return nil, ErrRefuse
	}
	pc, err := p.ComposerUDP()
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	if dl, ok := ctx.Deadline(); ok {
		pc.SetDeadline(dl)
	}
	serveur := &net.UDPAddr{IP: ip.AsSlice(), Port: p.PortsAmont["tftp"]}
	rrq := append(append(append([]byte{0, 1}, fichier...), 0), "octet\x00"...)
	if _, err := pc.WriteTo(rrq, serveur); err != nil {
		return nil, err
	}
	var out []byte
	var tid int
	attendu := uint16(1)
	tampon := make([]byte, 4+512)
	for {
		n, src, err := pc.ReadFrom(tampon)
		if err != nil {
			return nil, err
		}
		u, ok := src.(*net.UDPAddr)
		if !ok || n < 4 {
			continue
		}
		if a, ok := netip.AddrFromSlice(u.IP); !ok || a.Unmap() != ip || (tid != 0 && u.Port != tid) {
			continue
		}
		switch binary.BigEndian.Uint16(tampon[:2]) {
		case 5:
			return nil, ErrRefuse
		case 3:
		default:
			continue
		}
		if binary.BigEndian.Uint16(tampon[2:4]) != attendu {
			continue
		}
		tid = u.Port
		if len(out)+n-4 > TailleMax {
			return nil, ErrTropGrand
		}
		out = append(out, tampon[4:n]...)
		if err := e.debit.attendre(ctx, n-4); err != nil {
			return nil, err
		}
		pc.WriteTo([]byte{0, 4, byte(attendu >> 8), byte(attendu)}, u)
		if n < 4+512 {
			return out, nil
		}
		attendu++
	}
}
