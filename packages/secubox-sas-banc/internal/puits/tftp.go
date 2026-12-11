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
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// TFTP côté clone : seul RRQ (lecture) est relayé ; WRQ et le reste vont au puits. La destination d'origine d'un
// datagramme redirigé arrive par la marque du paquet (origdst_linux.go) ; comme en FTP (cibleFTP), une adresse
// d'origine autre que le puits est la cible (contrôlée ensuite par cible/Garde : ErrNonPublique…), sinon le dernier
// nom demandé au DNS du puits par ce clone ; sans l'un ni l'autre, rien n'est relayé. Le transfert vers le clone part de la socket d'écoute (le conntrack de la redirection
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
	oob := make([]byte, 64)
	uc, _ := pc.(*net.UDPConn)
	for {
		var n int
		var de net.Addr
		var err error
		orig := netip.Addr{}
		if uc != nil {
			var on int
			var ua *net.UDPAddr
			n, on, _, ua, err = uc.ReadMsgUDP(buf, oob)
			if ua != nil {
				de = ua
			}
			if err == nil {
				orig, _ = p.OrigUDP(oob[:on])
			}
		} else {
			n, de, err = pc.ReadFrom(buf)
		}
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
			p.sessionTFTP(pc, de, ch, id, fichier, orig)
		}()
	}
}

// cibleTFTP : adresse d'origine si elle est connue et n'est pas le puits (le DNS ment), sinon le dernier nom demandé.
func (p *Puits) cibleTFTP(client, orig netip.Addr) string {
	if orig.IsValid() {
		puits, _ := netip.ParseAddr(p.Adresse)
		if orig.Unmap() != puits && !orig.IsLoopback() && !orig.IsUnspecified() {
			return orig.Unmap().String()
		}
	}
	return p.nomRecent(client)
}

func (p *Puits) sessionTFTP(pc net.PacketConn, de net.Addr, ch chan []byte, id, fichier string, orig netip.Addr) {
	hote := p.cibleTFTP(adresseDe(de), orig)
	dest := hote + "/" + strings.TrimPrefix(fichier, "/")
	if id == HorsPassage || hote == "" {
		p.Journaliser(id, "tftp", dest, 69, 0, "puits")
		pc.WriteTo(tftpErreur(1, "introuvable"), de)
		return
	}
	var c *charge
	raison := ""
	switch {
	case !p.relaisAutorise(id, "tftp", hote, 69, fichier): // #4657 : hors session, jamais relayé
		raison = RaisonHorsSession
	case len(fichier) > CheminMax:
		raison = "chemin_long"
	case !p.reserver(id):
		raison = "quota"
	default:
		e := p.etat(id)
		var err error
		c, err = p.relayer(context.Background(), id, e, func(ctx context.Context, out io.Writer) error {
			return p.telechargerTFTP(ctx, e, out, hote, fichier)
		})
		raison = raisonErreur(err)
	}
	if c == nil {
		if c = p.chargeCatalogue(id, fichier); c == nil {
			if raison == RaisonHorsSession {
				p.JournaliserLigne(id, Ligne{Proto: "tftp", Dest: dest, Port: 69, Verdict: "puits", Raison: raison})
				pc.WriteTo(tftpErreur(1, "introuvable"), de)
				return
			}
			p.JournaliserLigne(id, Ligne{Proto: "tftp", Dest: dest, Port: 69, Verdict: "refuse", Raison: raison})
			return // sans réponse
		}
		p.JournaliserLigne(id, Ligne{Proto: "tftp", Dest: dest, Port: 69, Octets: c.taille, Verdict: "catalogue",
			Raison: raison + ";" + c.nom})
	} else {
		p.Journaliser(id, "tftp", dest, 69, c.taille, "relaye")
	}
	defer c.fermer()
	donnees := make([]byte, 512)
	for bloc := int64(1); ; bloc++ {
		debut := (bloc - 1) * 512
		if debut > c.taille || bloc > 0xffff {
			return
		}
		n, _ := c.f.ReadAt(donnees[:min(512, c.taille-debut)], debut)
		pkt := append([]byte{0, 3, byte(bloc >> 8), byte(bloc)}, donnees[:n]...)
		recu := false
		for essai := 0; essai < 4 && !recu; essai++ {
			pc.WriteTo(pkt, de)
			limite := time.After(3 * time.Second)
		attente:
			for {
				select {
				case a := <-ch:
					if len(a) >= 4 && binary.BigEndian.Uint16(a) == 4 && int64(binary.BigEndian.Uint16(a[2:])) == bloc {
						recu = true
						break attente
					}
				case <-limite:
					break attente
				}
			}
		}
		if !recu || n < 512 {
			return
		}
	}
}

// telechargerTFTP : RRQ octet vers l'adresse vérifiée ; réponses acceptées seulement de cette adresse.
func (p *Puits) telechargerTFTP(ctx context.Context, e *etatPassage, out io.Writer, hote, fichier string) error {
	ip, err := p.cible(ctx, e, hote)
	if err != nil {
		return err
	}
	if !p.Garde(ip) {
		return ErrRefuse
	}
	pc, err := p.ComposerUDP()
	if err != nil {
		return err
	}
	defer pc.Close()
	if dl, ok := ctx.Deadline(); ok {
		pc.SetDeadline(dl)
	}
	serveur := &net.UDPAddr{IP: ip.AsSlice(), Port: p.PortsAmont["tftp"]}
	rrq := append(append(append([]byte{0, 1}, fichier...), 0), "octet\x00"...)
	if _, err := pc.WriteTo(rrq, serveur); err != nil {
		return err
	}
	var tid int
	attendu := uint16(1)
	tampon := make([]byte, 4+512)
	for {
		n, src, err := pc.ReadFrom(tampon)
		if err != nil {
			return err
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
			return ErrRefuse
		case 3:
		default:
			continue
		}
		if binary.BigEndian.Uint16(tampon[2:4]) != attendu {
			continue
		}
		tid = u.Port
		if _, err := out.Write(tampon[4:n]); err != nil { // borne et débit portés par l'écrivain
			return err
		}
		pc.WriteTo([]byte{0, 4, byte(attendu >> 8), byte(attendu)}, u)
		if n < 4+512 {
			return nil
		}
		attendu++
	}
}
