// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package telnet : frontal du protocole (#4396). Lecteur de lignes qui écarte la négociation (IAC), borne chaque
// ligne, puis dialogue de connexion d'un équipement BusyBox. Aucune interprétation des octets au-delà.
package telnet

import (
	"bufio"
	"io"
)

const (
	iac  = 255
	sb   = 250
	se   = 240
	will = 251
	dont = 254
)

// Lecteur lit des lignes d'un flux telnet.
type Lecteur struct {
	r     *bufio.Reader
	Max   int
	Octet int64 // octets lus (pour le journal)
}

// NouveauLecteur borne chaque ligne à max octets (le surplus est jeté jusqu'à la fin de ligne).
func NouveauLecteur(r io.Reader, max int) *Lecteur {
	return &Lecteur{r: bufio.NewReaderSize(r, 4096), Max: max}
}

func (l *Lecteur) octet() (byte, error) {
	b, err := l.r.ReadByte()
	if err == nil {
		l.Octet++
	}
	return b, err
}

// Ligne rend la ligne suivante, sans fin de ligne ni négociation.
func (l *Lecteur) Ligne() (string, error) {
	buf := make([]byte, 0, 128)
	for {
		b, err := l.octet()
		if err != nil {
			if len(buf) > 0 && err == io.EOF {
				return string(buf), nil
			}
			return string(buf), err
		}
		switch {
		case b == iac:
			c, err := l.octet()
			if err != nil {
				return string(buf), err
			}
			switch {
			case c == iac:
				if len(buf) < l.Max {
					buf = append(buf, iac)
				}
			case c == sb:
				// sous-négociation : jusqu'à IAC SE, bornée.
				var prec byte
				for i := 0; i < 1024; i++ {
					d, err := l.octet()
					if err != nil {
						return string(buf), err
					}
					if prec == iac && d == se {
						break
					}
					prec = d
				}
			case c >= will && c <= dont:
				if _, err := l.octet(); err != nil {
					return string(buf), err
				}
			}
		case b == '\n':
			return string(buf), nil
		case b == '\r':
			// \r\n ou \r\0 : on consomme le suivant s'il en fait partie.
			if p, err := l.r.Peek(1); err == nil && (p[0] == '\n' || p[0] == 0) {
				_, _ = l.octet()
			}
			return string(buf), nil
		case b == 0:
		default:
			if len(buf) < l.Max {
				buf = append(buf, b)
			}
		}
	}
}
