// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"encoding/hex"
	"strconv"
)

// SBX C2 Catcher, V2 (#4661) : Mozi parle à ses pairs par la DHT BitTorrent (KRPC, bencode, UDP). Le puits OBSERVE
// seulement : décodage borné, aucune réponse. Décodeur écrit ici (aucune dépendance) : entrée hostile, donc
// taille, profondeur, nombre d'éléments et longueur de chaîne bornés ; le moindre écart rend « non décodé ».

const (
	krpcOctetsMax   = 2048 // au-delà : pas de la DHT (un message KRPC tient dans un datagramme ~1,5 Kio)
	bencProfondeur  = 4
	bencElementsMax = 128
)

var krpcMethodes = map[string]bool{"ping": true, "find_node": true, "get_peers": true, "announce_peer": true}

// KRPC : ce que le journal garde d'un message DHT (tout déjà validé : hex de 40 ou vide).
type KRPC struct {
	Type     string // q_<méthode connue> | q_autre | r | e
	Noeud    string
	InfoHash string
	t        string // transaction id (octets bruts), rejoué tel quel dans une réponse V4 (#4663) ; jamais journalisé
}

type bdec struct {
	b     []byte
	i     int
	elems int
}

// valeur : int64 | string | []any | map[string]any ; faux si mal formé ou hors bornes.
func (d *bdec) valeur(prof int) (any, bool) {
	if prof > bencProfondeur || d.i >= len(d.b) {
		return nil, false
	}
	if d.elems++; d.elems > bencElementsMax {
		return nil, false
	}
	switch c := d.b[d.i]; {
	case c == 'i':
		j := d.i + 1
		for j < len(d.b) && d.b[j] != 'e' && j-d.i <= 20 {
			j++
		}
		if j >= len(d.b) || d.b[j] != 'e' {
			return nil, false
		}
		n, err := strconv.ParseInt(string(d.b[d.i+1:j]), 10, 64)
		if err != nil {
			return nil, false
		}
		d.i = j + 1
		return n, true
	case c >= '0' && c <= '9':
		return d.chaine()
	case c == 'l':
		d.i++
		var l []any
		for d.i < len(d.b) && d.b[d.i] != 'e' {
			v, ok := d.valeur(prof + 1)
			if !ok {
				return nil, false
			}
			l = append(l, v)
		}
		if d.i >= len(d.b) {
			return nil, false
		}
		d.i++
		return l, true
	case c == 'd':
		d.i++
		m := map[string]any{}
		for d.i < len(d.b) && d.b[d.i] != 'e' {
			k, ok := d.chaine()
			if !ok {
				return nil, false
			}
			v, ok := d.valeur(prof + 1)
			if !ok {
				return nil, false
			}
			if _, deja := m[k]; deja {
				return nil, false // clé répétée : ambigu, refusé
			}
			m[k] = v
		}
		if d.i >= len(d.b) {
			return nil, false
		}
		d.i++
		return m, true
	}
	return nil, false
}

func (d *bdec) chaine() (string, bool) {
	j := d.i
	for j < len(d.b) && d.b[j] >= '0' && d.b[j] <= '9' && j-d.i < 5 {
		j++
	}
	if j == d.i || j >= len(d.b) || d.b[j] != ':' {
		return "", false
	}
	n, _ := strconv.Atoi(string(d.b[d.i:j]))
	if n > len(d.b)-j-1 {
		return "", false
	}
	s := string(d.b[j+1 : j+1+n])
	d.i = j + 1 + n
	return s, true
}

func id20(m map[string]any, cle string) string {
	if s, ok := m[cle].(string); ok && len(s) == 20 {
		return hex.EncodeToString([]byte(s))
	}
	return ""
}

// decoderKRPC : message KRPC (dictionnaire avec « y » q|r|e), ou faux.
func decoderKRPC(b []byte) (KRPC, bool) {
	if len(b) == 0 || len(b) > krpcOctetsMax || b[0] != 'd' {
		return KRPC{}, false
	}
	d := &bdec{b: b}
	v, ok := d.valeur(0)
	if !ok || d.i != len(b) {
		return KRPC{}, false
	}
	m := v.(map[string]any)
	var k KRPC
	k.t, _ = m["t"].(string)
	switch y, _ := m["y"].(string); y {
	case "q":
		q, _ := m["q"].(string)
		if krpcMethodes[q] {
			k.Type = "q_" + q
		} else {
			k.Type = "q_autre"
		}
		if a, ok := m["a"].(map[string]any); ok {
			k.Noeud, k.InfoHash = id20(a, "id"), id20(a, "info_hash")
		}
	case "r":
		k.Type = "r"
		if r, ok := m["r"].(map[string]any); ok {
			k.Noeud = id20(r, "id")
		}
	case "e":
		k.Type = "e"
	default:
		return KRPC{}, false
	}
	return k, true
}
