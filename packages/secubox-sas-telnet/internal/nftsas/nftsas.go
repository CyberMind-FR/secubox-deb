// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package nftsas : transactions nft de l'hôte pour le sas (#4396).
//
// BANS ET REDIRECTION (constat B1 de la relecture). Les bans du WAF sont posés en hook input ; une connexion
// redirigée vers le conteneur passe en forward et y échapperait. La table du sas porte donc un ensemble MIROIR
// `bannis4`, consulté AVANT la redirection, recopié à chaque battement. Sans copie fraîche, l'élément `actif`
// n'est pas renouvelé : la redirection s'éteint seule et le port 23 revient au leurre d'authwatch.
package nftsas

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Table : nom de la table du sas.
const Table = "inet secubox_sas_telnet"

// ScriptCoupe éteint la redirection (idempotent).
func ScriptCoupe() string {
	return "flush set " + Table + " actif\n"
}

// ScriptRenouvelle recopie les bannis et renouvelle l'élément de redirection, en UNE transaction.
func ScriptRenouvelle(bannis []netip.Prefix, ports []int, echeance time.Duration) string {
	var b strings.Builder
	b.WriteString("flush set " + Table + " bannis4\n")
	for i := 0; i < len(bannis); i += 500 {
		f := i + 500
		if f > len(bannis) {
			f = len(bannis)
		}
		var e []string
		for _, p := range bannis[i:f] {
			if p.Bits() == 32 {
				e = append(e, p.Addr().String())
			} else {
				e = append(e, p.String())
			}
		}
		b.WriteString("add element " + Table + " bannis4 { " + strings.Join(e, ", ") + " }\n")
	}
	b.WriteString("flush set " + Table + " actif\n")
	for _, port := range ports {
		fmt.Fprintf(&b, "add element %s actif { %d timeout %ds }\n", Table, port, int(echeance.Seconds()))
	}
	return b.String()
}

type docNft struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

type setNft struct {
	Elem []json.RawMessage `json:"elem"`
}

// Elements lit la sortie `nft -j list set …` et rend les préfixes IPv4 (adresses en /32).
func Elements(sortie []byte) ([]netip.Prefix, error) {
	var d docNft
	if err := json.Unmarshal(sortie, &d); err != nil {
		return nil, fmt.Errorf("json nft : %w", err)
	}
	var out []netip.Prefix
	for _, o := range d.Nftables {
		brut, ok := o["set"]
		if !ok {
			continue
		}
		var s setNft
		if err := json.Unmarshal(brut, &s); err != nil {
			return nil, err
		}
		for _, e := range s.Elem {
			ps, err := element(e)
			if err != nil {
				return nil, err
			}
			out = append(out, ps...)
		}
	}
	return out, nil
}

func element(e json.RawMessage) ([]netip.Prefix, error) {
	var s string
	if json.Unmarshal(e, &s) == nil {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("élément invalide %q", s)
		}
		return []netip.Prefix{netip.PrefixFrom(a, 32)}, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(e, &m); err != nil {
		return nil, fmt.Errorf("élément illisible")
	}
	if v, ok := m["elem"]; ok {
		var w struct {
			Val json.RawMessage `json:"val"`
		}
		if err := json.Unmarshal(v, &w); err != nil {
			return nil, err
		}
		return element(w.Val)
	}
	if v, ok := m["prefix"]; ok {
		var p struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		}
		if err := json.Unmarshal(v, &p); err != nil {
			return nil, err
		}
		a, err := netip.ParseAddr(p.Addr)
		if err != nil || !a.Is4() || p.Len < 0 || p.Len > 32 {
			return nil, fmt.Errorf("préfixe invalide")
		}
		return []netip.Prefix{netip.PrefixFrom(a, p.Len).Masked()}, nil
	}
	if v, ok := m["range"]; ok {
		var r []string
		if err := json.Unmarshal(v, &r); err != nil || len(r) != 2 {
			return nil, fmt.Errorf("plage invalide")
		}
		a, e1 := netip.ParseAddr(r[0])
		z, e2 := netip.ParseAddr(r[1])
		if e1 != nil || e2 != nil || !a.Is4() || !z.Is4() || z.Less(a) {
			return nil, fmt.Errorf("plage invalide")
		}
		return Plage(a, z), nil
	}
	return nil, fmt.Errorf("élément de forme inconnue")
}

// Plage convertit [a, z] en préfixes.
func Plage(a, z netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for {
		bits := 32
		for bits > 0 {
			p := netip.PrefixFrom(a, bits-1).Masked()
			fin := dernier(p)
			if p.Addr() != a || z.Less(fin) {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(a, bits)
		out = append(out, p)
		fin := dernier(p)
		if fin == z || !fin.Next().IsValid() {
			return out
		}
		a = fin.Next()
	}
}

func dernier(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1<<(32-p.Bits()) - 1)
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Fusionner : sans doublon ni élément couvert par un préfixe plus large (un ensemble à intervalles refuse les
// chevauchements).
func Fusionner(ps []netip.Prefix) []netip.Prefix {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Bits() != ps[j].Bits() {
			return ps[i].Bits() < ps[j].Bits()
		}
		return ps[i].Addr().Less(ps[j].Addr())
	})
	var larges []netip.Prefix
	vus := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range ps {
		if vus[p] {
			continue
		}
		couvert := false
		for _, l := range larges {
			if l.Overlaps(p) {
				couvert = true
				break
			}
		}
		if couvert {
			continue
		}
		vus[p] = true
		out = append(out, p)
		if p.Bits() < 32 {
			larges = append(larges, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

// CompteurDrops additionne les compteurs des règles `drop` de la table du sas.
func CompteurDrops(sortie []byte) int64 {
	var d struct {
		Nftables []struct {
			Rule *struct {
				Expr []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(sortie, &d) != nil {
		return -1
	}
	var n int64
	for _, o := range d.Nftables {
		if o.Rule == nil {
			continue
		}
		var paquets int64
		drop := false
		for _, e := range o.Rule.Expr {
			if c, ok := e["counter"]; ok {
				var v struct {
					Packets int64 `json:"packets"`
				}
				if json.Unmarshal(c, &v) == nil {
					paquets = v.Packets
				}
			}
			if _, ok := e["drop"]; ok {
				drop = true
			}
		}
		if drop {
			n += paquets
		}
	}
	return n
}
