// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package nftsas

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

const exemple = `{"nftables": [{"metainfo": {"version": "1.1.3"}}, {"set": {"family": "inet", "name": "waf_ban", "table": "secubox", "type": "ipv4_addr",
 "elem": ["192.0.2.7", {"elem": {"val": "198.51.100.9", "timeout": 600, "expires": 300, "counter": {"packets": 0, "bytes": 0}}},
 {"prefix": {"addr": "203.0.113.0", "len": 24}}, {"elem": {"val": {"prefix": {"addr": "192.0.2.0", "len": 24}}, "timeout": 60}},
 {"range": ["198.18.0.0", "198.19.255.255"]}, "203.0.113.5"]}}]}`

func TestElementsEtFusion(t *testing.T) {
	ps, err := Elements([]byte(exemple))
	if err != nil {
		t.Fatal(err)
	}
	f := Fusionner(ps)
	var s []string
	for _, p := range f {
		s = append(s, p.String())
	}
	got := strings.Join(s, " ")
	want := "192.0.2.0/24 198.18.0.0/15 198.51.100.9/32 203.0.113.0/24"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestElementHostileRefuse(t *testing.T) {
	for _, j := range []string{`{"nftables":[{"set":{"elem":["1.2.3.4; flush ruleset"]}}]}`,
		`{"nftables":[{"set":{"elem":["::1"]}}]}`, `{"nftables":[{"set":{"elem":[{"prefix":{"addr":"1.2.3.0","len":40}}]}}]}`} {
		if _, err := Elements([]byte(j)); err == nil {
			t.Fatalf("accepté : %s", j)
		}
	}
}

func TestScript(t *testing.T) {
	s := ScriptRenouvelle([]netip.Prefix{netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("203.0.113.0/24")}, []int{23, 2323}, false, false, 90*time.Second)
	want := "flush set inet secubox_sas_telnet bannis4\nadd element inet secubox_sas_telnet bannis4 { 192.0.2.7, 203.0.113.0/24 }\n" +
		"flush set inet secubox_sas_telnet actif\nadd element inet secubox_sas_telnet actif { 23 timeout 90s }\n" +
		"add element inet secubox_sas_telnet actif { 2323 timeout 90s }\n" +
		"flush set inet secubox_sas_telnet actif_ssh\nflush set inet secubox_sas_telnet voulu_ssh\n"
	if s != want {
		t.Fatalf("%q", s)
	}
}

func TestPlage(t *testing.T) {
	p := Plage(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.6"))
	if len(p) != 4 || p[0].String() != "10.0.0.1/32" || p[3].String() != "10.0.0.6/32" {
		t.Fatalf("%v", p)
	}
}

func TestCompteurDrops(t *testing.T) {
	j := `{"nftables":[{"rule":{"chain":"entree","expr":[{"match":{}},{"counter":{"packets":3,"bytes":1}},{"drop":null}]}},
	{"rule":{"chain":"transit","expr":[{"counter":{"packets":5,"bytes":1}},{"accept":null}]}},
	{"rule":{"chain":"sortie","expr":[{"counter":{"packets":4,"bytes":1}},{"drop":null}]}}]}`
	if n := CompteurDrops([]byte(j)); n != 7 {
		t.Fatalf("%d", n)
	}
}

// #4509 : SSH renouvelé seulement s'il est voulu ET prêt ; coupé, l'interrupteur reste (repli = drop).
func TestScriptSSH(t *testing.T) {
	s := ScriptRenouvelle(nil, nil, true, true, 90*time.Second)
	if !strings.Contains(s, "actif_ssh { 22 timeout 90s }") || !strings.Contains(s, "voulu_ssh { 22 }") || strings.Contains(s, "actif {") {
		t.Fatalf("%q", s)
	}
	if s := ScriptRenouvelle(nil, []int{23}, true, false, 90*time.Second); strings.Contains(s, "add element inet secubox_sas_telnet actif_ssh") || strings.Contains(s, "voulu_ssh {") {
		t.Fatalf("SSH non voulu posé : %q", s)
	}
	c := ScriptCoupe(true)
	if strings.Contains(c, "actif_ssh {") || !strings.Contains(c, "flush set inet secubox_sas_telnet actif_ssh") || !strings.Contains(c, "voulu_ssh { 22 }") {
		t.Fatalf("%q", c)
	}
	if strings.Contains(ScriptCoupe(false), "voulu_ssh {") {
		t.Fatal("interrupteur posé alors que coupé")
	}
}

func TestCompteurDropsHorsRepliSSH(t *testing.T) {
	j := `{"nftables":[{"rule":{"chain":"entree","comment":"repli ssh : jamais le vrai sshd","expr":[{"counter":{"packets":9,"bytes":1}},{"drop":null}]}},
	{"rule":{"chain":"transit","expr":[{"counter":{"packets":2,"bytes":1}},{"drop":null}]}}]}`
	if n := CompteurDrops([]byte(j)); n != 2 {
		t.Fatalf("%d", n)
	}
}

func TestCoupeGardeNeTouchePasLInterrupteur(t *testing.T) {
	if strings.Contains(ScriptCoupeGarde(), "voulu_ssh") {
		t.Fatal("configuration illisible : l'interrupteur SSH ne doit pas tomber")
	}
}
