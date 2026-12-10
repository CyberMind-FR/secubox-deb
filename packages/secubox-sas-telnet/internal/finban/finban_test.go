// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package finban

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestExclusions4643(t *testing.T) {
	jamais := []string{"127.0.0.1", "192.168.1.254", "192.168.1.200", "10.10.0.5", "10.231.23.2", "172.16.3.1",
		"100.64.1.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "2001:db8::1", "::1", "fe80::1",
		"::ffff:192.168.1.1"}
	for _, x := range jamais {
		if Bannissable(netip.MustParseAddr(x)) {
			t.Errorf("%s ne doit jamais être banni", x)
		}
	}
	for _, x := range []string{"198.18.0.9", "45.1.2.3", "::ffff:45.1.2.3"} {
		if !Bannissable(netip.MustParseAddr(x)) {
			t.Errorf("%s devrait être bannissable", x)
		}
	}
}

func TestPlanSansDoublon4643(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	a := netip.MustParseAddr("45.1.2.3")
	p, ok := Ajouter(nil, a, "s1", t0)
	if !ok || len(p) != 1 {
		t.Fatal("première session non ajoutée")
	}
	if p, ok = Ajouter(p, a, "s1", t0); ok || len(p) != 1 {
		t.Fatal("même session ajoutée deux fois")
	}
	if p, ok = Ajouter(p, a, "s2", t0); !ok || len(p) != 1 || len(p[0].Sessions) != 2 {
		t.Fatalf("même source : une seule entrée attendue, %+v", p)
	}
	if _, ok = Ajouter(p, netip.MustParseAddr("192.168.1.254"), "s3", t0); ok {
		t.Fatal("routeur local ajouté au plan")
	}
	if _, ok = Ajouter(p, a, "../x y", t0); ok {
		t.Fatal("session invalide ajoutée")
	}
	// Élagage : entrées périmées, en double ou falsifiées retirées.
	p = append(p, Entree{Source: "45.1.2.3", Sessions: []string{"s9"}, T: t0.Format(time.RFC3339)},
		Entree{Source: "10.0.0.1", Sessions: []string{"s8"}, T: t0.Format(time.RFC3339)},
		Entree{Source: "46.1.2.3", Sessions: []string{"s7"}, T: t0.Add(-48 * time.Hour).Format(time.RFC3339)})
	if e := Elaguer(p, t0.Add(time.Hour)); len(e) != 1 || e[0].Source != "45.1.2.3" {
		t.Fatalf("élagage inattendu : %+v", e)
	}
}

func TestUneLigneParSession4643(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	f := Fait{}
	e := Entree{Source: "45.1.2.3", Sessions: []string{"s1", "s2"}}
	if n := f.Nouvelles(e); len(n) != 2 {
		t.Fatal("deux sessions nouvelles attendues")
	}
	f.Marquer([]string{"s1", "s2"}, t0)
	if n := f.Nouvelles(e); len(n) != 0 {
		t.Fatal("session déjà auditée rendue de nouveau")
	}
	e.Sessions = append(e.Sessions, "s3")
	if n := f.Nouvelles(e); len(n) != 1 || n[0] != "s3" {
		t.Fatalf("seule s3 attendue : %v", n)
	}
	f.Marquer([]string{"s3"}, t0.Add(9*24*time.Hour))
	if _, ok := f["s1"]; ok {
		t.Fatal("mémoire non bornée à 8 jours")
	}
}

func TestLigneAudit4643(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	var l map[string]any
	b := Ligne(t0, "sas_ban", "45.1.2.3", []string{"s1"}, "applique", "")
	if b[len(b)-1] != '\n' || json.Unmarshal(b, &l) != nil {
		t.Fatalf("ligne invalide : %q", b)
	}
	for k, v := range map[string]any{"module": "sas-telnet", "evenement": "sas_ban", "source": "45.1.2.3",
		"duree": "7d", "resultat": "applique", "ensemble": "inet secubox waf_ban", "ts": "2026-12-10T09:00:00Z"} {
		if l[k] != v {
			t.Errorf("%s = %v, attendu %v", k, l[k], v)
		}
	}
	if s, _ := l["sessions"].([]any); len(s) != 1 || s[0] != "s1" {
		t.Errorf("sessions = %v", l["sessions"])
	}
	l = nil
	_ = json.Unmarshal(Ligne(t0, "sas_ban_omis", "45.1.2.3", []string{"s2"}, "omis", "banzai"), &l)
	if l["evenement"] != "sas_ban_omis" || l["detail"] != "banzai" || l["duree"] != nil {
		t.Errorf("ligne banzaï inattendue : %v", l)
	}
}
