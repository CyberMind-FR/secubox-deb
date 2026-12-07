// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package conf

import (
	"strings"
	"testing"
)

func TestDefautSur(t *testing.T) {
	c := Defaut()
	if c.RedirectionWAN || c.Mode != ModeObservation || c.ArrierePlan != "simule" {
		t.Fatalf("défaut non sûr : %+v", c)
	}
}

func TestArrierePlanRefuse(t *testing.T) {
	for _, v := range []string{"reel", "hybride", "x"} {
		c, av := Analyser("arriere_plan = \"" + v + "\"\n")
		if c.ArrierePlan != "simule" || len(av) == 0 {
			t.Fatalf("%s accepté", v)
		}
	}
}

func TestValeurs(t *testing.T) {
	c, av := Analyser("# c\nmode = \"actif\"\nredirection_wan = true\nsessions_max = 999\ninterface_wan = \"eth2; rm\"\nduree_max_s = 120 # deux minutes\n")
	if c.Mode != ModeActif || !c.RedirectionWAN || c.SessionsMax != 32 || c.InterfaceWAN != InterfaceAuto || c.DureeMax.Seconds() != 120 {
		t.Fatalf("%+v", c)
	}
	if len(av) != 2 || !strings.Contains(strings.Join(av, ","), "sessions_max") {
		t.Fatalf("%v", av)
	}
}

func TestBanzai(t *testing.T) {
	c, av := Analyser("mode = \"banzai\"\nports_banzai = \"23 2323\"\n")
	if len(av) != 0 || c.Mode != ModeBanzai || len(c.Ports()) != 2 {
		t.Fatalf("%v %v", c, av)
	}
	c, av = Analyser("mode = \"banzai\"\nports_banzai = \"23 443\"\n")
	if len(av) == 0 || len(c.Ports()) != 3 {
		t.Fatal("443 admis")
	}
	if c, _ := Analyser("mode = \"observation\"\n"); len(c.Ports()) != 1 || c.Ports()[0] != 23 {
		t.Fatal("hors banzaï : 23 seul")
	}
}

// #4489 : « auto » suit la route IPv4 par défaut de la box (gk1 : eth2 derrière le routeur amont ; ailleurs : autre).
func TestInterfaceParDefaut(t *testing.T) {
	entete := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	table := entete +
		"eth2\t00000000\t0102060A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"wan0\t00000000\t0101A8C0\t0003\t0\t0\t50\t00000000\t0\t0\t0\n" +
		"eth1\t0002060A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
		"bas0\t00000000\t00000000\t0000\t0\t0\t1\t00000000\t0\t0\t0\n"
	if v, err := InterfaceParDefaut(table); err != nil || v != "wan0" {
		t.Fatalf("métrique la plus basse attendue : %q %v", v, err)
	}
	if _, err := InterfaceParDefaut(entete + "eth1\t0002060A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"); err == nil {
		t.Fatal("sans route par défaut : erreur attendue")
	}
	if _, err := InterfaceParDefaut(entete + "e;rm\t00000000\t0102060A\t0003\t0\t0\t1\t00000000\t0\t0\t0\n"); err == nil {
		t.Fatal("nom d'interface douteux : refusé")
	}
	c, av := Analyser("interface_wan = \"auto\"\n")
	if len(av) != 0 || c.InterfaceWAN != InterfaceAuto {
		t.Fatalf("auto accepté : %v %v", c.InterfaceWAN, av)
	}
}

func TestRedirectionSSH(t *testing.T) {
	if Defaut().RedirectionSSH || Defaut().SSHDemandee() {
		t.Fatal("redirection SSH allumée par défaut")
	}
	c, av := Analyser("redirection_ssh = true\n")
	if len(av) != 0 || !c.SSHDemandee() {
		t.Fatalf("%v %+v", av, c)
	}
	c, _ = Analyser("redirection_ssh = true\nmode = \"arret\"\n")
	if c.SSHDemandee() {
		t.Fatal("arret n'éteint pas le SSH")
	}
	if c, av := Analyser("redirection_ssh = oui\n"); len(av) != 1 || c.RedirectionSSH {
		t.Fatal("valeur invalide acceptée")
	}
}
