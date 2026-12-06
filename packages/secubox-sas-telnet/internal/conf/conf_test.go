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
	if c.Mode != ModeActif || !c.RedirectionWAN || c.SessionsMax != 32 || c.InterfaceWAN != "eth2" || c.DureeMax.Seconds() != 120 {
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
