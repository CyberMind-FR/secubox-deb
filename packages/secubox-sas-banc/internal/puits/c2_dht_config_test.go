// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"strings"
	"testing"
)

func TestConfigMoziDecode(t *testing.T) {
	// Config Mozi : sections étiquetées [tag]valeur, livrées par la DHT. [atk] = ordre DDoS, [idp]/[dip] = update,
	// [ver] = version, [ss] = rôle. Précédée d'un bloc de signature binaire (ici simulé).
	b := append([]byte("\x30\x45\x02\x21"+strings.Repeat("\x00", 60)),
		[]byte("[ss]bot[ver]1.5[atk]8.8.8.8:53:udp[idp]http://185.0.0.1/Mozi.m[cnt]2")...)
	c, ok := decoderConfigMozi(b)
	if !ok {
		t.Fatal("config Mozi non décodée")
	}
	vals := map[string]string{}
	for _, s := range c.Sections {
		vals[s.Tag] = s.Valeur
	}
	if vals["atk"] != "8.8.8.8:53:udp" {
		t.Errorf("atk = %q", vals["atk"])
	}
	if vals["ss"] != "bot" || vals["ver"] != "1.5" {
		t.Errorf("ss/ver = %q / %q", vals["ss"], vals["ver"])
	}
	if !strings.Contains(vals["idp"], "Mozi.m") {
		t.Errorf("idp = %q", vals["idp"])
	}
	if !c.Signature {
		t.Error("signature attendue (bloc ASN.1 en tête)")
	}
}

func TestConfigMoziSansTagRefuse(t *testing.T) {
	for _, b := range [][]byte{
		[]byte(""),
		[]byte("d1:y1:qe"),                // un KRPC ordinaire n'est pas une config
		[]byte("[zz]x[yy]y"),              // aucun tag d'ordre connu
		[]byte("rien du tout sans crochet"),
	} {
		if _, ok := decoderConfigMozi(b); ok {
			t.Errorf("config acceptée à tort : %q", b)
		}
	}
}

func TestConfigMoziTropGrosRefuse(t *testing.T) {
	// Un payload plus grand qu'un datagramme de config n'est pas une config DHT Mozi.
	big := append([]byte("[atk]"), []byte(strings.Repeat("A", cfgOctetsMax))...)
	if _, ok := decoderConfigMozi(big); ok {
		t.Error("payload hors borne accepté à tort")
	}
}

func TestConfigMoziBornes(t *testing.T) {
	// Entrée hostile dans la borne : valeur trop longue tronquée, sections bornées, pas de panique.
	val := "[atk]" + strings.Repeat("A", cfgValeurMax+500)
	c, ok := decoderConfigMozi([]byte(val))
	if !ok {
		t.Fatal("devrait décoder le tag atk")
	}
	for _, s := range c.Sections {
		if len(s.Valeur) > cfgValeurMax {
			t.Errorf("valeur non bornée : %d", len(s.Valeur))
		}
	}
	// beaucoup de sections connues → bornées à cfgSectionsMax
	many := strings.Repeat("[ver]1", cfgSectionsMax+20)
	c2, _ := decoderConfigMozi([]byte(many))
	if len(c2.Sections) > cfgSectionsMax {
		t.Errorf("sections non bornées : %d", len(c2.Sections))
	}
}

func TestConfigMoziOrdresTypes(t *testing.T) {
	// Au moins un tag d'ordre « actif » (atk/idp/dip) classe la config comme porteuse d'ordres.
	c, _ := decoderConfigMozi([]byte("[atk]1.2.3.4:80:syn"))
	if !c.AOrdre {
		t.Error("atk doit marquer AOrdre")
	}
	c2, _ := decoderConfigMozi([]byte("[ss]bot[ver]2.0"))
	if ok := c2.AOrdre; ok {
		t.Error("ss/ver seuls ne sont pas un ordre actif")
	}
}
