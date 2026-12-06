// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package decor

import (
	"bytes"
	"debug/elf"
	"strings"
	"testing"
	"time"
)

// Cohérence : l'en-tête factice se lit avec debug/elf et annonce la classe, le boutisme et la machine du décor ;
// uname et cpuinfo vont avec.
func TestCoherenceDecors(t *testing.T) {
	cas := []struct {
		nom     string
		machine elf.Machine
		classe  elf.Class
		ordre   elf.Data
		uname   string
		cpu     string
	}{
		{"mips", elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2MSB, "mips", "MIPS"},
		{"mipsel", elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2LSB, "mips", "MIPS"},
		{"arm5", elf.EM_ARM, elf.ELFCLASS32, elf.ELFDATA2LSB, "armv5tejl", "(v5l)"},
		{"arm6", elf.EM_ARM, elf.ELFCLASS32, elf.ELFDATA2LSB, "armv6l", "(v6l)"},
		{"arm7", elf.EM_ARM, elf.ELFCLASS32, elf.ELFDATA2LSB, "armv7l", "(v7l)"},
		{"aarch64", elf.EM_AARCH64, elf.ELFCLASS64, elf.ELFDATA2LSB, "aarch64", "CPU architecture: 8"},
		{"x86", elf.EM_386, elf.ELFCLASS32, elf.ELFDATA2LSB, "i686", "GenuineIntel"},
		{"x86_64", elf.EM_X86_64, elf.ELFCLASS64, elf.ELFDATA2LSB, "x86_64", "GenuineIntel"},
		{"ppc", elf.EM_PPC, elf.ELFCLASS32, elf.ELFDATA2MSB, "ppc", "e500"},
		{"sh4", elf.EM_SH, elf.ELFCLASS32, elf.ELFDATA2LSB, "sh4", "sh4"},
		{"m68k", elf.EM_68K, elf.ELFCLASS32, elf.ELFDATA2MSB, "m68k", "ColdFire"},
	}
	if len(cas) != len(Bibliotheque) {
		t.Fatalf("%d décors testés pour %d", len(cas), len(Bibliotheque))
	}
	for _, c := range cas {
		d := Lire(c.nom)
		if d.Nom != c.nom {
			t.Fatalf("%s absent", c.nom)
		}
		f, err := elf.NewFile(bytes.NewReader(d.ELF()))
		if err != nil {
			t.Fatalf("%s : en-tête illisible : %v", c.nom, err)
		}
		if f.Machine != c.machine || f.Class != c.classe || f.Data != c.ordre || f.Type != elf.ET_EXEC {
			t.Errorf("%s : %v %v %v %v", c.nom, f.Machine, f.Class, f.Data, f.Type)
		}
		if f.Entry != 0 {
			t.Errorf("%s : point d'entrée non nul", c.nom)
		}
		if d.Uname != c.uname || !strings.Contains(d.Cpuinfo, c.cpu) || d.BusyBox == "" || d.Hote == "" {
			t.Errorf("%s : uname %q, cpuinfo sans %q", c.nom, d.Uname, c.cpu)
		}
	}
	if Lire("armv7").Nom != "arm7" || Lire("inconnu").Nom != Defaut {
		t.Fatal("ancien nom ou nom inconnu mal servi")
	}
}

// Stabilité : une source garde son décor 24 h, puis un nouveau tirage ; les exclus ne sortent jamais.
func TestRotationStableParSource(t *testing.T) {
	n := 0
	r := NouvelleRotation([]string{"m68k", "sh4"}, func(k int) int { n++; return n % k })
	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	now := t0
	r.Maint = func() time.Time { return now }
	a := r.Pour("192.0.2.1")
	now = t0.Add(23 * time.Hour)
	if r.Pour("192.0.2.1") != a {
		t.Fatal("décor changé avant 24 h")
	}
	vus := map[string]bool{}
	for i := 0; i < 200; i++ {
		vus[r.Pour("198.51.100."+string(rune('a'+i%26))+string(rune('a'+i/26)))] = true
	}
	if vus["m68k"] || vus["sh4"] || len(vus) < 5 {
		t.Fatalf("rotation : %v", vus)
	}
	now = t0.Add(25 * time.Hour)
	_ = r.Pour("192.0.2.1") // nouveau tirage permis, sans panique
	if len(NouvelleRotation(Noms(), func(int) int { return 0 }).noms) != 1 {
		t.Fatal("tout exclu : le défaut doit rester")
	}
}
