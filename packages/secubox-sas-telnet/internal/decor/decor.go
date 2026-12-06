// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package decor : bibliothèque de décors d'appareils SIMULÉS (#4459). Chaque décor annonce une architecture
// cohérente partout où un robot la lit : /proc/cpuinfo, uname -m, en-tête ELF FACTICE de /bin/echo (classe,
// boutisme et e_machine justes), bannière BusyBox et nom d'hôte. Rien n'est exécutable : l'en-tête est suivi
// d'octets de remplissage, aucune instruction.
package decor

import (
	"encoding/binary"
	"sort"
	"sync"
	"time"
)

// Decor : un appareil type.
type Decor struct {
	Nom     string // identifiant (mips, mipsel, arm5…)
	Uname   string // uname -m
	Machine uint16 // e_machine
	Bits64  bool
	Grand   bool // gros-boutiste (big endian)
	Flags   uint32
	Cpuinfo string
	BusyBox string // bannière du shell
	Hote    string // nom affiché à l'invite de connexion
}

// Constantes e_machine (elf.h).
const (
	emM68K    = 4
	emMIPS    = 8
	em386     = 3
	emPPC     = 20
	emARM     = 40
	emSH      = 42
	emX8664   = 62
	emAArch64 = 183
)

// Bibliotheque : les décors disponibles. Noms d'hôtes et bannières de DVR, caméras et routeurs courants.
var Bibliotheque = map[string]Decor{
	"mips": {Nom: "mips", Uname: "mips", Machine: emMIPS, Grand: true, Flags: 0x50001007, Hote: "DVR",
		BusyBox: "BusyBox v1.12.1 (2015-03-11 17:44:30 CST) built-in shell (ash)",
		Cpuinfo: "system type\t\t: Atheros AR9344 rev 2\nmachine\t\t\t: TP-LINK TL-WR841N/ND v8\nprocessor\t\t: 0\ncpu model\t\t: MIPS 74Kc V4.12\nBogoMIPS\t\t: 278.93\nwait instruction\t: yes\nisa\t\t\t: mips1 mips2 mips32r1 mips32r2\n"},
	"mipsel": {Nom: "mipsel", Uname: "mips", Machine: emMIPS, Flags: 0x70001007, Hote: "IPCAM",
		BusyBox: "BusyBox v1.20.2 (2017-05-22 09:31:57 CST) built-in shell (ash)",
		Cpuinfo: "system type\t\t: MT7621\nmachine\t\t\t: DVR\nprocessor\t\t: 0\ncpu model\t\t: MIPS 1004Kc V2.15\nBogoMIPS\t\t: 586.13\nisa\t\t\t: mips1 mips2 mips32r1 mips32r2\n"},
	"arm5": {Nom: "arm5", Uname: "armv5tejl", Machine: emARM, Flags: 0x05000002, Hote: "dvrdvs",
		BusyBox: "BusyBox v1.16.1 (2016-09-26 14:12:09 CST) built-in shell (ash)",
		Cpuinfo: "Processor\t: ARM926EJ-S rev 5 (v5l)\nBogoMIPS\t: 218.72\nFeatures\t: swp half thumb fastmult edsp java\nCPU implementer\t: 0x41\nCPU architecture: 5TEJ\nHardware\t: hi3518\n"},
	"arm6": {Nom: "arm6", Uname: "armv6l", Machine: emARM, Flags: 0x05000402, Hote: "HiIpcam",
		BusyBox: "BusyBox v1.19.3 (2016-01-18 11:20:44 CST) built-in shell (ash)",
		Cpuinfo: "processor\t: 0\nmodel name\t: ARMv6-compatible processor rev 7 (v6l)\nBogoMIPS\t: 697.95\nFeatures\t: half thumb fastmult vfp edsp java tls\nCPU implementer\t: 0x41\nCPU architecture: 7\nHardware\t: hi3516cv100\n"},
	"arm7": {Nom: "arm7", Uname: "armv7l", Machine: emARM, Flags: 0x05000402, Hote: "(none)",
		BusyBox: "BusyBox v1.24.1 (2019-07-08 10:21:43 CST) built-in shell (ash)",
		Cpuinfo: "processor\t: 0\nmodel name\t: ARMv7 Processor rev 5 (v7l)\nBogoMIPS\t: 38.40\nFeatures\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt\nCPU implementer\t: 0x41\nCPU architecture: 7\nHardware\t: Generic DT based system\n"},
	"aarch64": {Nom: "aarch64", Uname: "aarch64", Machine: emAArch64, Bits64: true, Hote: "NVR",
		BusyBox: "BusyBox v1.31.1 (2021-04-12 15:02:11 CST) built-in shell (ash)",
		Cpuinfo: "processor\t: 0\nBogoMIPS\t: 48.00\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 cpuid\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0xd03\nCPU revision\t: 4\n"},
	"x86": {Nom: "x86", Uname: "i686", Machine: em386, Hote: "localhost",
		BusyBox: "BusyBox v1.22.1 (2018-11-02 16:05:12 CST) built-in shell (ash)",
		Cpuinfo: "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 28\nmodel name\t: Intel(R) Atom(TM) CPU D525   @ 1.80GHz\ncpu MHz\t\t: 1800.000\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe nx lm constant_tsc pni monitor ssse3\nbogomips\t: 3600.00\n"},
	"x86_64": {Nom: "x86_64", Uname: "x86_64", Machine: emX8664, Bits64: true, Hote: "nas",
		BusyBox: "BusyBox v1.30.1 (2020-06-15 08:42:17 UTC) built-in shell (ash)",
		Cpuinfo: "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 92\nmodel name\t: Intel(R) Celeron(R) CPU J3455 @ 1.50GHz\ncpu MHz\t\t: 1497.600\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm constant_tsc\nbogomips\t: 2995.20\n"},
	"ppc": {Nom: "ppc", Uname: "ppc", Machine: emPPC, Grand: true, Hote: "router",
		BusyBox: "BusyBox v1.13.4 (2014-07-21 10:11:52 CST) built-in shell (ash)",
		Cpuinfo: "processor\t: 0\ncpu\t\t: e500v2\nclock\t\t: 800.000000MHz\nrevision\t: 5.1 (pvr 8021 1051)\nbogomips\t: 100.00\nplatform\t: P1020 RDB\nmodel\t\t: fsl,P1020\n"},
	"sh4": {Nom: "sh4", Uname: "sh4", Machine: emSH, Hote: "STB",
		BusyBox: "BusyBox v1.14.4 (2013-10-08 13:27:05 CST) built-in shell (ash)",
		Cpuinfo: "machine\t\t: STb7105-Reference\nprocessor\t: 0\ncpu family\t: sh4\ncpu type\t: STx7105\ncut\t\t: 3.x\ncpu flags\t: fpu\ncache type\t: split (harvard)\nbogomips\t: 299.00\n"},
	"m68k": {Nom: "m68k", Uname: "m68k", Machine: emM68K, Grand: true, Hote: "uClinux",
		BusyBox: "BusyBox v1.10.3 (2012-02-14 09:51:33 CST) built-in shell (msh)",
		Cpuinfo: "CPU:\t\tColdFire\nMMU:\t\tnone\nFPU:\t\tnone\nClocking:\t166.0MHz\nBogomips:\t110.18\nCalibration:\t551936 loops\n"},
}

// Defaut : décor fixe hors rotation.
const Defaut = "arm7"

// Lire rend le décor nommé ; « armv7 » (ancien nom) et un nom inconnu donnent le décor par défaut.
func Lire(nom string) Decor {
	if nom == "armv7" {
		nom = "arm7"
	}
	if d, ok := Bibliotheque[nom]; ok {
		return d
	}
	return Bibliotheque[Defaut]
}

// Noms : noms triés de la bibliothèque.
func Noms() []string {
	var l []string
	for n := range Bibliotheque {
		l = append(l, n)
	}
	sort.Strings(l)
	return l
}

// ELF : en-tête ELF FACTICE (52 octets en 32 bits, 64 en 64 bits) suivi d'un corps de remplissage.
// e_type = ET_EXEC, e_version = 1, e_entry nul, AUCUN en-tête de programme (e_phnum = 0) : rien de chargeable,
// seulement ce qu'un robot lit (classe, boutisme, e_machine).
func (d Decor) ELF() []byte {
	taille := 52
	if d.Bits64 {
		taille = 64
	}
	h := make([]byte, taille)
	copy(h, []byte{0x7f, 'E', 'L', 'F'})
	h[4], h[5], h[6] = 1, 1, 1
	if d.Bits64 {
		h[4] = 2
	}
	var o binary.ByteOrder = binary.LittleEndian
	if d.Grand {
		h[5] = 2
		o = binary.BigEndian
	}
	o.PutUint16(h[16:], 2) // ET_EXEC
	o.PutUint16(h[18:], d.Machine)
	o.PutUint32(h[20:], 1)
	if d.Bits64 {
		o.PutUint32(h[48:], d.Flags)
		o.PutUint16(h[52:], 64) // e_ehsize
		o.PutUint16(h[54:], 56) // e_phentsize
	} else {
		o.PutUint32(h[36:], d.Flags)
		o.PutUint16(h[40:], 52)
		o.PutUint16(h[42:], 32)
	}
	corps := make([]byte, 1024)
	for i := range corps {
		corps[i] = byte(i*7 + 3)
	}
	return append(h, corps...)
}

// Rotation : décor tiré au hasard par source, gardé 24 h (un scanner et son chargeur voient le même appareil).
type Rotation struct {
	mu      sync.Mutex
	noms    []string
	par     map[string]choix
	Maint   func() time.Time
	Hasard  func(n int) int
	Duree   time.Duration
	MaxSrcs int
}

type choix struct {
	nom string
	t   time.Time
}

// NouvelleRotation : parmi tous les décors sauf les exclus (au moins un décor reste, sinon le défaut).
func NouvelleRotation(exclus []string, hasard func(int) int) *Rotation {
	ex := map[string]bool{}
	for _, e := range exclus {
		ex[e] = true
	}
	var noms []string
	for _, n := range Noms() {
		if !ex[n] {
			noms = append(noms, n)
		}
	}
	if len(noms) == 0 {
		noms = []string{Defaut}
	}
	return &Rotation{noms: noms, par: map[string]choix{}, Maint: time.Now, Hasard: hasard, Duree: 24 * time.Hour, MaxSrcs: 8192}
}

// Pour : décor de cette source.
func (r *Rotation) Pour(src string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Maint()
	if c, ok := r.par[src]; ok && now.Sub(c.t) < r.Duree {
		return c.nom
	}
	if len(r.par) >= r.MaxSrcs {
		for k, c := range r.par {
			if now.Sub(c.t) >= r.Duree {
				delete(r.par, k)
			}
		}
		if len(r.par) >= r.MaxSrcs {
			r.par = map[string]choix{}
		}
	}
	n := r.noms[r.Hasard(len(r.noms))]
	r.par[src] = choix{n, now}
	return n
}
