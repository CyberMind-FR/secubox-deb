// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>

package collecte

import (
	"bytes"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestPermise(t *testing.T) {
	for _, s := range []string{"10.1.2.3", "10.10.0.1", "192.168.1.1", "172.16.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1",
		"0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:192.168.1.1", "2002:c0a8:101::1", "64:ff9b::a00:1", "201:abcd::1", "300::1"} {
		if Permise(netip.MustParseAddr(s)) {
			t.Errorf("%s admise", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !Permise(netip.MustParseAddr(s)) {
			t.Errorf("%s refusée", s)
		}
	}
}

func TestAnalyser(t *testing.T) {
	ok := []string{"http://1.1.1.1/bins.sh", "http://exemple.org:8080/x", "https://1.1.1.1/a?b=c", "tftp://1.1.1.1/mips", "ftp://1.1.1.1/bot.mips", "ftp://1.1.1.1:2121/x",
		"http://1.1.1.1:43689/i", "http://1.1.1.1:1024/x", "http://1.1.1.1:65535/x"}
	for _, u := range ok {
		if _, err := Analyser(u); err != nil {
			t.Errorf("%s : %v", u, err)
		}
	}
	ko := []string{"http://10.0.0.1/x", "http://192.168.1.1/x", "http://127.0.0.1/x", "http://[::1]/x", "http://[fe80::1]/x",
		"http://1.1.1.1:22/x", "http://1.1.1.1:25/x", "http://1.1.1.1:465/x", "http://1.1.1.1:587/x", "http://1.1.1.1:1023/x", "ftp://1.1.1.1:22/x", "ftp://10.0.0.1/x", "ftp://1.1.1.1/", "tftp://1.1.1.1:6969/x", "http://u:p@1.1.1.1/x", "file:///etc/passwd", "tftp://1.1.1.1/"}
	for _, u := range ko {
		if _, err := Analyser(u); err == nil {
			t.Errorf("%s admise", u)
		}
	}
}

func TestZipChiffreLisiblePar7z(t *testing.T) {
	sept, err := exec.LookPath("7z")
	if err != nil {
		t.Skip("7z absent")
	}
	d := t.TempDir()
	clair := bytes.Repeat([]byte("\x7fELF charge factice "), 3000)
	ix := LireIndex(filepath.Join(d, "index.json"))
	e, err := Ranger(d, &ix, "http://1.1.1.1/x", clair, []string{"mirai"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	z := filepath.Join(d, e.Sha256+".zip")
	brut, _ := os.ReadFile(z)
	if bytes.Contains(brut, []byte("charge factice")) {
		t.Fatal("le brut apparaît dans le zip")
	}
	st, _ := os.Stat(z)
	if st.Mode().Perm()&0o111 != 0 {
		t.Fatal("zip exécutable")
	}
	if out, err := exec.Command(sept, "t", "-pfaux", z).CombinedOutput(); err == nil {
		t.Fatalf("mauvais mot de passe accepté : %s", out)
	}
	out, err := exec.Command(sept, "x", "-so", "-p"+MotDePasse, z).Output()
	if err != nil || !bytes.Equal(out, clair) {
		t.Fatalf("7z ne restitue pas le contenu : %v", err)
	}
	if e2, _ := Ranger(d, &ix, "http://1.1.1.1/y", clair, nil, time.Now()); e2.Nombre != 2 || len(e2.URLs) != 2 {
		t.Fatal("compte ou URLs")
	}
}

func TestPurger(t *testing.T) {
	d := t.TempDir()
	ix := LireIndex(filepath.Join(d, "index.json"))
	a, _ := Ranger(d, &ix, "u1", bytes.Repeat([]byte{1}, 5000), nil, time.Now())
	os.Chtimes(filepath.Join(d, a.Sha256+".zip"), time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	b, _ := Ranger(d, &ix, "u2", bytes.Repeat([]byte{2}, 5000), nil, time.Now())
	r := Purger(d, &ix, 6000)
	if len(r) != 1 || r[0] != a.Sha256 || ix.Echantillons[b.Sha256] == nil {
		t.Fatalf("purge : %v", r)
	}
}

func TestTypeDe(t *testing.T) {
	arm := append([]byte("\x7fELF\x01\x01\x01"), make([]byte, 13)...)
	arm[18] = 40
	if TypeDe(arm) != "elf-arm" || TypeDe([]byte("#!/bin/sh")) != "script" || TypeDe(nil) != "vide" {
		t.Fatal("types")
	}
}

func TestChoisirIPv4DAbord(t *testing.T) {
	l := []netip.Addr{netip.MustParseAddr("2a04:4e42::644"), netip.MustParseAddr("151.101.2.132")}
	if o := Ordonner(l); o[0].String() != "151.101.2.132" || o[1].String() != "2a04:4e42::644" {
		t.Fatal("IPv4 attendue")
	}
}

// Contrôle à la connexion (#4455) : port haut d'un chargeur admis, courriel et SSH refusés, adresse privée refusée.
func TestControlePorts(t *testing.T) {
	cas := []struct {
		adresse string
		ok      bool
	}{
		{"1.1.1.1:43689", true}, {"1.1.1.1:80", true}, {"1.1.1.1:69", true}, {"1.1.1.1:1024", true},
		{"1.1.1.1:25", false}, {"1.1.1.1:22", false}, {"1.1.1.1:465", false}, {"1.1.1.1:587", false},
		{"1.1.1.1:1023", false}, {"10.0.0.1:43689", false},
	}
	for _, c := range cas {
		if err := controle("tcp4", c.adresse, nil); (err == nil) != c.ok {
			t.Errorf("%s : %v", c.adresse, err)
		}
	}
}
