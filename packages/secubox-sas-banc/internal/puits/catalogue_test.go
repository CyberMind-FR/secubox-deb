// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Serveur de distribution tombé (résolution impossible) : refus AVEC sa raison, puis remise du catalogue.
func TestRefusRaisonPuisCatalogue(t *testing.T) {
	b := nouveauBanc(t, "p-cat")
	if _, _, err := b.get(t, "http", "tombe.test", "/bot.aarch64"); err == nil {
		t.Fatal("réponse sans charge ni catalogue")
	}
	l := lignes(t, b.p, "p-cat")
	if len(l) != 1 || l[0].Verdict != "refuse" || l[0].Raison != "resolution_echec" {
		t.Fatalf("raison absente : %+v", l)
	}
	d := filepath.Join(b.p.Etat, "passages", "p-cat", "catalogue")
	os.MkdirAll(d, 0o750)
	os.WriteFile(filepath.Join(d, "bot.aarch64"), []byte("BOT-CONNU"), 0o640)
	os.Symlink("/etc/passwd", filepath.Join(d, "lien"))
	r, c, err := b.get(t, "http", "tombe.test", "/x/bot.aarch64?a=1")
	if err != nil || r.StatusCode != 200 || string(c) != "BOT-CONNU" {
		t.Fatalf("catalogue non remis : %v %v %q", err, r, c)
	}
	l = lignes(t, b.p, "p-cat")
	// #4657 : chemin et requête hors liste : jamais relayé, le catalogue est remis au titre de hors_session.
	if x := l[len(l)-1]; x.Verdict != "catalogue" || !strings.HasPrefix(x.Raison, RaisonHorsSession+";bot.aarch64") || x.Octets != 9 {
		t.Fatalf("ligne catalogue : %+v", x)
	}
	if _, err := os.Stat(filepath.Join(d, "bot.aarch64")); err != nil {
		t.Fatal("charge du catalogue effacée après remise")
	}
	// jamais un lien, jamais un chemin hors du catalogue
	for _, ch := range []string{"/lien", "/../../../etc/passwd", "/.."} {
		// #4657 : un nom invalide n'est jamais autorisé : réponse locale du puits (404), jamais la charge
		if r, c, err := b.get(t, "http", "tombe.test", ch); err == nil && (r.StatusCode == 200 || string(c) == "BOT-CONNU") {
			t.Fatalf("%s remis", ch)
		}
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie réseau")
	}
}

func TestQuotaAtteintRaisonQuota(t *testing.T) {
	b := nouveauBanc(t, "p-q")
	b.dns["x.test"] = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	for i := 0; i < ChargesMax; i++ {
		b.p.reserver("p-q")
	}
	b.get(t, "http", "x.test", "/a")
	if l := lignes(t, b.p, "p-q"); len(l) != 1 || l[0].Raison != "quota" {
		t.Fatalf("%+v", l)
	}
}

// Flux vers le poste de commande : début de l'échange gardé dans c2/, référencé par la ligne du journal.
func TestC2EnregistreLeDebutDuFlux(t *testing.T) {
	b := nouveauBanc(t, "p-c2")
	c, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	enreg := append([]byte("\x00\x00\x00\x01BOTID:mirai.arm7\n"), make([]byte, 6000)...)
	c.Write(enreg)
	c.Close()
	l := attendreLignes(t, b.p, "p-c2", 1)
	if l[0].Fichier == "" || !strings.HasPrefix(l[0].Fichier, "c2/001-") || l[0].Octets != int64(len(enreg)) ||
		!strings.HasPrefix(l[0].Raison, "c2_") {
		t.Fatalf("ligne c2 : %+v", l[0])
	}
	g, _ := os.ReadFile(filepath.Join(b.p.Etat, "passages", "p-c2", l[0].Fichier))
	if len(g) != C2OctetsMax || string(g[:len("\x00\x00\x00\x01BOTID")]) != "\x00\x00\x00\x01BOTID" {
		t.Fatalf("contenu c2 : %d octets", len(g))
	}
}

// Chargeur sur port haut (#4574, terrain 09/12) : « wget http://<ip>:8085/pkgd.armv4l » arrive sur l'écouteur
// « autre » ; un GET HTTP y est remis au relais (catalogue), pas gardé 20 s comme un flux C2.
func TestGetSurPortHautRemisAuCatalogue(t *testing.T) {
	b := nouveauBanc(t, "p-haut")
	d := filepath.Join(b.p.Etat, "passages", "p-haut", "catalogue")
	os.MkdirAll(d, 0o750)
	os.WriteFile(filepath.Join(d, "pkgd.armv4l"), []byte("CHARGE-PKGD"), 0o640)
	r, c, err := b.get(t, "autre-tcp", "tombe.test", "/pkgd.armv4l")
	if err != nil || r.StatusCode != 200 || string(c) != "CHARGE-PKGD" {
		t.Fatalf("GET sur port haut non remis : %v %v %q", err, r, c)
	}
	l := lignes(t, b.p, "p-haut")
	if x := l[len(l)-1]; x.Verdict != "catalogue" || x.Proto != "http" {
		t.Fatalf("ligne : %+v", x)
	}
	// Un flux non HTTP sur le même écouteur reste un flux C2, début compris.
	cn, _ := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	cn.Write([]byte("\x00\x00\x00\x01BOTID"))
	cn.Close()
	l = attendreLignes(t, b.p, "p-haut", len(l)+1)
	if x := l[len(l)-1]; x.Verdict != "puits" || x.Octets != 9 || !strings.HasPrefix(x.Raison, "c2_") {
		t.Fatalf("flux c2 : %+v", x)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie réseau")
	}
}
