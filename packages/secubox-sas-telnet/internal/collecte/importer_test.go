// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type entreeTest struct {
	nom     string
	clair   []byte
	mdp     string
	deflate bool
	ae1     bool
}

// zipTest : zip WinZip AES en mémoire, entrées au choix (octets inoffensifs, jamais de logiciel malveillant).
func zipTest(t *testing.T, entrees ...entreeTest) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entrees {
		donnees, methode := e.clair, byte(0)
		if e.deflate {
			var c bytes.Buffer
			fw, _ := flate.NewWriter(&c, flate.BestCompression)
			fw.Write(e.clair)
			fw.Close()
			donnees, methode = c.Bytes(), 8
		}
		charge, err := chiffrerAE(donnees, e.mdp)
		if err != nil {
			t.Fatal(err)
		}
		ver := byte(2)
		fh := &zip.FileHeader{Name: e.nom, Method: 99, Flags: 0x1, CompressedSize64: uint64(len(charge)),
			UncompressedSize64: uint64(len(e.clair))}
		if e.ae1 {
			ver, fh.CRC32 = 1, crc32.ChecksumIEEE(e.clair)
		}
		fh.Extra = []byte{0x01, 0x99, 7, 0, ver, 0, 'A', 'E', 3, methode, 0}
		w, err := zw.CreateRaw(fh)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(charge)
	}
	zw.Close()
	return buf.Bytes()
}

func elfFactice(machine byte) []byte {
	b := append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 57)...)
	b[18] = machine
	return append(b, bytes.Repeat([]byte("charge inoffensive de test "), 100)...)
}

func TestLireZipFormes(t *testing.T) {
	clair := elfFactice(183)
	for _, e := range []entreeTest{{nom: "a", clair: clair, mdp: MotDePasse}, {nom: "b", clair: clair, mdp: MotDePasse, deflate: true},
		{nom: "c", clair: clair, mdp: MotDePasse, ae1: true, deflate: true}} {
		_, c, err := LireZip(zipTest(t, e))
		if err != nil || !bytes.Equal(c, clair) {
			t.Fatalf("%s : %v", e.nom, err)
		}
	}
	// Ce que notre écrivain produit se relit.
	var buf bytes.Buffer
	EcrireZip(&buf, "x.bin", clair)
	if _, c, err := LireZip(buf.Bytes()); err != nil || !bytes.Equal(c, clair) {
		t.Fatalf("EcrireZip relu : %v", err)
	}
	if _, _, err := LireZip(zipTest(t, entreeTest{nom: "a", clair: clair, mdp: "autre"})); !errors.Is(err, ErrMotDePasse) && !errors.Is(err, ErrZipAuth) {
		t.Fatalf("mauvais mot de passe : %v", err)
	}
	if _, _, err := LireZip(zipTest(t, entreeTest{nom: "a", clair: clair, mdp: MotDePasse}, entreeTest{nom: "b", clair: clair, mdp: MotDePasse})); !errors.Is(err, ErrZipEntrees) {
		t.Fatalf("deux entrées : %v", err)
	}
	altere := zipTest(t, entreeTest{nom: "a", clair: clair, mdp: MotDePasse})
	altere[60] ^= 0xff
	if _, _, err := LireZip(altere); err == nil {
		t.Fatal("zip altéré accepté")
	}
	if _, _, err := LireZip([]byte("PK pas un zip")); !errors.Is(err, ErrZip) {
		t.Fatal("zip illisible accepté")
	}
	// Zip non chiffré : refusé.
	var nu bytes.Buffer
	zw := zip.NewWriter(&nu)
	w, _ := zw.Create("a")
	w.Write(clair)
	zw.Close()
	if _, _, err := LireZip(nu.Bytes()); !errors.Is(err, ErrZipAES) {
		t.Fatalf("zip en clair : %v", err)
	}
}

func TestLireZipTropGrand(t *testing.T) {
	// En-tête annonçant plus que TailleMax : refusé avant tout déchiffrement.
	z := zipTest(t, entreeTest{nom: "a", clair: []byte("petit"), mdp: MotDePasse})
	zr, _ := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fh := zr.File[0].FileHeader
	fh.UncompressedSize64 = TailleMax + 1
	w, _ := zw.CreateRaw(&fh)
	r, _ := zr.File[0].OpenRaw()
	b := new(bytes.Buffer)
	b.ReadFrom(r)
	w.Write(b.Bytes())
	zw.Close()
	if _, _, err := LireZip(buf.Bytes()); !errors.Is(err, ErrTropGrand) {
		t.Fatalf("annonce > 20 Mo : %v", err)
	}
	// Contenu réellement au-delà de 20 Mo (deflate, taille annoncée petite) : refusé.
	gros := zipTest(t, entreeTest{nom: "g", clair: make([]byte, TailleMax+10), mdp: MotDePasse, deflate: true})
	if _, _, err := LireZip(gros); !errors.Is(err, ErrTropGrand) {
		t.Fatalf("contenu > 20 Mo : %v", err)
	}
	d := t.TempDir()
	ix := LireIndex(filepath.Join(d, "index.json"))
	if _, _, err := Importer(d, &ix, gros, "http://1.1.1.1/gros", Lien{}, "admin", time.Now()); err == nil {
		t.Fatal("import > 20 Mo accepté")
	}
}

func TestImporter(t *testing.T) {
	d := t.TempDir()
	ix := LireIndex(filepath.Join(d, "index.json"))
	clair := elfFactice(183)
	z := zipTest(t, entreeTest{nom: "bot.aarch64", clair: clair, mdp: MotDePasse})
	maintenant := time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)
	lien := Lien{Session: "20261207T142200Z-000000000001", Evid: "EVID-20261207-AB12", Campagne: "c-0001"}
	l, ok, err := Importer(d, &ix, z, "http://1.1.1.1/bot.aarch64", lien, "gerald", maintenant)
	if err != nil || !ok {
		t.Fatalf("import : %v", err)
	}
	if l.Origine != "manuel" || l.Resultat != "collectee" || l.IP != "1.1.1.1" || l.Arch != "aarch64" || l.Type != "elf-aarch64" ||
		l.ImportePar != "gerald" || l.Session != lien.Session || l.Evid != lien.Evid || l.Campagne != lien.Campagne || l.Sha256 != shaDe(clair) {
		t.Fatalf("ligne : %+v", l)
	}
	if NomCatalogue(l.URL) != "bot.aarch64" {
		t.Fatal("nom servi au banc")
	}
	e := ix.Echantillons[l.Sha256]
	if e == nil || !contient(e.Evids, lien.Evid) || !contient(e.Campagnes, lien.Campagne) {
		t.Fatal("fiche ou liens absents")
	}
	// Le zip du magasin est celui de notre écrivain, relisible, et le clair n'est nulle part sur disque.
	stocke, err := os.ReadFile(filepath.Join(d, l.Sha256+".zip"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(stocke, z) {
		t.Fatal("zip d'entrée recopié au lieu d'être ré-chiffré")
	}
	if _, c, err := LireZip(stocke); err != nil || !bytes.Equal(c, clair) {
		t.Fatal("zip du magasin illisible")
	}
	fichiers, _ := os.ReadDir(d)
	for _, f := range fichiers {
		b, _ := os.ReadFile(filepath.Join(d, f.Name()))
		if f.Name() != l.Sha256+".zip" || bytes.Contains(b, []byte("charge inoffensive")) {
			t.Fatalf("fichier inattendu ou clair sur disque : %s", f.Name())
		}
	}
	// Idempotent : même charge, même URL → rien ; autre URL → une ligne de plus.
	if _, ok, err := Importer(d, &ix, z, "http://1.1.1.1/bot.aarch64", lien, "gerald", maintenant); ok || err != nil {
		t.Fatalf("réimport même URL : %v %v", ok, err)
	}
	if l2, ok, err := Importer(d, &ix, z, "http://exemple.org/bins/bot.arm64", Lien{}, "gerald", maintenant); !ok || err != nil || l2.IP != "" || l2.Nombre != 2 {
		t.Fatalf("réimport autre URL : %v %v %+v", ok, err, l2)
	}
}

func TestImporterRefus(t *testing.T) {
	d := t.TempDir()
	ix := LireIndex(filepath.Join(d, "index.json"))
	bon := zipTest(t, entreeTest{nom: "a", clair: elfFactice(8), mdp: MotDePasse})
	cas := []struct {
		nom, url, par string
		lien          Lien
		zip           []byte
		attendu       error
	}{
		{"url privée", "http://10.0.0.1/bot.mips", "a", Lien{}, bon, ErrImportURL},
		{"url sans schéma admis", "file:///etc/passwd", "a", Lien{}, bon, ErrImportURL},
		{"port refusé", "http://1.1.1.1:25/bot.mips", "a", Lien{}, bon, ErrImportURL},
		{"nom vide", "http://1.1.1.1/", "a", Lien{}, bon, ErrImportNom},
		{"nom hors catalogue", "http://1.1.1.1/a%20b", "a", Lien{}, bon, ErrImportNom},
		{"session invalide", "http://1.1.1.1/bot.mips", "a", Lien{Session: "a b"}, bon, ErrImportLien},
		{"importateur invalide", "http://1.1.1.1/bot.mips", "", Lien{}, bon, ErrImportLien},
		{"mot de passe", "http://1.1.1.1/bot.mips", "a", Lien{}, zipTest(t, entreeTest{nom: "a", clair: []byte("x"), mdp: "nope"}), ErrMotDePasse},
		{"deux entrées", "http://1.1.1.1/bot.mips", "a", Lien{}, zipTest(t, entreeTest{nom: "a", clair: []byte("x"), mdp: MotDePasse}, entreeTest{nom: "b", clair: []byte("y"), mdp: MotDePasse}), ErrZipEntrees},
		{"vide", "http://1.1.1.1/bot.mips", "a", Lien{}, zipTest(t, entreeTest{nom: "a", clair: nil, mdp: MotDePasse}), ErrImportVide},
	}
	for _, c := range cas {
		if _, _, err := Importer(d, &ix, c.zip, c.url, c.lien, c.par, time.Now()); !errors.Is(err, c.attendu) {
			t.Errorf("%s : %v", c.nom, err)
		}
	}
	if f, _ := os.ReadDir(d); len(f) != 0 || len(ix.Echantillons) != 0 {
		t.Fatalf("un refus a écrit : %v", f)
	}
	if !strings.Contains(ErrImportURL.Error(), "URL") {
		t.Fatal("message")
	}
}
