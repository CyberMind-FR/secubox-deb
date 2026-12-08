// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
)

// MotDePasse : convention des échanges d'échantillons malveillants (le zip n'est pas un secret, il empêche l'exécution
// ou l'analyse accidentelle par un antivirus ou un aperçu).
const MotDePasse = "infected"

func pbkdf2SHA1(mdp, sel []byte, iter, n int) []byte {
	var out []byte
	for bloc := uint32(1); len(out) < n; bloc++ {
		m := hmac.New(sha1.New, mdp)
		m.Write(sel)
		binary.Write(m, binary.BigEndian, bloc)
		u := m.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			m = hmac.New(sha1.New, mdp)
			m.Write(u)
			u = m.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:n]
}

// chiffrerAE : WinZip AES-256 (AE-2) — PBKDF2-HMAC-SHA1 1000 tours, AES-CTR à compteur petit-boutiste dès 1,
// code d'authentification HMAC-SHA1 tronqué à 10 octets.
func chiffrerAE(clair []byte, mdp string) ([]byte, error) {
	sel := make([]byte, 16)
	if _, err := rand.Read(sel); err != nil {
		return nil, err
	}
	k := pbkdf2SHA1([]byte(mdp), sel, 1000, 66)
	bc, err := aes.NewCipher(k[:32])
	if err != nil {
		return nil, err
	}
	chiffre := make([]byte, len(clair))
	var ctr, flux [16]byte
	for i := 0; i < len(clair); i += 16 {
		binary.LittleEndian.PutUint64(ctr[:8], uint64(i/16+1))
		bc.Encrypt(flux[:], ctr[:])
		for j := i; j < i+16 && j < len(clair); j++ {
			chiffre[j] = clair[j] ^ flux[j-i]
		}
	}
	m := hmac.New(sha1.New, k[32:64])
	m.Write(chiffre)
	out := append(append(append(sel, k[64:66]...), chiffre...), m.Sum(nil)[:10]...)
	return out, nil
}

// EcrireZip : une seule entrée <nom>, stockée puis chiffrée (méthode 99, AE-2, force 3 = AES-256).
func EcrireZip(w io.Writer, nom string, clair []byte) error {
	charge, err := chiffrerAE(clair, MotDePasse)
	if err != nil {
		return err
	}
	extra := []byte{0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3, 0, 0} // id 0x9901, taille 7, AE-2, « AE », AES-256, méthode réelle 0
	zw := zip.NewWriter(w)
	fh := &zip.FileHeader{Name: nom, Method: 99, Flags: 0x1, Extra: extra, CompressedSize64: uint64(len(charge)),
		UncompressedSize64: uint64(len(clair))}
	fh.SetMode(0o400)
	f, err := zw.CreateRaw(fh)
	if err != nil {
		return err
	}
	if _, err := f.Write(charge); err != nil {
		return err
	}
	return zw.Close()
}

// Erreurs de lecture d'un zip AES (#4574, import manuel).
var (
	ErrZip        = errors.New("zip illisible")
	ErrZipEntrees = errors.New("une seule entrée attendue")
	ErrZipAES     = errors.New("entrée non chiffrée en WinZip AES")
	ErrMotDePasse = errors.New("mot de passe refusé")
	ErrZipAuth    = errors.New("authentification AES en échec")
)

// paramsAE : (version AE, force, méthode réelle) du champ 0x9901.
func paramsAE(extra []byte) (int, int, uint16, bool) {
	for i := 0; i+4 <= len(extra); {
		id, n := binary.LittleEndian.Uint16(extra[i:]), int(binary.LittleEndian.Uint16(extra[i+2:]))
		if id == 0x9901 && n >= 7 && i+4+7 <= len(extra) {
			d := extra[i+4:]
			if d[2] != 'A' || d[3] != 'E' {
				return 0, 0, 0, false
			}
			return int(binary.LittleEndian.Uint16(d)), int(d[4]), binary.LittleEndian.Uint16(d[5:]), true
		}
		i += 4 + n
	}
	return 0, 0, 0, false
}

// LireZip : zip WinZip AES (AE-1/AE-2, AES-128/192/256, stocké ou deflate) à UNE seule entrée, mot de passe
// MotDePasse, déchiffré EN MÉMOIRE seulement (jamais écrit), plafonné à TailleMax. Jumeau de sas_banc/zipae.py.
// Le nom de l'entrée est rendu pour information, jamais utilisé comme chemin.
func LireZip(donnees []byte) (string, []byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(donnees), int64(len(donnees)))
	if err != nil {
		return "", nil, ErrZip
	}
	if len(zr.File) != 1 {
		return "", nil, ErrZipEntrees
	}
	f := zr.File[0]
	if f.Method != 99 {
		return "", nil, ErrZipAES
	}
	if f.UncompressedSize64 > TailleMax || f.CompressedSize64 > TailleMax+64 {
		return "", nil, ErrTropGrand
	}
	ver, force, methode, ok := paramsAE(f.Extra)
	if !ok || force < 1 || force > 3 || (methode != 0 && methode != 8) {
		return "", nil, ErrZipAES
	}
	r, err := f.OpenRaw()
	if err != nil {
		return "", nil, ErrZip
	}
	brut, err := io.ReadAll(io.LimitReader(r, TailleMax+65))
	if err != nil || uint64(len(brut)) != f.CompressedSize64 {
		return "", nil, ErrZip
	}
	nsel, ncle := [4]int{0, 8, 12, 16}[force], [4]int{0, 16, 24, 32}[force]
	if len(brut) < nsel+2+10 {
		return "", nil, ErrZip
	}
	sel, pwv, chiffre, mac := brut[:nsel], brut[nsel:nsel+2], brut[nsel+2:len(brut)-10], brut[len(brut)-10:]
	k := pbkdf2SHA1([]byte(MotDePasse), sel, 1000, 2*ncle+2)
	if !hmac.Equal(k[2*ncle:], pwv) {
		return "", nil, ErrMotDePasse
	}
	m := hmac.New(sha1.New, k[ncle:2*ncle])
	m.Write(chiffre)
	if !hmac.Equal(m.Sum(nil)[:10], mac) {
		return "", nil, ErrZipAuth
	}
	bc, err := aes.NewCipher(k[:ncle])
	if err != nil {
		return "", nil, ErrZip
	}
	clair := make([]byte, len(chiffre))
	var ctr, flux [16]byte
	for i := 0; i < len(chiffre); i += 16 {
		binary.LittleEndian.PutUint64(ctr[:8], uint64(i/16+1))
		bc.Encrypt(flux[:], ctr[:])
		for j := i; j < i+16 && j < len(chiffre); j++ {
			clair[j] = chiffre[j] ^ flux[j-i]
		}
	}
	if methode == 8 {
		fr := flate.NewReader(bytes.NewReader(clair))
		clair, err = io.ReadAll(io.LimitReader(fr, TailleMax+1))
		fr.Close()
		if err != nil {
			return "", nil, ErrZip
		}
		if len(clair) > TailleMax {
			return "", nil, ErrTropGrand
		}
	}
	if uint64(len(clair)) != f.UncompressedSize64 {
		return "", nil, ErrZip
	}
	if ver == 1 && crc32.ChecksumIEEE(clair) != f.CRC32 {
		return "", nil, ErrZip
	}
	return f.Name, clair, nil
}
