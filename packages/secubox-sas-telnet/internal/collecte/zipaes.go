// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

import (
	"archive/zip"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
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
