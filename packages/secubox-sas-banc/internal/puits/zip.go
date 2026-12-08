// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
)

// MotDePasse : convention des échanges d'échantillons malveillants (empêche l'exécution ou l'analyse accidentelle).
const MotDePasse = "infected"

// AE-2 minimal (bibliothèque standard seule), compatible avec sas_analyse/zipae.py et sbx-sas-collecte.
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
// HMAC-SHA1 tronqué à 10 octets.
func chiffrerAE(clair []byte) ([]byte, error) {
	sel := make([]byte, 16)
	if _, err := rand.Read(sel); err != nil {
		return nil, err
	}
	k := pbkdf2SHA1([]byte(MotDePasse), sel, 1000, 66)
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
	return append(append(append(sel, k[64:66]...), chiffre...), m.Sum(nil)[:10]...), nil
}

// ZipInfected : une entrée <nom> stockée puis chiffrée (méthode 99, AE-2, force 3 = AES-256).
func ZipInfected(nom string, clair []byte) ([]byte, error) {
	charge, err := chiffrerAE(clair)
	if err != nil {
		return nil, err
	}
	extra := []byte{0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3, 0, 0}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fh := &zip.FileHeader{Name: nom, Method: 99, Flags: 0x1, Extra: extra, CompressedSize64: uint64(len(charge)),
		UncompressedSize64: uint64(len(clair))}
	fh.SetMode(0o400)
	f, err := zw.CreateRaw(fh)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(charge); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ranger : charges/<sha256>.zip du passage (entrée nommée par l'empreinte : le nom distant n'est jamais un chemin).
// Écriture atomique ; rend l'empreinte.
func (p *Puits) ranger(id string, clair []byte) (string, error) {
	s := sha256.Sum256(clair)
	h := hex.EncodeToString(s[:])
	z, err := ZipInfected(h, clair)
	if err != nil {
		return "", err
	}
	d := filepath.Join(p.dossier(id), "charges")
	if err := os.MkdirAll(d, 0o750); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(d, ".tmp-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(z); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return h, os.Rename(f.Name(), filepath.Join(d, h+".zip"))
}
