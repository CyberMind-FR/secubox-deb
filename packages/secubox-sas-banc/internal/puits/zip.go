// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"archive/zip"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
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

// zipper : zip WinZip AES-256 (AE-2, une entrée <nom> stockée, méthode 99) écrit EN FLUX dans w depuis src (taille
// octets, lu dès le début) : jamais la charge entière en mémoire.
func zipper(w io.Writer, nom string, src io.ReaderAt, taille int64) error {
	sel := make([]byte, 16)
	if _, err := rand.Read(sel); err != nil {
		return err
	}
	k := pbkdf2SHA1([]byte(MotDePasse), sel, 1000, 66)
	bc, err := aes.NewCipher(k[:32])
	if err != nil {
		return err
	}
	extra := []byte{0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3, 0, 0} // id 0x9901, AE-2, « AE », AES-256, méthode réelle 0
	zw := zip.NewWriter(w)
	fh := &zip.FileHeader{Name: nom, Method: 99, Flags: 0x1, Extra: extra,
		CompressedSize64: uint64(16 + 2 + taille + 10), UncompressedSize64: uint64(taille)}
	fh.SetMode(0o400)
	f, err := zw.CreateRaw(fh)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(append([]byte(nil), sel...), k[64:66]...)); err != nil {
		return err
	}
	m := hmac.New(sha1.New, k[32:64])
	buf := make([]byte, 32<<10) // multiple de 16 : le compteur CTR continue d'un morceau à l'autre
	var ctr, flux [16]byte
	bloc := uint64(1)
	for off := int64(0); off < taille; {
		n, err := src.ReadAt(buf[:min(int64(len(buf)), taille-off)], off)
		if n == 0 && err != nil {
			return err
		}
		for i := 0; i < n; i += 16 {
			binary.LittleEndian.PutUint64(ctr[:8], bloc)
			bloc++
			bc.Encrypt(flux[:], ctr[:])
			for j := i; j < i+16 && j < n; j++ {
				buf[j] ^= flux[j-i]
			}
		}
		m.Write(buf[:n])
		if _, err := f.Write(buf[:n]); err != nil {
			return err
		}
		off += int64(n)
	}
	if _, err := f.Write(m.Sum(nil)[:10]); err != nil {
		return err
	}
	return zw.Close()
}

// charge : contenu relayé, en clair dans un fichier temporaire du passage (NoExecPaths), le temps de le remettre.
type charge struct {
	f      *os.File
	taille int64
	sha    string
	garder bool   // charge du catalogue : fichier fermé, jamais effacé
	nom    string // nom dans le catalogue
	connue bool   // charges/<sha>.zip existait déjà (même contenu déjà rangé dans ce passage)
}

func (c *charge) fermer() {
	c.f.Close()
	if !c.garder {
		os.Remove(c.f.Name())
	}
}

// AttenteRelais : un seul téléchargement relayé à la fois par passage ; au-delà de cette attente, refus.
var AttenteRelais = 30 * time.Second

// relayer : télécharge EN FLUX (débit et plafond du passage) vers un fichier temporaire, range
// charges/<sha256>.zip (écrit en flux, atomique), puis rend la charge prête à être remise (à fermer par l'appelant).
func (p *Puits) relayer(ctx context.Context, id string, e *etatPassage, telecharger func(context.Context, io.Writer) error) (*charge, error) {
	select {
	case e.seul <- struct{}{}:
	case <-time.After(AttenteRelais):
		return nil, ErrRefuse
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-e.seul }()
	return p.ranger(ctx, id, e, DelaiRelais, telecharger)
}

// ranger : télécharge EN FLUX (débit du passage) dans un fichier temporaire de charges/, range charges/<sha256>.zip
// (zip AES, atomique) et rend la charge en clair temporaire (à fermer par l'appelant). Sans sémaphore : l'appelant
// borne la simultanéité (relayer : un à la fois ; hors session Tor : HorsSessionSimultanesMax).
func (p *Puits) ranger(ctx context.Context, id string, e *etatPassage, delai time.Duration,
	telecharger func(context.Context, io.Writer) error) (*charge, error) {
	ctx, annule := context.WithTimeout(ctx, delai)
	defer annule()
	d := filepath.Join(p.dossier(id), "charges")
	if err := os.MkdirAll(d, 0o750); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(d, ".tmp-clair-*")
	if err != nil {
		return nil, err
	}
	c := &charge{f: f}
	h := sha256.New()
	eb := &ecrivainBorne{ctx: ctx, w: io.MultiWriter(f, h), d: e.debit}
	if err := telecharger(ctx, eb); err != nil {
		c.fermer()
		return nil, err
	}
	c.taille, c.sha = eb.n, hex.EncodeToString(h.Sum(nil))
	z, err := os.CreateTemp(d, ".tmp-zip-*")
	if err != nil {
		c.fermer()
		return nil, err
	}
	defer os.Remove(z.Name())
	err = zipper(z, c.sha, f, c.taille)
	if e2 := z.Close(); err == nil {
		err = e2
	}
	if err == nil {
		// Lien EXCLUSIF (atomique) : de deux rangements simultanés du même sha, un seul crée la charge ; l'autre la
		// trouve existante et la marque « connue » (relecture #4666). Le temporaire est retiré par le defer.
		err = os.Link(z.Name(), filepath.Join(d, c.sha+".zip"))
		if errors.Is(err, fs.ErrExist) {
			c.connue, err = true, nil
		}
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		c.fermer()
		return nil, err
	}
	return c, nil
}
