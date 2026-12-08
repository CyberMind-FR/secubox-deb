// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

// Import manuel (#4574) : une charge capturée à la main par l'administrateur (zip AES « infected », une entrée)
// entre dans le magasin du collecteur par le MÊME chemin que les charges collectées (Ranger → zip ré-chiffré par
// EcrireZip, Index), avec une ligne d'historique origine « manuel ». L'URL est validée par Analyser, jamais
// jointe ; son dernier segment devient le nom servi par le catalogue du banc (/banc/catalogue de sas-analyse).

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var (
	ErrImportURL  = errors.New("URL refusée")
	ErrImportNom  = errors.New("nom de fichier de l'URL invalide pour le catalogue")
	ErrImportLien = errors.New("session, evid, campagne ou importateur invalide")
	ErrImportVide = errors.New("contenu vide")
	// nomCharge : même règle que NOM_CHARGE du catalogue de sas-analyse.
	nomCharge = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	jeton     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,95}$`)
)

// Lien : rattachement facultatif d'une charge importée.
type Lien struct {
	Session, Evid, Campagne string
}

// NomCatalogue : dernier segment du chemin de l'URL (sans requête), tel que le catalogue du banc le lit.
func NomCatalogue(u string) string {
	s := strings.TrimRight(strings.SplitN(u, "?", 2)[0], "/")
	return s[strings.LastIndex(s, "/")+1:]
}

// Importer : valide, déchiffre en mémoire, range. Rend la ligne d'historique à ajouter et vrai, ou faux quand la
// charge est déjà connue pour cette URL (rien à ajouter : import idempotent). Le clair n'est jamais écrit.
func Importer(dossier string, ix *Index, zipb []byte, url string, lien Lien, par string, maintenant time.Time) (Ligne, bool, error) {
	c, err := Analyser(url)
	if err != nil {
		return Ligne{}, false, errors.Join(ErrImportURL, err)
	}
	if nom := NomCatalogue(url); strings.Trim(strings.SplitN(c.Chemin, "?", 2)[0], "/") == "" || !nomCharge.MatchString(nom) || strings.Contains(nom, "..") {
		return Ligne{}, false, ErrImportNom
	}
	if !jeton.MatchString(par) {
		return Ligne{}, false, ErrImportLien
	}
	for _, v := range []string{lien.Session, lien.Evid, lien.Campagne} {
		if v != "" && !jeton.MatchString(v) {
			return Ligne{}, false, ErrImportLien
		}
	}
	if len(zipb) > 2*TailleMax {
		return Ligne{}, false, ErrTropGrand
	}
	_, clair, err := LireZip(zipb)
	if err != nil {
		return Ligne{}, false, err
	}
	if len(clair) == 0 {
		return Ligne{}, false, ErrImportVide
	}
	defer func() { clair = nil }()
	if e := ix.Echantillons[shaDe(clair)]; e != nil && contient(e.URLs, url) {
		return Ligne{}, false, nil
	}
	e, err := Ranger(dossier, ix, url, clair, nil, maintenant)
	if err != nil {
		return Ligne{}, false, err
	}
	Lier(e, lien.Evid, lien.Campagne)
	l := Ligne{T: maintenant.UTC().Format(time.RFC3339), Session: lien.Session, URL: url, Outil: "manuel",
		Resultat: "collectee", Taille: e.Taille, Sha256: e.Sha256, Md5: e.Md5, Type: e.Type, Premiere: e.Premiere,
		Derniere: e.Derniere, Nombre: e.Nombre, Arch: ArchDe(clair), Evid: lien.Evid, Campagne: lien.Campagne,
		Origine: "manuel", ImportePar: par}
	if a, err := netip.ParseAddr(c.Hote); err == nil {
		l.IP = a.String()
	}
	return l, true, nil
}
