// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Catalogue du passage (#4574) : charges DÉJÀ collectées (box d'analyse), déposées par l'orchestrateur dans
// passages/<id>/catalogue/<nom de fichier> avant le passage. Quand le relais échoue (serveur de distribution tombé,
// quota), le puits remet au chargeur la charge du même nom de fichier : le scénario d'attaque se déroule jusqu'au
// bout sans qu'aucun octet ne sorte. Jamais de chemin : seul le nom final de la requête est cherché, sans lien.

var nomCatalogue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// chargeCatalogue : charge du catalogue pour ce chemin demandé, ou nil. La charge n'est jamais effacée (garder).
func (p *Puits) chargeCatalogue(id, chemin string) *charge {
	if id == HorsPassage {
		return nil
	}
	chemin = strings.SplitN(strings.SplitN(chemin, "?", 2)[0], "#", 2)[0]
	nom := path.Base("/" + strings.TrimLeft(chemin, "/"))
	if !nomCatalogue.MatchString(nom) || strings.Contains(nom, "..") {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(p.dossier(id), "catalogue", nom), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > TailleMax {
		f.Close()
		return nil
	}
	return &charge{f: f, taille: st.Size(), garder: true, nom: nom}
}
