// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package simule : shell BusyBox SIMULÉ (#4396). Aucune commande n'est jamais exécutée ; tout est joué en mémoire.
// Ce fichier est le socle ; le jeu complet des commandes arrive avec #4397.
package simule

import (
	"strings"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/journal"
)

// Resultat d'une ligne.
type Resultat struct {
	Sortie string
	IoC    []journal.IoC
	Fermer bool
}

// Shell : état d'une session simulée.
type Shell struct {
	Decor string
}

// Nouveau crée un shell neuf.
func Nouveau(decor string) *Shell { return &Shell{Decor: decor} }

// Invite rend l'invite d'un BusyBox root.
func (s *Shell) Invite() string { return "# " }

// Executer joue une ligne.
func (s *Shell) Executer(ligne string) Resultat {
	ligne = strings.TrimSpace(ligne)
	switch {
	case ligne == "":
		return Resultat{}
	case ligne == "exit" || ligne == "logout":
		return Resultat{Fermer: true}
	}
	nom := strings.Fields(ligne)[0]
	return Resultat{Sortie: "-sh: " + nom + ": not found\r\n"}
}
