// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package arriereplan : ce vers quoi le sas aiguille une session (#4396, spécification § Arrière-plans).
//
// GARDE-FOU. Le POC n'embarque QUE l'arrière-plan simulé. Il n'existe dans cet arbre aucun code d'un arrière-plan
// qui exécuterait quoi que ce soit (un test le vérifie) ; l'ajouter demande une décision explicite du propriétaire
// et sa propre relecture de sécurité.
package arriereplan

import (
	"errors"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/arriereplan/simule"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/journal"
)

// Resultat d'une ligne de commande.
type Resultat struct {
	Sortie string
	IoC    []journal.IoC
	Fermer bool
}

// Session : un shell (simulé) propre à une connexion.
type Session interface {
	Executer(ligne string) Resultat
	Invite() string
	// Clore termine un document en ligne resté ouvert (#4509).
	Clore() Resultat
}

// ErrIndisponible : arrière-plan non disponible dans cette construction.
var ErrIndisponible = errors.New("arrière-plan indisponible dans cette construction (seul « simule » existe)")

type adaptateur struct{ s *simule.Shell }

func (a adaptateur) Executer(l string) Resultat {
	r := a.s.Executer(l)
	return Resultat{Sortie: r.Sortie, IoC: r.IoC, Fermer: r.Fermer}
}
func (a adaptateur) Invite() string { return a.s.Invite() }
func (a adaptateur) Clore() Resultat {
	r := a.s.Clore()
	return Resultat{Sortie: r.Sortie, IoC: r.IoC, Fermer: r.Fermer}
}

// Ouvrir crée une session de l'arrière-plan nommé.
func Ouvrir(nom, decor string) (Session, error) {
	if nom != "simule" {
		return nil, ErrIndisponible
	}
	return adaptateur{simule.Nouveau(decor)}, nil
}
