// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// PROPOSITIONS DE DÉTOURNEMENT VERS UN LEURRE — cran DECEIVE du SAD, mode `propose` (#4103, étude
// docs/security/SBX-ADAPTIVE-DECEPTION-SPEC.md).
//
// Pas de second moteur de score : DECEIVE se lit sur l'échelle existante. Une adresse qu'actord retient au cran TARPIT
// (acteur persistant, mais adresse trop peu documentée pour un ban — `repartirDeny` —, ou acteur monté jusqu'à TARPIT)
// est la candidate naturelle : on ne la bannit pas, on peut la détourner vers un décor pour voir ce qu'elle cherche.
//
// MODE PROPOSE SEULEMENT. actord écrit le fichier ; personne ne le lit pour agir. Il sert à compter, sur le journal réel,
// combien d'adresses auraient été détournées et lesquelles l'auraient été à tort (faux positifs), avant tout automatisme.
// Jamais une adresse du LAN (QUARANTINE est son cran). Bornée : au plus maxPropositions adresses, les plus risquées.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/actor/mesure"
)

const maxPropositions = 2048

// PropositionLeurre : une adresse candidate au détournement, avec la preuve d'actord.
type PropositionLeurre struct {
	IP        string `json:"ip"`
	Actor     string `json:"actor"`
	Risque    int    `json:"risque"`
	Confiance int    `json:"confiance"`
	Hostiles  int    `json:"hostiles"`
	Expire    int64  `json:"expire"`
	Raison    string `json:"raison"`
}

// FichierPropositionsLeurre : daté, en mode propose (le champ le dit à tout lecteur).
type FichierPropositionsLeurre struct {
	GenereLe     int64               `json:"genere_le"`
	Mode         string              `json:"mode"`
	Propositions []PropositionLeurre `json:"propositions"`
}

// propositionsLeurre : les adresses au cran TARPIT, hors LAN, une seule fois chacune (la plus risquée), bornées.
func propositionsLeurre(ms []MesureActeur) []PropositionLeurre {
	vues := map[string]PropositionLeurre{}
	for _, m := range ms {
		if m.Niveau != mesure.Tarpit || m.LAN {
			continue
		}
		for _, ip := range m.IPs {
			if toutesPrivees([]string{ip}) {
				continue
			}
			p := PropositionLeurre{IP: ip, Actor: m.Actor, Risque: m.Risque, Confiance: m.Confiance, Hostiles: m.Hostiles,
				Expire: m.Expire, Raison: m.Raison}
			if old, ok := vues[ip]; !ok || p.Risque > old.Risque {
				vues[ip] = p
			}
		}
	}
	out := make([]PropositionLeurre, 0, len(vues))
	for _, p := range vues {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Risque != out[j].Risque {
			return out[i].Risque > out[j].Risque
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > maxPropositions {
		out = out[:maxPropositions]
	}
	return out
}

// ecrirePropositionsLeurre : écriture atomique, 0640, groupe lecteur comme les mesures.
func ecrirePropositionsLeurre(chemin string, ms []MesureActeur, now time.Time) error {
	b, err := json.Marshal(FichierPropositionsLeurre{GenereLe: now.Unix(), Mode: "propose", Propositions: propositionsLeurre(ms)})
	if err != nil {
		return err
	}
	tmp := chemin + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	mettreAuGroupeLecteur(tmp)
	_ = os.Chmod(tmp, 0o640)
	return os.Rename(tmp, filepath.Clean(chemin))
}
