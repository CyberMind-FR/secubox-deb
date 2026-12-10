// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Mode de réponse « script » (#4650, moteur du simulateur hors ligne) : le puits rejoue un dialogue C2 capturé.
// Le scénario (format secubox-devicelab/c2-scenario/1) est un fichier JSON relatif à -etat, lu sans suivre de lien
// et borné ; absent, illisible ou invalide ⇒ repli sur « rien ».
//   - segment ⬆️ (sens « haut ») : ce que la victime doit envoyer ; sert de REPÈRE (préfixe des octets gardés, ou
//     longueur d'origine « octets »), jamais d'égalité stricte : les identifiants de bot varient d'un passage à l'autre ;
//   - segment ⬇️ (sens « bas ») : ce que le C2 répond ; envoyé dès que le ⬆️ précédent correspond, sinon (divergence,
//     ou ⬇️ qui n'attend rien) au délai d'origine delai_ms ;
//   - divergence : note « divergence … » dans l'échange, le repère attendu est sauté et le rejeu poursuit au délai ;
//   - dialogue tronqué (incomplet) : le rejeu s'arrête à sa fin et le dit (note « incomplet »).

const (
	FormatScenario     = "secubox-devicelab/c2-scenario/1"
	SensHaut           = "haut" // ⬆️ attendu de la victime
	SensBas            = "bas"  // ⬇️ à renvoyer
	ReponseScript      = "script"
	ScenarioOctetsMax  = 1 << 20 // taille du fichier lu
	ScenarioSegmentMax = 4096    // segments gardés
)

type segScript struct {
	Sens    string `json:"sens"`
	DelaiMs int64  `json:"delai_ms,omitempty"` // depuis le segment précédent (⬇️ : délai avant envoi)
	Octets  int    `json:"octets,omitempty"`   // longueur d'origine (⬆️, repère « longueur »)
	Repere  string `json:"repere,omitempty"`   // ⬆️ : prefixe (défaut) | longueur
	Donnees []byte `json:"donnees"`            // base64 en JSON
}

type scenario struct {
	Format    string      `json:"format"`
	Incomplet bool        `json:"incomplet,omitempty"`
	Segments  []segScript `json:"segments"`

	// état du rejeu d'UNE connexion (jamais partagé)
	pos   int
	due   time.Time
	notes []string
	fini  bool
}

// chargerScenario : chemin relatif sous Etat, sans « .. », sans lien (ni fichier ni répertoire intermédiaire).
func (p *Puits) chargerScenario(rel string) *scenario {
	if rel == "" || filepath.IsAbs(rel) || filepath.Clean(rel) != rel || strings.Contains(rel, "\x00") {
		return nil
	}
	cur := p.Etat
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == ".." || part == "." {
			return nil
		}
		cur = filepath.Join(cur, part)
		if st, err := os.Lstat(cur); err != nil || st.Mode()&os.ModeSymlink != 0 {
			return nil
		}
	}
	b, err := lireBorne(cur, ScenarioOctetsMax+1)
	if err != nil || len(b) > ScenarioOctetsMax {
		return nil
	}
	var sc scenario
	if json.Unmarshal(b, &sc) != nil || sc.Format != FormatScenario || len(sc.Segments) > ScenarioSegmentMax {
		return nil
	}
	for _, s := range sc.Segments {
		if s.Sens != SensHaut && s.Sens != SensBas {
			return nil
		}
	}
	sc.armer()
	return &sc
}

func (s *scenario) tete() *segScript {
	if s.pos < len(s.Segments) {
		return &s.Segments[s.pos]
	}
	return nil
}

// armer : si le segment de tête est un ⬇️, fixe son échéance (délai d'origine depuis maintenant).
func (s *scenario) armer() {
	if t := s.tete(); t != nil && t.Sens == SensBas {
		s.due = time.Now().Add(time.Duration(t.DelaiMs) * time.Millisecond)
	}
}

// echeance : échéance du prochain ⬇️ en attente (rien à attendre ⇒ faux).
func (s *scenario) echeance() (time.Time, bool) {
	if t := s.tete(); t != nil && t.Sens == SensBas {
		return s.due, true
	}
	return time.Time{}, false
}

// auDelai : envoie le ⬇️ de tête dont l'échéance est atteinte (un segment par appel).
func (s *scenario) auDelai() []byte {
	t := s.tete()
	if t == nil || t.Sens != SensBas {
		return nil
	}
	s.pos++
	s.armer()
	s.finir()
	return t.Donnees
}

// finir : à la fin du scénario, le dit une fois si le dialogue d'origine était tronqué.
func (s *scenario) finir() {
	if s.pos >= len(s.Segments) && !s.fini {
		s.fini = true
		if s.Incomplet {
			s.notes = append(s.notes, "incomplet")
		}
	}
}

func (g *segScript) correspond(recu []byte) bool {
	if g.Repere == "longueur" {
		return g.Octets > 0 && len(recu) == g.Octets
	}
	return bytes.HasPrefix(recu, g.Donnees)
}

// rejouerScript : octets ⬇️ à renvoyer pour le message reçu (n = rang du message, à partir de 0). Le repère ⬆️
// attendu correspond ⇒ le ⬇️ suivant ; sinon note « divergence », le repère est sauté et le rejeu continue au délai.
// Fin du scénario : rien (et note « incomplet » si le dialogue d'origine l'était).
func rejouerScript(sc *scenario, recu []byte, n int) []byte {
	var out []byte
	for t := sc.tete(); t != nil && t.Sens == SensBas; t = sc.tete() { // ⬇️ déjà dus avant ce message
		out = append(out, t.Donnees...)
		sc.pos++
	}
	t := sc.tete()
	if t == nil {
		sc.finir()
		return out
	}
	if t.correspond(recu) {
		sc.pos++
		if b := sc.tete(); b != nil && b.Sens == SensBas {
			out = append(out, b.Donnees...)
			sc.pos++
		}
	} else {
		sc.notes = append(sc.notes, fmt.Sprintf("divergence : message %d (%d octets) ne correspond pas au repère %d", n, len(recu), sc.pos))
		sc.pos++
	}
	sc.armer()
	sc.finir()
	return out
}
