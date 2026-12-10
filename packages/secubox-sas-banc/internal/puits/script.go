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
	"sync"
	"time"
)

// Mode de réponse « script » (#4650, moteur du simulateur hors ligne) : le puits rejoue un dialogue C2 capturé.
// Le scénario (format secubox-devicelab/c2-scenario/1) est un fichier JSON relatif à -etat, lu sans suivre de lien
// et borné ; absent, illisible ou invalide ⇒ repli sur « rien ».
//   - segment ⬆️ (sens « haut ») : ce que la victime doit envoyer ; sert de REPÈRE, jamais d'égalité stricte (les
//     identifiants de bot varient). repere « prefixe » (défaut) : donnees = PRÉFIXE stable attendu, non vide ;
//     repere « longueur » : octets > 0 = taille du message. Autre valeur, ou prefixe vide : scénario refusé ;
//   - segment ⬇️ (sens « bas ») : réponse du C2, envoyée à son échéance = événement précédent (⬆️ reçu, ou ⬇️
//     précédent, ou début de connexion) + delai_ms, jamais avant, chaque ⬇️ consécutif sur sa propre échéance ;
//   - divergence : note « divergence … » dans l'échange, le repère attendu est sauté et le rejeu poursuit ;
//   - dialogue tronqué (incomplet) : le rejeu s'arrête à sa fin et le dit (note « incomplet »).
//   - limite : un message de la victime = une lecture (≤ 4096 octets, coalescence de 100 ms).

const (
	FormatScenario     = "secubox-devicelab/c2-scenario/1"
	SensHaut           = "haut" // ⬆️ attendu de la victime
	SensBas            = "bas"  // ⬇️ à renvoyer
	ReponseScript      = "script"
	ScenarioOctetsMax  = 1 << 20 // taille du fichier lu
	ScenarioSegmentMax = 4096    // segments gardés
	ScenarioConnexMax  = 64      // entrées connexions[] acceptées
)

// rangsScenario : rang de la connexion C2 dans le passage en cours (compteur du puits, remis à zéro à son démarrage
// et à chaque changement de passage). La k-ième connexion rejoue connexions[k] ; au-delà, la dernière.
type rangC2 struct {
	mu sync.Mutex
	id string
	n  int
}

func (p *Puits) rangScenario() int {
	r := &p.rangC2
	id := p.Passage()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.id != id {
		r.id, r.n = id, 0
	}
	r.n++
	return r.n - 1
}

type connexScript struct {
	Segments []segScript `json:"segments"`
}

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
	// Connexions : un jeu de segments par connexion C2 capturée (avant/après redémarrage) ; Segments = la première.
	Connexions []connexScript `json:"connexions,omitempty"`

	// état du rejeu d'UNE connexion (jamais partagé)
	pos      int
	derniere time.Time // échéance du dernier ⬇️ mis en file
	ref      time.Time // dernier événement du dialogue (début, ⬆️ reçu, ⬇️ programmé)
	file     []sortieScript
	notes    []string
	fini     bool
}

type sortieScript struct {
	due     time.Time
	donnees []byte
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
	if json.Unmarshal(b, &sc) != nil || sc.Format != FormatScenario || len(sc.Connexions) > ScenarioConnexMax {
		return nil
	}
	jeux := [][]segScript{sc.Segments}
	for _, c := range sc.Connexions {
		jeux = append(jeux, c.Segments)
	}
	for j, jeu := range jeux { // toutes les entrées validées, même celles qui ne seront pas rejouées
		if len(jeu) > ScenarioSegmentMax {
			return nil
		}
		for i, s := range jeu {
			if raison := s.invalide(); raison != "" {
				p.journalPuits("puits : scénario %q refusé (jeu %d, segment %d : %s), repli sur « rien »", rel, j, i, raison)
				return nil
			}
		}
	}
	if n := len(sc.Connexions); n > 0 {
		sc.Segments = sc.Connexions[min(p.rangScenario(), n-1)].Segments
	}
	sc.Connexions = nil
	sc.ref = time.Now()
	sc.derniere = sc.ref
	sc.programmer()
	sc.finir()
	return &sc
}

// invalide : raison du refus d'un segment au chargement, ou "". Contrat de repérage d'un ⬆️ : « prefixe » (défaut)
// compare le DÉBUT du message reçu à donnees (préfixe stable, non vide : jamais le message entier avec ses
// identifiants variables) ; « longueur » compare la taille du message à octets (> 0).
func (g *segScript) invalide() string {
	if g.DelaiMs < 0 {
		return "delai_ms négatif"
	}
	switch g.Sens {
	case SensBas:
		return ""
	case SensHaut:
	default:
		return "sens inconnu"
	}
	switch g.Repere {
	case "", "prefixe":
		if len(g.Donnees) == 0 {
			return "repère préfixe vide"
		}
	case "longueur":
		if g.Octets <= 0 {
			return "repère longueur sans octets"
		}
	default:
		return "repère inconnu"
	}
	return ""
}

func (s *scenario) tete() *segScript {
	if s.pos < len(s.Segments) {
		return &s.Segments[s.pos]
	}
	return nil
}

// programmer : à chaque événement du dialogue (début, ⬆️ reçu), les ⬇️ qui suivent sont mis en file FIFO (l'ordre
// enregistré n'est jamais inversé), chacun dû à max(échéance du ⬇️ précédent, événement + delai_ms), chaînés.
func (s *scenario) programmer() {
	for t := s.tete(); t != nil && t.Sens == SensBas; t = s.tete() {
		d := s.ref.Add(time.Duration(t.DelaiMs) * time.Millisecond)
		if d.Before(s.derniere) {
			d = s.derniere
		}
		s.ref, s.derniere = d, d
		s.file = append(s.file, sortieScript{due: d, donnees: t.Donnees})
		s.pos++
	}
}

// echeance : échéance du prochain ⬇️ en file (rien en file ⇒ faux).
func (s *scenario) echeance() (time.Time, bool) {
	if len(s.file) > 0 {
		return s.file[0].due, true
	}
	return time.Time{}, false
}

// auDelai : envoie le ⬇️ de tête de file si son échéance est atteinte (un par appel, jamais avant l'échéance).
func (s *scenario) auDelai(now time.Time) ([]byte, bool) {
	if len(s.file) == 0 || s.file[0].due.After(now) {
		return nil, false
	}
	d := s.file[0].donnees
	s.file = s.file[1:]
	s.finir()
	return d, true
}

// dus : tous les ⬇️ dont l'échéance est atteinte, dans l'ordre.
func (s *scenario) dus(now time.Time) []byte {
	var out []byte
	for {
		d, ok := s.auDelai(now)
		if !ok {
			return out
		}
		out = append(out, d...)
	}
}

// finir : une fois le dernier ⬇️ ENVOYÉ (pas seulement mis en file), le dit une fois si le dialogue d'origine était tronqué.
func (s *scenario) finir() {
	if s.pos >= len(s.Segments) && len(s.file) == 0 && !s.fini {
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
	now := time.Now()
	out := sc.dus(now) // ⬇️ déjà dus : partis avant ce message, dans l'ordre ; les autres attendent leur échéance
	if t := sc.tete(); t == nil {
		sc.finir()
		return out
	} else if t.correspond(recu) {
		sc.pos++
	} else {
		sc.notes = append(sc.notes, fmt.Sprintf("divergence : message %d (%d octets) ne correspond pas au repère %d", n, len(recu), sc.pos))
		sc.pos++
	}
	sc.ref = now // événement : ce ⬆️ ; les ⬇️ suivants se mesurent depuis lui, sans passer devant la file
	if sc.derniere.After(now) {
		sc.ref = sc.derniere
	}
	sc.programmer()
	return append(out, sc.dus(now)...) // delai_ms = 0 : tout de suite
}
