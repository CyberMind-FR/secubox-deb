// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// SBX Vivarium, signalement (#4663) — dormant → activation. Tant que le C2 n'envoie rien : silence. À une activation
// (tâche reçue par le robot, module poussé, pair/C2 annoncé), le puits ÉCRIT une alerte dans passages/<id>/alertes.jsonl
// ET dépose une demande de notification dans <Run>/alertes-garde/ (JSON). Le puits est confiné (uid secubox-sas-banc) :
// il n'écrit ni audit.log (root, append-only) ni la file secubox-garde (autre service) ni le Hall ; c'est l'orchestrateur
// qui relaie la demande → `secubox-sas-bancctl audit sas_banc_alerte …` + file garde + entrée Hall.
//
// Débit borné : une alerte par TYPE et par fenêtre (SignalFenetre) et par passage — pas d'inondation. Le contenu de
// l'ordre reçu n'est jamais exécuté ; seul un détail court et validé (identifiant de tâche, empreinte, info_hash) est
// noté, jamais un jeton ni un corps brut.

const (
	// SignalFenetre : une alerte par type et par fenêtre.
	SignalFenetre = 60 * time.Second
	// AlertesMax : alertes gardées par passage (anti-inondation du journal) ; au-delà, plus rien n'est écrit.
	AlertesMax = 256
)

// Types d'activation signalés.
const (
	SignalTache  = "tache_recue"   // le robot a reçu/exécuté une tâche (iothunt #TASK, Mozi ordre)
	SignalModule = "module_pousse" // le C2 a poussé un module (capté dans c2/modules/)
	SignalPair   = "pair_annonce"  // un nouveau C2/pair annoncé (DHT announce_peer, nouvelle destination)
)

type alerte struct {
	T       string `json:"t"`
	Passage string `json:"passage"`
	Type    string `json:"type"`
	Detail  string `json:"detail,omitempty"`
}

// signaler : écrit l'alerte et dépose la demande de notification, au débit borné (une par type et par fenêtre).
// detail est assaini (imprimable, borné) : jamais un jeton ni un corps.
func (p *Puits) signaler(id, typ, detail string) {
	if id == HorsPassage {
		return
	}
	e := p.etat(id)
	p.mu.Lock()
	if e.alertes == nil {
		e.alertes = map[string]time.Time{}
	}
	if t, vu := e.alertes[typ]; vu && time.Since(t) < SignalFenetre {
		p.mu.Unlock()
		return // débit borné : déjà signalé ce type dans la fenêtre
	}
	if e.nAlertes >= AlertesMax {
		p.mu.Unlock()
		return
	}
	e.alertes[typ] = time.Now()
	e.nAlertes++
	p.mu.Unlock()
	a := alerte{T: time.Now().UTC().Format(time.RFC3339Nano), Passage: id, Type: typ, Detail: assainir(detail)}
	p.ecrireAlerte(id, a)
	p.deposerDemandeGarde(a)
}

// ecrireAlerte : append dans passages/<id>/alertes.jsonl (0640), comme flux.jsonl.
func (p *Puits) ecrireAlerte(id string, a alerte) {
	b, err := json.Marshal(a)
	if err != nil {
		return
	}
	d := p.dossier(id)
	if os.MkdirAll(d, 0o750) != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(d, "alertes.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		p.journalPuits("puits : alertes.jsonl %s : %v", id, err)
		return
	}
	defer f.Close()
	f.Write(append(b, '\n'))
}

// deposerDemandeGarde : dépose <Run>/alertes-garde/<ts>-<type>.json (création exclusive) ; l'orchestrateur la relaie
// à secubox-garde (courriel/SMS), à l'audit et au Hall. Jamais d'envoi réseau depuis le puits confiné.
func (p *Puits) deposerDemandeGarde(a alerte) {
	d := filepath.Join(p.Run, "alertes-garde")
	if os.MkdirAll(d, 0o750) != nil {
		return
	}
	texte := fmt.Sprintf("SBX Vivarium : activation %q dans le passage %s", a.Type, a.Passage)
	b, err := json.Marshal(map[string]string{"passage": a.Passage, "type": a.Type, "detail": a.Detail,
		"texte": texte, "cle": "vivarium-" + a.Passage + "-" + a.Type, "t": a.T})
	if err != nil {
		return
	}
	nom := fmt.Sprintf("%d-%s.json", time.Now().UnixNano(), a.Type)
	f, err := os.OpenFile(filepath.Join(d, nom), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		p.journalPuits("puits : demande de notification garde %s : %v", a.Type, err)
		return
	}
	defer f.Close()
	f.Write(b)
}
