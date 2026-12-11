// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// SBX C2 Catcher, adaptateur iothunt (#4661, V1). Le robot iothunt (install.sh/agent.sh) interroge son poste de
// commande par /agent/checkin, /agent/poll et /agent/result. Hors session, le puits répondait 404 ; l'adaptateur
// rend une réponse INERTE compatible (checkin « OK 60 », poll vide, result vide) pour garder le robot vivant et
// observer ce qu'il demande. Invariants : aucune sortie réseau (ni composer ni relais), jamais de « #TASK » ni d'autre
// commande renvoyée, tout ce qui est reçu est borné et journalisé, jeton jamais écrit en clair.

// IothuntCorpsMax : octets du corps d'un /agent/result gardés dans le passage (le reste est lu et compté, jeté).
const IothuntCorpsMax = 64 << 10

var (
	reIothuntAgent = regexp.MustCompile(`^[0-9a-f]{1,64}$`)
	reIothuntMot   = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	iothuntVerbes  = map[string]string{"/agent/checkin": "checkin", "/agent/poll": "poll", "/agent/result": "result"}
)

// adaptateursActifs : actifs par défaut ; « adaptateurs = false » dans le réglage du passage (c2.json) les coupe.
func (p *Puits) adaptateursActifs() bool {
	r := p.reglageC2()
	return r.Adaptateurs == nil || *r.Adaptateurs
}

// iothuntChamps : champs extraits de la requête, chacun validé ; un champ invalide est omis, jamais tronqué.
func iothuntChamps(r *http.Request, verbe string) (Ligne, bool) {
	q := r.URL.Query()
	agent := strings.ToLower(q.Get("agent_id"))
	if !reIothuntAgent.MatchString(agent) {
		return Ligne{}, false
	}
	l := Ligne{Verdict: "emule", Raison: "c2_iothunt_" + verbe, Agent: agent}
	if v := q.Get("arch"); reIothuntMot.MatchString(v) {
		l.Arch = v
	}
	if v := q.Get("ver"); reIothuntMot.MatchString(v) {
		l.Ver = v
	}
	if v := q.Get("task"); reIothuntMot.MatchString(v) {
		l.Task = v
	}
	if v, err := strconv.Atoi(q.Get("rc")); err == nil && v >= -1 && v <= 255 {
		l.Rc = &v
	}
	if tok := q.Get("token"); tok != "" {
		s := sha256.Sum256([]byte(tok))
		l.Jeton = hex.EncodeToString(s[:6])
	}
	return l, true
}

// emulerIothunt : vrai si la requête a été reconnue et servie par l'adaptateur (réponse déjà écrite).
// Appelé seulement pour une requête que la session n'autorise pas (jamais à la place d'un relais nommé).
func (p *Puits) emulerIothunt(w http.ResponseWriter, r *http.Request, id, schema, dest string, port int) bool {
	verbe, ok := iothuntVerbes[r.URL.Path]
	if !ok || id == HorsPassage {
		return false
	}
	l, ok := iothuntChamps(r, verbe)
	if !ok || !p.adaptateursActifs() {
		return false
	}
	// Jamais la requête dans la destination : elle porte le jeton en clair.
	dest, _, _ = strings.Cut(dest, "?")
	l.Proto, l.Dest, l.Port = schema, dest, port
	if r.Body != nil && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		f, nom := p.enregistrerC2(id, dest, port)
		var garde io.Writer = io.Discard
		if f != nil {
			defer f.Close()
			garde = &borneEcriture{w: f, n: IothuntCorpsMax}
		}
		n, _ := io.Copy(garde, io.LimitReader(r.Body, 1<<20))
		l.Octets = n
		if f != nil && n > 0 {
			l.Fichier = nom
		} else if f != nil {
			os.Remove(f.Name())
		}
	}
	// Ligne écrite AVANT la réponse : le robot ne peut pas enchaîner plus vite que le journal.
	p.JournaliserLigne(id, l)
	// Signalement (#4663) : un identifiant de tâche rapporté = le robot a reçu/exécuté une tâche (activation).
	if l.Task != "" {
		p.signaler(id, SignalTache, l.Task)
	}
	w.Header().Set("Content-Type", "text/plain")
	if verbe == "checkin" {
		io.WriteString(w, "OK 60\n")
	}
	return true
}
