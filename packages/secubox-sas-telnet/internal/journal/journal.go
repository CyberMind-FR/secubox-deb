// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package journal écrit la capture d'une session en JSONL (#4396).
//
// TOUT CE QUI VIENT DU ROBOT EST HOSTILE. Chaque chaîne passe par Assainir : UTF-8 invalide et caractères de
// contrôle encodés en \xNN, longueur bornée. Le fichier lui-même est plafonné : au-delà, un seul événement
// « tronque », puis plus rien.
package journal

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// IoC : un indicateur relevé dans une commande (jamais suivi).
type IoC struct {
	Genre  string `json:"genre"` // url, hote, fichier
	Valeur string `json:"valeur"`
	Outil  string `json:"outil,omitempty"`
	Port   int    `json:"port,omitempty"`
}

// Evenement : une ligne du JSONL.
type Evenement struct {
	T           string `json:"t"`
	Session     string `json:"session"`
	Type        string `json:"type"` // debut, login, commande, fin, tronque
	Src         string `json:"src,omitempty"`
	SrcPort     int    `json:"src_port,omitempty"`
	Sonde       bool   `json:"sonde,omitempty"`
	Utilisateur string `json:"utilisateur,omitempty"`
	MotDePasse  string `json:"mot_de_passe,omitempty"`
	Accepte     bool   `json:"accepte,omitempty"`
	Commande    string `json:"commande,omitempty"`
	Reponse     string `json:"reponse,omitempty"`
	IoC         []IoC  `json:"ioc,omitempty"`
	Motif       string `json:"motif,omitempty"`
	Decor       string `json:"decor,omitempty"`
	// Evid : identifiant d'évidence commun (#4463), posé à la première sortie tentée puis sur chaque événement.
	Evid string `json:"evid,omitempty"`
	// SSH (#4509) : protocole (absent = telnet), version du client, méthode d'authentification, empreinte de clé.
	Protocole string `json:"protocole,omitempty"`
	Client    string `json:"client,omitempty"`
	Methode   string `json:"methode,omitempty"`
	Cle       string `json:"cle,omitempty"`
}

// NouvelEvid : EVID-AAAAMMJJ-<12 hex> (EVID-TEST-… pour une source non publique ou un essai).
func NouvelEvid(t time.Time, test bool) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	p := "EVID-"
	if test {
		p = "EVID-TEST-"
	}
	return p + t.UTC().Format("20060102") + "-" + hex.EncodeToString(b)
}

// Assainir borne et encode une chaîne venue du robot.
func Assainir(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if b.Len() >= max {
			b.WriteString("…")
			break
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r < 0x20 && r != '\n' && r != '\t' || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}

// Journal écrit les événements d'une session, plafonné à Max octets.
type Journal struct {
	mu      sync.Mutex
	w       io.Writer
	Max     int
	ecrits  int
	tronque bool
	Session string
	Maint   func() time.Time
	// Test : source non publique ; l'EVID est alors EVID-TEST-… (#4463).
	Test bool
	Evid string
}

// Nouveau crée un journal.
func Nouveau(w io.Writer, session string, max int) *Journal {
	return &Journal{w: w, Max: max, Session: session, Maint: time.Now}
}

// Ecrire ajoute un événement (assaini) ; silencieux au-delà du plafond.
func (j *Journal) Ecrire(e Evenement) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.tronque {
		return
	}
	maint := j.Maint()
	e.T = maint.UTC().Format(time.RFC3339Nano)
	if j.Evid == "" && len(e.IoC) > 0 {
		j.Evid = NouvelEvid(maint, j.Test)
	}
	e.Evid = j.Evid
	e.Session = j.Session
	e.Utilisateur = Assainir(e.Utilisateur, 128)
	e.MotDePasse = Assainir(e.MotDePasse, 128)
	e.Commande = Assainir(e.Commande, 4096)
	e.Reponse = Assainir(e.Reponse, 2048)
	e.Motif = Assainir(e.Motif, 128)
	e.Protocole = Assainir(e.Protocole, 16)
	e.Client = Assainir(e.Client, 256)
	e.Methode = Assainir(e.Methode, 32)
	e.Cle = Assainir(e.Cle, 128)
	for i := range e.IoC {
		e.IoC[i].Valeur = Assainir(e.IoC[i].Valeur, 512)
		e.IoC[i].Outil = Assainir(e.IoC[i].Outil, 32)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')
	if j.ecrits+len(b) > j.Max {
		j.tronque = true
		t, _ := json.Marshal(Evenement{T: e.T, Session: j.Session, Type: "tronque"})
		_, _ = j.w.Write(append(t, '\n'))
		return
	}
	n, _ := j.w.Write(b)
	j.ecrits += n
}
