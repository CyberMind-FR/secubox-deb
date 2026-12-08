// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Regroupement des flux de commande (#4574, terrain du 08/12) : un bot Mozi vivant dépassait C2FichiersMax (200) en
// quelques minutes, et le rapport ne montrait plus que les 200 premiers flux. Chaque flux de l'acceptant est désormais
// COMPTÉ et rangé par (proto, port, signature du début de l'échange), sans plafond de comptage ; seuls les fichiers
// c2/ restent bornés. Le résultat est réécrit (atomiquement, au plus deux fois par seconde) dans
// passages/<id>/c2_groupes.json, lu par la synthèse Python.

const (
	FichierC2Groupes = "c2_groupes.json"
	FormatC2Groupes  = "secubox-sas-banc/c2-groupes/1"
	C2GroupesMax     = 200  // groupes distincts ; au-delà, signature « (autres) » par (proto, port)
	C2DestsMax       = 4096 // destinations distinctes suivies par groupe (le compte s'arrête là, signalé)
	C2Exemples       = 5
	SignatureMax     = 120
	SignatureOctets  = 64 // début d'échange gardé pour la signature, même au-delà de C2FichiersMax
	c2EcritureDelai  = 500 * time.Millisecond
)

// GroupeC2 : une ligne de c2_groupes.json.
type GroupeC2 struct {
	Proto        string   `json:"proto"`
	Port         int      `json:"port"`
	Signature    string   `json:"signature"`
	Flux         int64    `json:"flux"`
	Octets       int64    `json:"octets"`
	Destinations int      `json:"destinations"`
	DestsBornees bool     `json:"destinations_bornees,omitempty"`
	Exemples     []string `json:"exemples"`
	Premier      string   `json:"premier"`
	Dernier      string   `json:"dernier"`
	dests        map[string]struct{}
}

type groupesC2 struct {
	mu       sync.Mutex
	total    int64
	m        map[string]*GroupeC2
	derniere time.Time
	prevue   bool
}

var (
	reIPv4    = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?\b`)
	reVersion = regexp.MustCompile(` HTTP/\d(\.\d)?$`)
)

// SignatureC2 : première ligne imprimable de l'échange (« POST /ctrlt/DeviceUpgrade_1 »), sans version HTTP ni
// adresse IPv4 (remplacée par <ip>), 120 caractères au plus ; sinon « hex: » + 8 premiers octets ; « (vide) ».
func SignatureC2(debut []byte) string {
	if len(debut) == 0 {
		return "(vide)"
	}
	ligne := debut
	if i := strings.IndexByte(string(debut), '\n'); i >= 0 {
		ligne = debut[:i]
	}
	s := strings.TrimRight(string(ligne), "\r")
	imprimable := len(s) >= 3
	for i := 0; i < len(s) && imprimable; i++ {
		imprimable = s[i] >= 0x20 && s[i] <= 0x7e
	}
	if !imprimable {
		return "hex:" + hex.EncodeToString(debut[:min(8, len(debut))])
	}
	s = reVersion.ReplaceAllString(s, "")
	s = reIPv4.ReplaceAllString(s, "<ip>")
	s = strings.NewReplacer(`"`, "'", `\`, "/").Replace(s)
	if len(s) > SignatureMax {
		s = s[:SignatureMax]
	}
	return s
}

// noterC2 : compte un flux de l'acceptant dans son groupe, puis programme la réécriture de c2_groupes.json.
func (p *Puits) noterC2(id, proto, dest string, port int, octets int64, debut []byte) {
	if id == HorsPassage {
		return
	}
	e := p.etat(id)
	p.mu.Lock()
	if e.c2g == nil {
		e.c2g = &groupesC2{m: map[string]*GroupeC2{}}
	}
	g := e.c2g
	p.mu.Unlock()
	sig := SignatureC2(debut)
	maint := time.Now().UTC().Format(time.RFC3339Nano)
	g.mu.Lock()
	g.total++
	cle := proto + "|" + itoa(port) + "|" + sig
	gr := g.m[cle]
	if gr == nil && len(g.m) >= C2GroupesMax {
		sig = "(autres)"
		cle = proto + "|" + itoa(port) + "|" + sig
		gr = g.m[cle]
	}
	if gr == nil {
		gr = &GroupeC2{Proto: proto, Port: port, Signature: sig, Exemples: []string{}, Premier: maint,
			dests: map[string]struct{}{}}
		g.m[cle] = gr
	}
	gr.Flux++
	gr.Octets += octets
	gr.Dernier = maint
	d := assainir(dest)
	if _, vu := gr.dests[d]; !vu {
		if len(gr.dests) < C2DestsMax {
			gr.dests[d] = struct{}{}
			gr.Destinations = len(gr.dests)
			if len(gr.Exemples) < C2Exemples {
				gr.Exemples = append(gr.Exemples, d)
			}
		} else {
			gr.DestsBornees = true
		}
	}
	attendre := time.Until(g.derniere.Add(c2EcritureDelai))
	if g.prevue {
		g.mu.Unlock()
		return
	}
	g.prevue = true
	g.mu.Unlock()
	if attendre <= 0 {
		p.ecrireC2Groupes(id, g)
		return
	}
	time.AfterFunc(attendre, func() { p.ecrireC2Groupes(id, g) })
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// ecrireC2Groupes : instantané trié (flux décroissants) écrit par fichier temporaire O_EXCL puis renommage.
func (p *Puits) ecrireC2Groupes(id string, g *groupesC2) {
	g.mu.Lock()
	g.prevue = false
	g.derniere = time.Now()
	liste := make([]GroupeC2, 0, len(g.m))
	for _, gr := range g.m {
		c := *gr
		c.Exemples = append([]string{}, gr.Exemples...)
		liste = append(liste, c)
	}
	total := g.total
	g.mu.Unlock()
	sort.Slice(liste, func(i, j int) bool {
		if liste[i].Flux != liste[j].Flux {
			return liste[i].Flux > liste[j].Flux
		}
		if liste[i].Port != liste[j].Port {
			return liste[i].Port < liste[j].Port
		}
		return liste[i].Signature < liste[j].Signature
	})
	b, err := json.Marshal(map[string]any{"format": FormatC2Groupes, "total": total, "groupes": liste})
	if err != nil {
		return
	}
	d := p.dossier(id)
	if os.MkdirAll(d, 0o750) != nil {
		return
	}
	tmp := filepath.Join(d, ".tmp-c2-groupes-"+itoa(os.Getpid())+"-"+itoa(int(time.Now().UnixNano()%1e9)))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return
	}
	_, err = f.Write(append(b, '\n'))
	if f.Close() != nil || err != nil || os.Rename(tmp, filepath.Join(d, FichierC2Groupes)) != nil {
		os.Remove(tmp)
	}
}
