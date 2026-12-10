// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package finban : ban de fin de session du sas telnet (#4643, option a du propriétaire).
//
// Observation : une session TERMINÉE, dont la source a été vue par le noyau dans la redirection, bannit la source
// 7 jours par le chemin du WAF (`wafctl ban <ip> 7d --exiger-protegees`, gardes de waf-blocs). Banzaï : aucun ban,
// une ligne `sas_ban_omis`. Le côté hôte (sans privilège) ne fait que DEMANDER (plan) ; le ban est posé par root
// (sbx-sas-bannir-fin), qui revalide tout. Ce paquet porte ce qui se teste sans système : exclusions, plan sans
// doublon, lignes d'audit.
package finban

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"time"
)

// Duree : durée du ban de fin de session (décision du propriétaire, #4643).
const Duree = "7d"

// PlanMax : entrées au plus dans le plan (un afflux ne gonfle ni le fichier ni l'unité root).
const PlanMax = 200

// Garde : une entrée du plan reste au plus ce temps (l'unité root l'aura vue bien avant).
const Garde = 24 * time.Hour

// Plages jamais bannies, en plus des gardes de waf-blocs (box, pairs, plages protégées dont le routeur amont) :
// le LAN, le maillage, le partage d'adresses des opérateurs, le loopback, les adresses locales et de documentation.
var exclues = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),     // LAN, LXC, maillage WireGuard (10.10.0.0/24)
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // lien local
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), // LAN (Freebox côté LAN)
	netip.MustParsePrefix("224.0.0.0/3"),    // multidiffusion et réservé
}

// Bannissable : adresse IPv4 publique hors des plages exclues. Ne remplace pas les gardes root (box, pairs, plages
// protégées) : c'est un premier filtre, refait par sbx-sas-bannir-fin avant `waf-blocs verifier --exiger`.
func Bannissable(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() {
		return false
	}
	for _, p := range exclues {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Entree : une source à bannir et les sessions qui la motivent (une seule ligne d'audit pour toutes).
type Entree struct {
	Source   string   `json:"source"`
	Sessions []string `json:"sessions"`
	T        string   `json:"t"`
}

var motifSession = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,80}$`)

// SessionValide : identifiant de session tel que le sas l'écrit (jamais recopié tel quel s'il ne s'y conforme pas).
func SessionValide(s string) bool { return motifSession.MatchString(s) }

// Ajouter : ajoute la session au plan, une entrée par source (pas de second ban pour la même source).
// Rend false si rien n'a changé (source non bannissable, session invalide ou déjà présente).
func Ajouter(plan []Entree, source netip.Addr, session string, t time.Time) ([]Entree, bool) {
	if !Bannissable(source) || !SessionValide(session) {
		return plan, false
	}
	s := source.Unmap().String()
	for i := range plan {
		if plan[i].Source != s {
			continue
		}
		for _, x := range plan[i].Sessions {
			if x == session {
				return plan, false
			}
		}
		if len(plan[i].Sessions) < 20 {
			plan[i].Sessions = append(plan[i].Sessions, session)
		}
		return plan, true
	}
	if len(plan) >= PlanMax {
		return plan, false
	}
	return append(plan, Entree{Source: s, Sessions: []string{session}, T: t.UTC().Format(time.RFC3339)}), true
}

// Elaguer : retire les entrées plus vieilles que Garde, invalides ou en double (plan relu d'un fichier).
func Elaguer(plan []Entree, maintenant time.Time) []Entree {
	var out []Entree
	vu := map[string]bool{}
	for _, e := range plan {
		a, err := netip.ParseAddr(e.Source)
		t, errT := time.Parse(time.RFC3339, e.T)
		if err != nil || errT != nil || !Bannissable(a) || vu[e.Source] || maintenant.Sub(t) > Garde {
			continue
		}
		var ss []string
		for _, s := range e.Sessions {
			if SessionValide(s) && len(ss) < 20 {
				ss = append(ss, s)
			}
		}
		if len(ss) == 0 {
			continue
		}
		vu[e.Source] = true
		out = append(out, Entree{Source: e.Source, Sessions: ss, T: e.T})
		if len(out) >= PlanMax {
			break
		}
	}
	return out
}

// Fait : sessions déjà traitées par root (bannie, refusée, déjà bannie) avec leur instant, pour ne jamais écrire
// deux lignes d'audit pour la même session.
type Fait map[string]string

// Nouvelles : sessions de l'entrée pas encore traitées.
func (f Fait) Nouvelles(e Entree) []string {
	var out []string
	for _, s := range e.Sessions {
		if _, ok := f[s]; !ok {
			out = append(out, s)
		}
	}
	return out
}

// Marquer : note les sessions, puis borne la mémoire (8 jours, 5000 sessions au plus).
func (f Fait) Marquer(sessions []string, t time.Time) {
	for _, s := range sessions {
		f[s] = t.UTC().Format(time.RFC3339)
	}
	limite := t.Add(-8 * 24 * time.Hour)
	for s, v := range f {
		if x, err := time.Parse(time.RFC3339, v); err != nil || x.Before(limite) {
			delete(f, s)
		}
	}
	if len(f) > 5000 {
		cles := make([]string, 0, len(f))
		for s := range f {
			cles = append(cles, s)
		}
		sort.Slice(cles, func(i, j int) bool { return f[cles[i]] < f[cles[j]] })
		for _, s := range cles[:len(f)-5000] {
			delete(f, s)
		}
	}
}

// Ligne : une ligne JSON de /var/log/secubox/audit.log (journal root, jamais servi en lecture).
// evenement : sas_ban (resultat applique | deja_banni | refuse | echec) ou sas_ban_omis (raison banzai).
func Ligne(t time.Time, evenement, source string, sessions []string, resultat, detail string) []byte {
	l := map[string]any{
		"ts":        t.UTC().Format(time.RFC3339),
		"module":    "sas-telnet",
		"evenement": evenement,
		"source":    source,
		"sessions":  sessions,
		"resultat":  resultat,
	}
	if evenement == "sas_ban" {
		l["ensemble"] = "inet secubox waf_ban"
		l["duree"] = Duree
	}
	if detail != "" {
		if len(detail) > 200 {
			detail = detail[:200]
		}
		l["detail"] = detail
	}
	b, _ := json.Marshal(l)
	return append(b, '\n')
}

// NomPlan : plan écrit par sbx-sas-hote dans son dossier (/var/lib/secubox-sas-telnet/hote).
const NomPlan = "bans-fin.json"
