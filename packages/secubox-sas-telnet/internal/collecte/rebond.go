// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

// Collecte par rebond (#4574) : un script collecté (chargeur « loader.sh ») nomme les robots qu'il télécharge. Le
// 07/12 sur gk2, le chargeur a été collecté mais pas ses robots, et le serveur était mort le lendemain. On lit donc
// le TEXTE du script, sans jamais l'exécuter ni l'interpréter, pour en tirer les cibles de second niveau ; elles
// passent ensuite par les MÊMES gardes que les cibles notées en session (Analyser, Resoudre, contrôle au connect).

import (
	"context"
	"regexp"
	"strings"
	"time"
)

const (
	// RebondsMax : cibles au plus tirées d'un script.
	RebondsMax = 32
	// RebondDelai : délai global de toutes les collectes d'un même parent (séquentielles).
	RebondDelai = 2 * time.Minute
	// ProfondeurMax : 1. Un script trouvé au second niveau est rangé, jamais suivi à son tour.
	ProfondeurMax = 1
	// longueurURL : au-delà, la cible est ignorée (Analyser refuse aussi au-delà de 512).
	longueurURL = 512
	// valeursMax : valeurs littérales retenues par variable.
	valeursMax = 64
)

var (
	// URL littérale ou gabarit ($VAR, ${VAR}) ; s'arrête aux guillemets, espaces et opérateurs du shell.
	reURL = regexp.MustCompile(`(?i)\b(?:https?|tftp|ftp)://[^\s"'<>;|&()` + "`" + `\\]+`)
	// VAR=valeur littérale (sans substitution) : VAR=x, VAR="x", VAR='x'.
	reAffect = regexp.MustCompile(`(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"$` + "`" + `\\]*)"|'([^']*)'|([^\s;&|()$` + "`" + `"'<>\\]+))`)
	// [ "$VAR" = "a" ] && VAR="b" : la valeur a est remplacée par b (réécriture conditionnelle).
	reReecrit = regexp.MustCompile(`\[\s+"?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?"?\s+==?\s+"?([^"\s\]]+)"?\s+\]\s*&&\s*([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"$` + "`" + `\\]*)"|'([^']*)'|([^\s;&|()$` + "`" + `"'<>\\]+))`)
	// for VAR in a b c ; do
	rePour = regexp.MustCompile(`\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^;\n]+?)\s*(?:;|\n)\s*do\b`)
	// $VAR ou ${VAR}
	reVar = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	// séparateurs de commandes simples
	reCommande = regexp.MustCompile(`\|\||&&|[;\n|&]`)
)

// valeurs : variable → valeurs littérales dans l'ordre d'apparition, sans doublon.
type valeurs map[string][]string

func (v valeurs) ajouter(nom, val string) {
	if val == "" || strings.ContainsAny(val, "$`") || len(v[nom]) >= valeursMax {
		return
	}
	for _, x := range v[nom] {
		if x == val {
			return
		}
	}
	v[nom] = append(v[nom], val)
}

func (v valeurs) retirer(nom, val string) {
	l := v[nom][:0]
	for _, x := range v[nom] {
		if x != val {
			l = append(l, x)
		}
	}
	v[nom] = l
}

func premier(g ...string) string {
	for _, s := range g {
		if s != "" {
			return s
		}
	}
	return ""
}

// variables : affectations littérales, boucles for, puis réécritures conditionnelles appliquées (la valeur
// intermédiaire « armv7-a » réécrite en « bot.armv7-a » ne reste pas une cible).
func variables(texte string) valeurs {
	v := valeurs{}
	for _, m := range reAffect.FindAllStringSubmatch(texte, -1) {
		v.ajouter(m[1], premier(m[2], m[3], m[4]))
	}
	for _, m := range rePour.FindAllStringSubmatch(texte, -1) {
		for _, x := range strings.Fields(m[2]) {
			v.ajouter(m[1], strings.Trim(x, `"'`))
		}
	}
	for _, m := range reReecrit.FindAllStringSubmatch(texte, -1) {
		if m[1] != m[3] {
			continue
		}
		v.retirer(m[1], m[2])
		v.ajouter(m[1], premier(m[4], m[5], m[6]))
	}
	return v
}

// mots : mots d'une commande simple, guillemets retirés, redirections ignorées.
func mots(cmd string) []string {
	var out []string
	for _, m := range strings.Fields(cmd) {
		if strings.ContainsAny(m, "<>") {
			continue
		}
		out = append(out, strings.Trim(m, `"'`))
	}
	return out
}

// outil : nom de la commande (chemin retiré), « busybox X » rendu comme X ; rend aussi les arguments.
func outil(m []string) (string, []string) {
	if len(m) == 0 {
		return "", nil
	}
	nom := m[0][strings.LastIndex(m[0], "/")+1:]
	if nom == "busybox" && len(m) > 1 {
		return m[1], m[2:]
	}
	return nom, m[1:]
}

// gabaritTFTP : tftp HOTE -c get F | tftp -r F -g HOTE | busybox tftp -g -l L -r F HOTE [PORT].
func gabaritTFTP(args []string) string {
	var hote, port, distant string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-r" && i+1 < len(args):
			i++
			distant = args[i]
		case (a == "-l" || a == "-b" || a == "-m") && i+1 < len(args):
			i++
		case a == "-c" && i+2 < len(args) && args[i+1] == "get":
			distant = args[i+2]
			i += 2
		case strings.HasPrefix(a, "-"):
		case hote == "":
			hote = a
		case port == "":
			port = a
		}
	}
	if hote == "" || distant == "" {
		return ""
	}
	if port != "" && port != "69" {
		hote += ":" + port
	}
	return "tftp://" + hote + "/" + strings.TrimPrefix(distant, "/")
}

// gabaritFTP : ftpget [-v] [-c] [-u U] [-p P] [-P PORT] HOTE [LOCAL] DISTANT. Les identifiants ne sont jamais
// repris : le collecteur ne se présente qu'en anonyme.
func gabaritFTP(args []string) string {
	var pos []string
	port := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-u" || a == "-p") && i+1 < len(args):
			i++
		case a == "-P" && i+1 < len(args):
			i++
			port = args[i]
		case strings.HasPrefix(a, "-"):
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) < 2 {
		return ""
	}
	hote, distant := pos[0], pos[len(pos)-1]
	if len(pos) > 3 {
		distant = pos[2]
	}
	if port != "" && port != "21" {
		hote += ":" + port
	}
	return "ftp://" + hote + "/" + strings.TrimPrefix(distant, "/")
}

// developper : remplace chaque $VAR par chacune de ses valeurs (produit borné) ; une variable sans valeur
// littérale connue écarte le gabarit.
func developper(gabarit string, v valeurs, borne int) []string {
	loc := reVar.FindStringSubmatchIndex(gabarit)
	if loc == nil {
		return []string{gabarit}
	}
	var nom string
	if loc[2] >= 0 {
		nom = gabarit[loc[2]:loc[3]]
	} else {
		nom = gabarit[loc[4]:loc[5]]
	}
	var out []string
	for _, val := range v[nom] {
		for _, s := range developper(gabarit[:loc[0]]+val+gabarit[loc[1]:], v, borne-len(out)) {
			if len(out) >= borne {
				return out
			}
			out = append(out, s)
		}
	}
	return out
}

// ExtraireRebonds : cibles de second niveau lues dans le TEXTE d'un script (jamais exécuté). URL littérales http,
// https, ftp, tftp ; gabarits $VAR développés par les valeurs littérales du script ; commandes tftp et ftpget
// réécrites en URL. Hôte nom ou adresse ; aucune garde ici (Analyser et Recolter les appliquent ensuite). Au plus
// RebondsMax cibles, chacune de longueurURL octets au plus, sans doublon, dans l'ordre d'apparition.
func ExtraireRebonds(script []byte) []string {
	texte := string(script)
	if len(texte) > TailleMax {
		return nil
	}
	v := variables(texte)
	var gabarits []string
	gabarits = append(gabarits, reURL.FindAllString(texte, -1)...)
	for _, cmd := range reCommande.Split(texte, -1) {
		nom, args := outil(mots(cmd))
		switch nom {
		case "tftp":
			gabarits = append(gabarits, gabaritTFTP(args))
		case "ftpget":
			gabarits = append(gabarits, gabaritFTP(args))
		}
	}
	vu := map[string]bool{}
	var out []string
	for _, g := range gabarits {
		if g == "" || vu[g] {
			continue
		}
		vu[g] = true
		for _, u := range developper(g, v, RebondsMax) {
			if len(out) >= RebondsMax {
				return out
			}
			if u == "" || vu["="+u] || len(u) > longueurURL || strings.ContainsAny(u, "$`{} \t\r\n") {
				continue
			}
			vu["="+u] = true
			out = append(out, u)
		}
	}
	return out
}

// Tentative : une cible de rebond et son issue (Err = refus d'Analyser ou échec de Recolter).
type Tentative struct {
	URL    string
	Cible  Cible
	Res    Resultat
	Err    error
	Refuse bool // refusée par la garde, aucune connexion tentée
}

// Recolteur : Recolter, remplacé par les tests.
type Recolteur func(context.Context, Cible) (Resultat, error)

// Rebondir : si parent est un script et que sa profondeur est inférieure à ProfondeurMax, collecte ses cibles UNE
// PAR UNE (jamais en parallèle), dans un délai global de RebondDelai, et rend chaque tentative à rendre. garder
// (facultatif) écarte une URL déjà tentée récemment. profondeur : 0 pour une charge notée en session ; un enfant
// rendu ici est à profondeur+1 et ne doit être repassé qu'avec cette profondeur (il n'est alors pas suivi).
func Rebondir(ctx context.Context, parent []byte, profondeur int, rec Recolteur, garder func(string) bool, rendre func(Tentative)) int {
	if profondeur >= ProfondeurMax || TypeDe(parent) != "script" {
		return 0
	}
	ctx, fin := context.WithTimeout(ctx, RebondDelai)
	defer fin()
	n := 0
	for _, u := range ExtraireRebonds(parent) {
		if ctx.Err() != nil {
			break
		}
		if garder != nil && !garder(u) {
			continue
		}
		t := Tentative{URL: u}
		t.Cible, t.Err = Analyser(u)
		if t.Err != nil {
			t.Refuse = true
		} else {
			t.Cible.Agent = "wget"
			t.Res, t.Err = rec(ctx, t.Cible)
		}
		n++
		rendre(t)
	}
	return n
}

// ArchDe : architecture lue dans l'en-tête ELF (« mips », « arm », …), vide sinon.
func ArchDe(b []byte) string {
	if t := TypeDe(b); strings.HasPrefix(t, "elf-") {
		return t[4:]
	}
	return ""
}
