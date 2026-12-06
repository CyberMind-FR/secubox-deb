// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package web

// Traduction des pages du BBS côté SERVEUR (bêta 3, #4413, épopée #4332).
//
// Pourquoi côté serveur : bbs.<domaine> est public, sans /shared/, et sa CSP n'admet que des scripts de même
// origine. Plutôt qu'ajouter un script, chaque gabarit est compilé UNE FOIS PAR LANGUE avec une fonction `tr`
// liée à cette langue ; html/template échappe le texte traduit comme n'importe quelle donnée.
//
//   {{tr "cle" "Texte français"}}                      texte
//   {{tr "cle" "{n} messages" "n" .Compte}}            variables {nom}, paires nom/valeur
//
// Langue : en-tête Accept-Language (le navigateur), repli fr-FR. Le cookie `sbx_lang` n'existe pas (la page
// d'administration garde la langue en localStorage) : rien d'autre n'est lu. La réponse porte
// `Vary: Accept-Language` et `Content-Language`.
// Repli des textes : en-GB → en-US → français ; de-DE, es-ES, it-IT → français. Le français est la source,
// écrit dans le gabarit : il n'y a pas de catalogue fr-FR. Jamais traduits : routes, clés, identifiants.

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed i18n/*.json
var catalogues embed.FS

const langueSource = "fr-FR"

var languesBBS = []string{"fr-FR", "en-US", "en-GB", "de-DE", "es-ES", "it-IT"}

var reVar = regexp.MustCompile(`\{(\w+)\}`)

// catalogue rend la table d'une langue, repli compris (en-GB complète en-US). Absent ou illisible : vide.
func catalogue(l string) map[string]string {
	lire := func(x string) map[string]string {
		m := map[string]string{}
		if b, err := catalogues.ReadFile("i18n/" + x + ".json"); err == nil {
			if err := json.Unmarshal(b, &m); err != nil {
				log.Printf("i18n : catalogue %s illisible, repli français : %v", x, err) // jamais silencieux (#4430)
			}
		}
		return m
	}
	if l == langueSource {
		return map[string]string{}
	}
	d := map[string]string{}
	if l == "en-GB" {
		for k, v := range lire("en-US") {
			d[k] = v
		}
	}
	for k, v := range lire(l) {
		d[k] = v
	}
	return d
}

// traduire rend le texte de `cle` dans la table (sinon le français), variables remplies.
func traduire(cat map[string]string, cle, fr string, kv ...any) string {
	t, ok := cat[cle]
	if !ok || t == "" {
		t = fr
	}
	if len(kv) == 0 {
		return t
	}
	vars := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		vars[fmt.Sprint(kv[i])] = fmt.Sprint(kv[i+1])
	}
	return reVar.ReplaceAllStringFunc(t, func(m string) string {
		if v, ok := vars[m[1:len(m)-1]]; ok {
			return v
		}
		return m
	})
}

// fonctionsLangue copie les fonctions communes et y ajoute `tr` et `langue`, liées à `l`.
func fonctionsLangue(base template.FuncMap, l string) template.FuncMap {
	fn := template.FuncMap{}
	for k, v := range base {
		fn[k] = v
	}
	cat := catalogue(l)
	fn["tr"] = func(cle, fr string, kv ...any) string { return traduire(cat, cle, fr, kv...) }
	fn["langue"] = func() string { return l[:2] }
	// textesJS : les seuls textes des scripts statiques (clés js.*), en JSON ; html/template l'échappe dans l'attribut.
	js := map[string]string{}
	for k, v := range cat {
		if strings.HasPrefix(k, "js.") {
			js[k] = v
		}
	}
	b, _ := json.Marshal(js)
	fn["textesJS"] = func() string { return string(b) }
	return fn
}

// normaliserLangue ramène une étiquette du navigateur à l'une des six langues, sinon "".
func normaliserLangue(x string) string {
	x = strings.TrimSpace(strings.ReplaceAll(x, "_", "-"))
	if x == "" {
		return ""
	}
	for _, l := range languesBBS {
		if strings.EqualFold(l, x) {
			return l
		}
	}
	if len(x) < 2 {
		return ""
	}
	base := strings.ToLower(x[:2])
	if base == "en" {
		return "en-US"
	}
	for _, l := range languesBBS {
		if l[:2] == base {
			return l
		}
	}
	return ""
}

// langueRequete lit Accept-Language (poids q compris) ; repli fr-FR.
func langueRequete(r *http.Request) string {
	type cand struct {
		l string
		q float64
		i int
	}
	var cs []cand
	for i, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		champs := strings.Split(part, ";")
		q := 1.0
		for _, p := range champs[1:] {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(p, "q=") {
				if v, err := strconv.ParseFloat(p[2:], 64); err == nil {
					q = v
				}
			}
		}
		if l := normaliserLangue(champs[0]); l != "" && q > 0 {
			cs = append(cs, cand{l, q, i})
		}
	}
	sort.SliceStable(cs, func(a, b int) bool { return cs[a].q > cs[b].q })
	if len(cs) > 0 {
		return cs[0].l
	}
	return langueSource
}

// gabarit choisit le jeu de la langue de la requête et annonce la négociation dans la réponse.
func (s *Server) gabarit(w http.ResponseWriter, r *http.Request, nom string) (*template.Template, bool) {
	l := langueRequete(r)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Set("Content-Language", l)
	if jeu, ok := s.tplL[l]; ok {
		if t, ok := jeu[nom]; ok {
			return t, true
		}
	}
	t, ok := s.tpl[nom]
	return t, ok
}

// Textes FIXES posés par le code Go dans la page (titres, intros, messages ?err=/?msg=) : table FERMÉE, texte
// français exact → clé. Un texte inconnu (titre d'un fil, message d'une erreur technique) passe tel quel :
// rien de ce qui vient d'un membre ou de l'URL n'est jamais réécrit autrement que par cette table.
var textesFixes = map[string]string{
	"Co-écrire un article": "bbs.go.co-ecrire-un-article",
	"Un titre et une première contribution sont nécessaires.": "bbs.go.un-titre-et-une-premiere",
	"Messages": "bbs.go.messages",
	"Entre membres. Jamais repris dans un export.": "bbs.go.entre-membres-jamais-repris-dans",
	"Aucun message.": "bbs.go.aucun-message",
	"Annuaire":       "bbs.go.annuaire",
	"Chercher un membre, et le garder sous la main.":                     "bbs.go.chercher-un-membre-et-le",
	"L'instance fédérée de la board. Même communauté, autre porte.":      "bbs.go.l-instance-federee-de-la",
	"Aucune instance déclarée. Le sysop la renseigne depuis la console.": "bbs.go.aucune-instance-declaree-le-sysop",
	"Le lien d'invitation est réservé aux membres connectés.":            "bbs.go.le-lien-d-invitation-est",
	"Aucune invitation ouverte pour l'instant.":                          "bbs.go.aucune-invitation-ouverte-pour-l",
	"Lecteur":                               "bbs.go.lecteur",
	"Médiathèque":                           "bbs.go.mediatheque",
	"Éditer un message":                     "bbs.go.editer-un-message",
	"Connexion":                             "bbs.go.connexion",
	"Pseudonyme ou mot de passe incorrect.": "bbs.go.pseudonyme-ou-mot-de-passe",
	"Session impossible.":                   "bbs.go.session-impossible",
	"Invitation":                            "bbs.go.invitation",
	"Mot de passe vide.":                    "bbs.go.mot-de-passe-vide",
	"Invitation invalide, expirée ou déjà utilisée.": "bbs.go.invitation-invalide-expiree-ou-deja",
	"Enregistrement du mot de passe impossible.":     "bbs.go.enregistrement-du-mot-de-passe",
	"Média": "bbs.go.media",
	"Ce qu'on écoute et regarde, au même endroit que ce qu'on en dit.":                                              "bbs.go.ce-qu-on-ecoute-et",
	"Aucune passerelle média raccordée pour l'instant.":                                                             "bbs.go.aucune-passerelle-media-raccordee-pour",
	"Le média n'est pas recopié : le module lit le flux du podcaster et le catalogue PeerTube là où ils sont déjà.": "bbs.go.le-media-n-est-pas",
	"Bibliothèque": "bbs.go.bibliotheque",
	"Les fichiers vivent à côté des messages ; le même rsync emporte les deux.": "bbs.go.les-fichiers-vivent-a-cote",
	"Aucun fichier déposé.":                                  "bbs.go.aucun-fichier-depose",
	"Aucun fichier public. Les membres en voient davantage.": "bbs.go.aucun-fichier-public-les-membres",
	"Billets": "bbs.go.billets",
	"Le BBS est l'atelier, billets la vitrine.":        "bbs.go.le-bbs-est-l-atelier",
	"Aucun billet publié pour l'instant.":              "bbs.go.aucun-billet-publie-pour-l",
	"Ouvrir un fil":                                    "bbs.go.ouvrir-un-fil",
	"Déposer une source":                               "bbs.go.deposer-une-source",
	"Un titre et un premier message sont nécessaires.": "bbs.go.un-titre-et-un-premier",
	"Salon inconnu.":                                   "bbs.go.salon-inconnu",
	"Console sysop":                                    "bbs.go.console-sysop",
	"Mon compte":                                       "bbs.go.mon-compte",
	"aucune image reçue":                               "bbs.go.aucune-image-recue",
	"autres sessions fermees":                          "bbs.go.autres-sessions-fermees",
	"avatar posé":                                      "bbs.go.avatar-pose",
	"avatar retiré":                                    "bbs.go.avatar-retire",
	"envoi illisible":                                  "bbs.go.envoi-illisible",
	"interlocuteur inconnu":                            "bbs.go.interlocuteur-inconnu",
	"membre inconnu":                                   "bbs.go.membre-inconnu",
	"modération appliquée":                             "bbs.go.moderation-appliquee",
	"nom : 1 à 40 caractères imprimables":              "bbs.go.nom-1-a-40-caracteres",
	"reglages enregistres":                             "bbs.go.reglages-enregistres",
	"salon rejoint":                                    "bbs.go.salon-rejoint",
	"un avatar doit être une image":                    "bbs.go.un-avatar-doit-etre-une",
	"vous avez rejoint ce salon":                       "bbs.go.vous-avez-rejoint-ce-salon",
}

// Préfixes fixes suivis d'une partie variable (« Messages · Alice », « Création impossible : … »).
var prefixesFixes = []struct{ fr, cle string }{
	{"Messages · ", "bbs.go.pre.messages"},
	{"Création impossible : ", "bbs.go.pre.creation-impossible"},
	{"Enregistrement impossible : ", "bbs.go.pre.enregistrement-impossible"},
	{"Publication refusée par billets : ", "bbs.go.pre.publication-refusee-par-billets"},
	{"La première contribution n'a pas pu être enregistrée : ", "bbs.go.pre.la-premiere-contribution-n-a"},
	{"invitation impossible : ", "bbs.go.pre.invitation-impossible"},
	{"message non envoye : ", "bbs.go.pre.message-non-envoye"},
	{"nom affiché : ", "bbs.go.pre.nom-affiche"},
	{"fichier déposé : ", "bbs.go.pre.fichier-depose"},
}

func traduireFixe(cat map[string]string, s string) string {
	if s == "" || len(cat) == 0 {
		return s
	}
	if k, ok := textesFixes[s]; ok {
		return traduire(cat, k, s)
	}
	for _, p := range prefixesFixes {
		if strings.HasPrefix(s, p.fr) {
			return traduire(cat, p.cle, p.fr) + s[len(p.fr):]
		}
	}
	return s
}

// traduirePage traduit les textes fixes des champs de la page, sur la COPIE rendue.
func traduirePage(p *page, l string) {
	cat := cataloguesCache[l]
	for _, f := range []*string{&p.Titre, &p.Intro, &p.Vide, &p.Note, &p.Err, &p.Msg} {
		*f = traduireFixe(cat, *f)
	}
}

var cataloguesCache = func() map[string]map[string]string {
	m := map[string]map[string]string{}
	for _, l := range languesBBS {
		m[l] = catalogue(l)
	}
	return m
}()
