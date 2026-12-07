// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package conf lit /etc/secubox/sas-telnet.toml (#4396) : un sous-ensemble de TOML (clé = valeur plates, chaînes,
// entiers, booléens, commentaires). Pas de dépendance : le binaire reste statique et sans vendor.
//
// PRUDENCE. Une valeur invalide est refusée EN LE DISANT et remplacée par le défaut sûr ; un arrière-plan autre que
// « simule » est refusé (garde-fou de la spécification : l'arrière-plan réel est hors POC).
package conf

import (
	"fmt"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/decor"
	"os"
	"strconv"
	"strings"
	"time"
)

// Modes de fonctionnement.
const (
	ModeArret       = "arret"
	ModeObservation = "observation"
	ModeActif       = "actif"
	// ModeBanzai : plusieurs ports telnet, identifiants courants acceptés au premier essai, décors tirés au hasard,
	// pas de ban de fin de session. Les garanties du sas ne changent pas (#4428, décision du 06/12).
	ModeBanzai = "banzai"
)

// Config est la configuration commune à l'hôte et au conteneur.
type Config struct {
	Mode           string
	RedirectionWAN bool
	InterfaceWAN   string
	ArrierePlan    string
	// Decor : un nom de la bibliothèque (décor fixe), « rotation » (tiré par source, gardé 24 h) ou « auto »
	// (rotation en banzaï, arm7 sinon) ; DecorsExclus : jamais tirés (#4459).
	Decor             string
	DecorsExclus      []string
	SessionsMax       int
	SessionsParSource int
	DureeMax          time.Duration
	Inactivite        time.Duration
	CommandesMax      int
	// Collecte : le collecteur hors du sas rejoue les téléchargements notés (#4428). Gardé par ses sondes.
	Collecte bool
	// RedirectionSSH (#4509) : port 22 du WAN, sources PUBLIQUES seulement, vers le faux SSH du sas. Coupée par
	// défaut (observation : l'administrateur l'allume). Allumée, un 22 public non redirigé est JETÉ (jamais sshd).
	RedirectionSSH bool
	// PortsBanzai : ports du WAN redirigés en banzaï, pris dans PortsBanzaiPermis seulement.
	PortsBanzai []int
}

// PortsBanzaiPermis : ports telnet classiques des robots ; aucun autre (une redirection ne masque jamais un service).
var PortsBanzaiPermis = map[int]bool{23: true, 2323: true, 23231: true}

// Ports : ports du WAN menés au sas.
func (c Config) Ports() []int {
	if c.Mode == ModeBanzai && len(c.PortsBanzai) > 0 {
		return c.PortsBanzai
	}
	return []int{23}
}

// PortSSH : seul port SSH du WAN mené au sas (jamais un autre : une redirection ne masque jamais un service).
const PortSSH = 22

// SSHDemandee : redirection SSH voulue (interrupteur allumé, mode différent de « arret »).
func (c Config) SSHDemandee() bool { return c.RedirectionSSH && c.Mode != ModeArret }

// Rotation : vrai si le décor est tiré par source.
func (c Config) Rotation() bool {
	return c.Decor == "rotation" || (c.Decor == "auto" && c.Mode == ModeBanzai)
}

// DecorFixe : décor servi hors rotation.
func (c Config) DecorFixe() string {
	if c.Decor == "auto" || c.Decor == "rotation" {
		return decor.Defaut
	}
	return c.Decor
}

// Defaut : la valeur sûre. Redirection du WAN COUPÉE : seule une décision du propriétaire l'allume.
func Defaut() Config {
	return Config{
		Mode: ModeObservation, RedirectionWAN: false, InterfaceWAN: InterfaceAuto, ArrierePlan: "simule", Decor: "auto",
		SessionsMax: 32, SessionsParSource: 2, DureeMax: 300 * time.Second, Inactivite: 60 * time.Second,
		CommandesMax: 500, PortsBanzai: []int{23, 2323, 23231},
	}
}

// Lire lit le fichier ; absent = défaut.
func Lire(chemin string) (Config, []string, error) {
	b, err := os.ReadFile(chemin)
	if os.IsNotExist(err) {
		return Defaut(), nil, nil
	}
	if err != nil {
		return Defaut(), nil, err
	}
	if len(b) > 64*1024 {
		return Defaut(), nil, fmt.Errorf("configuration trop grande")
	}
	c, av := Analyser(string(b))
	return c, av, nil
}

func entier(v string, min, max int) (int, bool) {
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return 0, false
	}
	return n, true
}

// InterfaceAuto (#4489) : l'interface WAN est celle de la route IPv4 par défaut, relue à chaque préparation. Rien de
// propre à une box en dur : gk2 garde « eth2 » dans son TOML, une autre box suit sa route par défaut.
const InterfaceAuto = "auto"

// InterfaceParDefaut lit une table au format /proc/net/route et rend l'interface de la route par défaut (destination
// 00000000, masque 00000000) de plus petite métrique. Erreur si aucune, ou si le nom n'est pas un nom d'interface sûr.
func InterfaceParDefaut(table string) (string, error) {
	meilleure, metrique := "", -1
	for i, ligne := range strings.Split(table, "\n") {
		ch := strings.Fields(ligne)
		if i == 0 || len(ch) < 8 || ch[1] != "00000000" || ch[7] != "00000000" {
			continue
		}
		flags, err1 := strconv.ParseUint(ch[3], 16, 16)
		m, err2 := strconv.Atoi(ch[6])
		if err1 != nil || err2 != nil || flags&1 == 0 || !nomInterface(ch[0]) || ch[0] == InterfaceAuto {
			continue
		}
		if metrique < 0 || m < metrique {
			meilleure, metrique = ch[0], m
		}
	}
	if meilleure == "" {
		return "", fmt.Errorf("aucune route IPv4 par défaut : interface WAN introuvable (interface_wan = \"auto\")")
	}
	return meilleure, nil
}

func nomInterface(v string) bool {
	if v == "" || len(v) > 15 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// Analyser traduit le texte ; rend la configuration et les avertissements.
func Analyser(texte string) (Config, []string) {
	c := Defaut()
	var av []string
	for i, ligne := range strings.Split(texte, "\n") {
		ligne = strings.TrimSpace(ligne)
		if ligne == "" || strings.HasPrefix(ligne, "#") || strings.HasPrefix(ligne, "[") {
			continue
		}
		k, v, ok := strings.Cut(ligne, "=")
		if !ok {
			av = append(av, fmt.Sprintf("ligne %d ignorée", i+1))
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if j := strings.Index(v, " #"); j >= 0 && !strings.HasPrefix(v, "\"") {
			v = strings.TrimSpace(v[:j])
		}
		if strings.HasPrefix(v, "\"") {
			if f := strings.Index(v[1:], "\""); f >= 0 {
				v = v[1 : f+1]
			}
		}
		mauvais := func() { av = append(av, fmt.Sprintf("%s : valeur refusée, défaut gardé", k)) }
		switch k {
		case "mode":
			if v == ModeArret || v == ModeObservation || v == ModeActif || v == ModeBanzai {
				c.Mode = v
			} else {
				mauvais()
			}
		case "ports_banzai":
			var l []int
			ok := true
			for _, x := range strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' }) {
				n, err := strconv.Atoi(x)
				if err != nil || !PortsBanzaiPermis[n] {
					ok = false
					break
				}
				l = append(l, n)
			}
			if ok && len(l) > 0 && len(l) <= 3 {
				c.PortsBanzai = l
			} else {
				mauvais()
			}
		case "collecte":
			if v == "true" || v == "false" {
				c.Collecte = v == "true"
			} else {
				mauvais()
			}
		case "redirection_wan":
			if v == "true" || v == "false" {
				c.RedirectionWAN = v == "true"
			} else {
				mauvais()
			}
		case "redirection_ssh":
			if v == "true" || v == "false" {
				c.RedirectionSSH = v == "true"
			} else {
				mauvais()
			}
		case "interface_wan":
			if nomInterface(v) {
				c.InterfaceWAN = v
			} else {
				mauvais()
			}
		case "arriere_plan":
			// Seul l'arrière-plan simulé existe dans le POC ; toute autre valeur est refusée.
			if v != "simule" {
				av = append(av, "arriere_plan : seul « simule » est disponible (hors POC sinon), refusé")
			}
		case "decor":
			if v == "auto" || v == "rotation" {
				c.Decor = v
			} else if _, ok := decor.Bibliotheque[v]; ok || v == "armv7" {
				c.Decor = decor.Lire(v).Nom
			} else {
				mauvais()
			}
		case "decors_exclus":
			var l []string
			ok := true
			for _, x := range strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' }) {
				if _, connu := decor.Bibliotheque[x]; !connu {
					ok = false
					break
				}
				l = append(l, x)
			}
			if ok {
				c.DecorsExclus = l
			} else {
				mauvais()
			}
		case "sessions_max":
			if n, ok := entier(v, 1, 64); ok {
				c.SessionsMax = n
			} else {
				mauvais()
			}
		case "sessions_par_source":
			if n, ok := entier(v, 1, 4); ok {
				c.SessionsParSource = n
			} else {
				mauvais()
			}
		case "duree_max_s":
			if n, ok := entier(v, 10, 600); ok {
				c.DureeMax = time.Duration(n) * time.Second
			} else {
				mauvais()
			}
		case "inactivite_s":
			if n, ok := entier(v, 5, 120); ok {
				c.Inactivite = time.Duration(n) * time.Second
			} else {
				mauvais()
			}
		case "commandes_max":
			if n, ok := entier(v, 10, 1000); ok {
				c.CommandesMax = n
			} else {
				mauvais()
			}
		default:
			av = append(av, fmt.Sprintf("clé inconnue : %s", k))
		}
	}
	return c, av
}
