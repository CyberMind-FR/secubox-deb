// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// PROFILS DE VOLUME EN FICHIER (#4086, spec docs/superpowers/specs/2026-11-30-sbxwaf-anti-abus-design.md § 4).
//
// /etc/secubox/waf/volume.toml choisit le profil (maison | pro | fai) et peut surcharger chaque seuil :
//
//	profil = "pro"
//	[seuils]
//	source_10s = 100
//	bloc_60s = 1200
//	empreinte_route_60s = 600
//	vhost_10s = 1000
//
// Relu à chaud (au plus toutes les 30 s, quand le fichier change). DERNIER BON CONNU : un fichier illisible, une clé
// inconnue ou une valeur hors bornes est REFUSÉ en entier et les seuils en service restent ; le refus et chaque
// changement appliqué sont une ligne du journal d'audit. Fichier absent : le profil de la ligne de commande.
//
// Lecteur volontairement étroit (un sous-ensemble de TOML) : `clé = valeur`, commentaires `#`, une section
// `[seuils]`, des entiers et des chaînes entre guillemets. Rien d'autre n'est accepté : un fichier qu'on ne comprend
// pas entièrement n'est pas appliqué à moitié.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Bornes des seuils : un seuil sous la borne basse ralentirait des visiteurs ordinaires, au-dessus de la haute il ne
// protège plus rien.
var bornesVolume = map[string][2]int{
	"source_10s": {10, 100000}, "bloc_60s": {50, 1000000}, "empreinte_route_60s": {20, 1000000}, "vhost_10s": {50, 1000000},
}

// LireConfigVolume lit et valide le fichier ; rend le profil et les seuils effectifs (profil puis surcharges).
func LireConfigVolume(chemin string) (string, VolumeSeuils, error) {
	f, err := os.Open(chemin)
	if err != nil {
		return "", VolumeSeuils{}, err
	}
	defer f.Close()
	profil, section := "", ""
	sur := map[string]int{}
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		ligne := strings.TrimSpace(sc.Text())
		if i := strings.Index(ligne, "#"); i >= 0 && !strings.Contains(ligne[:i], `"`) {
			ligne = strings.TrimSpace(ligne[:i])
		}
		if ligne == "" {
			continue
		}
		if strings.HasPrefix(ligne, "[") {
			if ligne != "[seuils]" {
				return "", VolumeSeuils{}, fmt.Errorf("ligne %d : section inconnue %q", n, ligne)
			}
			section = "seuils"
			continue
		}
		cle, val, ok := strings.Cut(ligne, "=")
		if !ok {
			return "", VolumeSeuils{}, fmt.Errorf("ligne %d : « clé = valeur » attendu", n)
		}
		cle, val = strings.TrimSpace(cle), strings.TrimSpace(val)
		switch {
		case section == "" && cle == "profil":
			p, err := strconv.Unquote(val)
			if err != nil {
				return "", VolumeSeuils{}, fmt.Errorf("ligne %d : profil entre guillemets attendu", n)
			}
			if _, ok := ProfilsVolume[p]; !ok {
				return "", VolumeSeuils{}, fmt.Errorf("ligne %d : profil inconnu %q (maison | pro | fai)", n, p)
			}
			profil = p
		case section == "seuils":
			b, ok := bornesVolume[cle]
			if !ok {
				return "", VolumeSeuils{}, fmt.Errorf("ligne %d : seuil inconnu %q", n, cle)
			}
			v, err := strconv.Atoi(val)
			if err != nil || v < b[0] || v > b[1] {
				return "", VolumeSeuils{}, fmt.Errorf("ligne %d : %s entier attendu entre %d et %d", n, cle, b[0], b[1])
			}
			sur[cle] = v
		default:
			return "", VolumeSeuils{}, fmt.Errorf("ligne %d : clé inconnue %q", n, cle)
		}
	}
	if err := sc.Err(); err != nil {
		return "", VolumeSeuils{}, err
	}
	if profil == "" {
		profil = "pro"
	}
	s := ProfilsVolume[profil]
	if v, ok := sur["source_10s"]; ok {
		s.Source10 = v
	}
	if v, ok := sur["bloc_60s"]; ok {
		s.Bloc60 = v
	}
	if v, ok := sur["empreinte_route_60s"]; ok {
		s.EmpreinteRoute60 = v
	}
	if v, ok := sur["vhost_10s"]; ok {
		s.Vhost10 = v
	}
	return profil, s, nil
}

// Appliquer change profil et seuils en service, sans perdre les compteurs.
func (v *Volume) Appliquer(profil string, s VolumeSeuils) {
	v.cfgMu.Lock()
	v.Profil, v.seuils = profil, s
	v.cfgMu.Unlock()
	v.source.seuilA.Store(int64(s.Source10))
	v.bloc.seuilA.Store(int64(s.Bloc60))
	v.route.seuilA.Store(int64(s.EmpreinteRoute60))
	v.vhost.seuilA.Store(int64(s.Vhost10))
}

// VeillerConfig relit le fichier quand il change ; `audit` reçoit une ligne JSON par changement ou refus.
func (v *Volume) VeillerConfig(chemin, audit string, pas time.Duration) {
	var vu time.Time
	for {
		v.relireConfig(chemin, audit, &vu)
		time.Sleep(pas)
	}
}

func (v *Volume) relireConfig(chemin, audit string, vu *time.Time) {
	st, err := os.Stat(chemin)
	if err != nil || st.ModTime().Equal(*vu) {
		return
	}
	*vu = st.ModTime()
	profil, s, err := LireConfigVolume(chemin)
	ligne := map[string]any{"ts": time.Now().UTC().Format(time.RFC3339), "source": "sbxwaf", "action": "volume_config"}
	if err != nil {
		ligne["resultat"], ligne["erreur"] = "refuse", err.Error()
		log.Printf("sbxwaf: volume — %s refusé, seuils en service gardés : %v", chemin, err)
	} else {
		v.Appliquer(profil, s)
		ligne["resultat"], ligne["profil"], ligne["seuils"] = "applique", profil, s
		log.Printf("sbxwaf: volume — profil=%s seuils=%+v (depuis %s)", profil, s, chemin)
	}
	ecrireAuditVolume(audit, ligne)
}

func ecrireAuditVolume(chemin string, v map[string]any) {
	if chemin == "" {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(chemin), 0o755)
	mu := verrouAjout(chemin)
	mu.Lock()
	defer mu.Unlock()
	f, err := os.OpenFile(chemin, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}
