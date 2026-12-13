// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import "strings"

// SBX collecteur d'ordres DHT Mozi (#4666) : la propagation (TCP, exploit) est vue ailleurs ; le TASKING réel de Mozi
// (DDoS, mise à jour, rôle) voyage dans sa CONFIG, distribuée par la DHT et étiquetée en sections [tag]valeur
// ([atk], [idp]/[dip] = mise à jour, [ver], [ss] = rôle, [cnt]…). On DÉCODE et JOURNALISE seulement : jamais exécuté,
// jamais relayé. Entrée hostile → tout borné ; le moindre dépassement tronque, ne panique pas.
//
// Limite assumée (v1) : la config Mozi est signée ECDSA (clé du maître dans l'échantillon). On DÉTECTE la présence
// d'un bloc de signature ASN.1 en tête ; on ne VÉRIFIE pas encore la signature contre la clé de l'échantillon (étape
// suivante : câbler la clé publique extraite par l'analyse jusqu'au puits). `Signature` = détectée, pas vérifiée.

const (
	cfgOctetsMax   = 8192 // au-delà : pas une config DHT Mozi
	cfgValeurMax   = 256  // valeur d'une section, bornée (adresses/URL)
	cfgSectionsMax = 32   // sections retenues au plus
)

// cfgTagsOrdre : tags dont la présence signe un ORDRE ACTIF (action demandée au bot), par opposition aux tags
// purement descriptifs (ss, ver, cnt…). atk = DDoS ; idp/dip = mise à jour/exécution (URL de charge).
var cfgTagsOrdre = map[string]bool{"atk": true, "idp": true, "dip": true, "cnc": true}

// cfgTagsConnus : l'ensemble des tags de config Mozi reconnus (cf. YARA sbx_mozi_configuration, #4468).
var cfgTagsConnus = map[string]bool{
	"atk": true, "cnc": true, "cnt": true, "count": true, "cpu": true, "dip": true,
	"idp": true, "set": true, "ss": true, "ssx": true, "ver": true, "nd": true, "hp": true,
}

// SectionConfig : une section [tag]valeur décodée (valeur bornée, brute ; le masquage d'adresse est fait côté rendu).
type SectionConfig struct {
	Tag    string `json:"tag"`
	Valeur string `json:"valeur"`
}

// ConfigMozi : ce que le journal garde d'une config Mozi captée.
type ConfigMozi struct {
	Sections  []SectionConfig `json:"sections"`
	AOrdre    bool            `json:"a_ordre"`   // au moins un tag d'ordre actif (atk/idp/dip/cnc)
	Signature bool            `json:"signature"` // bloc de signature ASN.1 détecté en tête (NON vérifié, v1)
}

// signatureASN1 : la config Mozi est précédée d'une signature ECDSA DER : SEQUENCE (0x30) de deux INTEGER (0x02).
// Détection de forme seulement, bornée aux premiers octets.
func signatureASN1(b []byte) bool {
	if len(b) < 8 || b[0] != 0x30 {
		return false
	}
	n := int(b[1])
	if n < 6 || n > 132 || 2+n > len(b) {
		return false
	}
	return b[2] == 0x02 // premier INTEGER (r)
}

// decoderConfigMozi : extrait les sections [tag]valeur d'un payload. Faux si aucun tag de config connu n'apparaît
// (ce n'est alors pas une config Mozi). Chaque valeur court jusqu'au prochain « [ » ou NUL, bornée à cfgValeurMax et
// aux seuls octets imprimables. Observe seulement.
func decoderConfigMozi(b []byte) (ConfigMozi, bool) {
	if len(b) == 0 || len(b) > cfgOctetsMax {
		return ConfigMozi{}, false
	}
	c := ConfigMozi{Signature: signatureASN1(b)}
	s := string(b)
	i := 0
	for i < len(s) && len(c.Sections) < cfgSectionsMax {
		o := strings.IndexByte(s[i:], '[')
		if o < 0 {
			break
		}
		i += o
		f := strings.IndexByte(s[i:], ']')
		if f <= 1 || f > 8 { // tag vide ou trop long : avancer d'un cran
			i++
			continue
		}
		tag := s[i+1 : i+f]
		i += f + 1
		if !cfgTagsConnus[tag] {
			continue
		}
		// valeur : jusqu'au prochain « [ » ou NUL, imprimable, bornée
		fin := i
		for fin < len(s) && s[fin] != '[' && s[fin] != 0 && fin-i < cfgValeurMax {
			ch := s[fin]
			if ch < 0x20 || ch > 0x7e {
				break
			}
			fin++
		}
		c.Sections = append(c.Sections, SectionConfig{Tag: tag, Valeur: s[i:fin]})
		if cfgTagsOrdre[tag] {
			c.AOrdre = true
		}
		i = fin
	}
	if len(c.Sections) == 0 {
		return ConfigMozi{}, false
	}
	return c, true
}
