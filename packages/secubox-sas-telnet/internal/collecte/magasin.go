// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

// Quota : au-delà, les zips les plus anciens sont purgés.
const Quota = 2 << 30

// Echantillon : une charge connue, par empreinte.
type Echantillon struct {
	Sha256   string   `json:"sha256"`
	Md5      string   `json:"md5"`
	Type     string   `json:"type"`
	Taille   int      `json:"taille"`
	Premiere string   `json:"premiere"`
	Derniere string   `json:"derniere"`
	Nombre   int      `json:"nombre"`
	URLs     []string `json:"urls"`
	Famille  []string `json:"famille,omitempty"`
	// #4463 : un sha256 porte N EVID ; campagnes de l'hôte qui l'ont demandé (conservation 90 j).
	Evids     []string `json:"evids,omitempty"`
	Campagnes []string `json:"campagnes,omitempty"`
}

// Index : état du collecteur, réécrit atomiquement (le journal historique.jsonl, lui, n'est qu'en ajout).
type Index struct {
	URLs         map[string]string       `json:"urls"`         // url → dernière tentative (RFC 3339)
	URLSha       map[string]string       `json:"url_sha"`      // url → sha256 obtenu
	Echantillons map[string]*Echantillon `json:"echantillons"` // sha256 → fiche
}

// CleCollecte : clé de la fenêtre de 24 h (#4475). L'URL seule pour une session sans décor connu, sinon
// « URL#architecture » : un même chargeur est recollecté une fois pour chaque architecture servie.
func CleCollecte(url, arch string) string {
	if arch == "" || len(arch) > 16 {
		return url
	}
	return url + "#" + arch
}

// Ligne : une entrée de historique.jsonl.
type Ligne struct {
	T        string   `json:"t"`
	Session  string   `json:"session"`
	URL      string   `json:"url"`
	IP       string   `json:"ip,omitempty"`
	Outil    string   `json:"outil"`
	Code     int      `json:"code,omitempty"`
	Taille   int      `json:"taille,omitempty"`
	Sha256   string   `json:"sha256,omitempty"`
	Md5      string   `json:"md5,omitempty"`
	Type     string   `json:"type,omitempty"`
	Famille  []string `json:"famille,omitempty"`
	Premiere string   `json:"premiere,omitempty"`
	Derniere string   `json:"derniere,omitempty"`
	Nombre   int      `json:"nombre,omitempty"`
	Resultat string   `json:"resultat"`
	// #4475 : User-Agent présenté et architecture du décor de la session (clé de collecte avec l'URL).
	Agent string `json:"agent,omitempty"`
	Arch  string `json:"arch,omitempty"`
	// #4463 : EVID repris tel quel ; Precedent = empreinte du maillon du Honeypot (sha256 de sa ligne de journal).
	Evid      string `json:"evid,omitempty"`
	Precedent string `json:"precedent,omitempty"`
	// #4574 : collecte par rebond — sha256 du script parent dont le texte nommait cette cible (profondeur 1).
	// Arch vaut alors l'architecture de l'en-tête ELF obtenu (vide si ce n'est pas un ELF).
	RebondDe string `json:"rebond_de,omitempty"`
	// #4574 : campagne de l'hôte de la session (déjà liée à la fiche par Lier), reprise sur la ligne.
	Campagne string `json:"campagne,omitempty"`
	// #4574 : import manuel — origine « manuel » et compte de l'administrateur (SUDO_USER ou utilisateur).
	Origine    string `json:"origine,omitempty"`
	ImportePar string `json:"importe_par,omitempty"`
}

func shaDe(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// TypeDe : nature d'après les premiers octets, sans jamais interpréter le contenu.
func TypeDe(b []byte) string {
	switch {
	case len(b) == 0:
		return "vide"
	case len(b) >= 20 && bytes.HasPrefix(b, []byte("\x7fELF")):
		arch := map[uint16]string{3: "x86", 8: "mips", 20: "powerpc", 40: "arm", 62: "x86-64", 183: "aarch64", 42: "superh", 2: "sparc", 43: "sparc64", 4: "m68k"}
		var m uint16
		if b[5] == 2 {
			m = binary.BigEndian.Uint16(b[18:20])
		} else {
			m = binary.LittleEndian.Uint16(b[18:20])
		}
		if a, ok := arch[m]; ok {
			return "elf-" + a
		}
		return "elf"
	case bytes.HasPrefix(b, []byte("#!")):
		return "script"
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		return "zip"
	}
	return "donnees"
}

func LireIndex(chemin string) Index {
	ix := Index{URLs: map[string]string{}, URLSha: map[string]string{}, Echantillons: map[string]*Echantillon{}}
	if fd, err := syscall.Open(chemin, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0); err == nil {
		f := os.NewFile(uintptr(fd), chemin)
		json.NewDecoder(f).Decode(&ix)
		f.Close()
	}
	if ix.URLs == nil {
		ix.URLs = map[string]string{}
	}
	if ix.URLSha == nil {
		ix.URLSha = map[string]string{}
	}
	if ix.Echantillons == nil {
		ix.Echantillons = map[string]*Echantillon{}
	}
	return ix
}

// EcrireAtomique : fichier temporaire du même dossier, 0640, puis renommage.
func EcrireAtomique(chemin string, ecrire func(f *os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(chemin), ".tmp-")
	if err != nil {
		return err
	}
	err = ecrire(f)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Chmod(f.Name(), 0o640)
	}
	if err == nil {
		err = os.Rename(f.Name(), chemin)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// Ranger : chiffre en <sha256>.zip (le brut n'est jamais écrit), met la fiche à jour. Rend la fiche.
func Ranger(dossier string, ix *Index, url string, contenu []byte, famille []string, maintenant time.Time) (*Echantillon, error) {
	h := sha256.Sum256(contenu)
	m := md5.Sum(contenu)
	sha := hex.EncodeToString(h[:])
	t := maintenant.UTC().Format(time.RFC3339)
	e := ix.Echantillons[sha]
	if e == nil {
		if err := EcrireAtomique(filepath.Join(dossier, sha+".zip"), func(f *os.File) error { return EcrireZip(f, sha+".bin", contenu) }); err != nil {
			return nil, err
		}
		e = &Echantillon{Sha256: sha, Md5: hex.EncodeToString(m[:]), Type: TypeDe(contenu), Taille: len(contenu), Premiere: t}
		ix.Echantillons[sha] = e
	}
	e.Derniere = t
	e.Nombre++
	if !contient(e.URLs, url) && len(e.URLs) < 32 {
		e.URLs = append(e.URLs, url)
	}
	for _, f := range famille {
		if !contient(e.Famille, f) {
			e.Famille = append(e.Famille, f)
		}
	}
	ix.URLSha[url] = sha
	return e, nil
}

func contient(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Purger : garde le total des zips sous le quota en retirant les plus anciens ; rend les empreintes retirées.
func Purger(dossier string, ix *Index, quota int64) []string {
	type z struct {
		sha string
		t   time.Time
		n   int64
	}
	var l []z
	var total int64
	for sha := range ix.Echantillons {
		st, err := os.Lstat(filepath.Join(dossier, sha+".zip"))
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		l = append(l, z{sha, st.ModTime(), st.Size()})
		total += st.Size()
	}
	sort.Slice(l, func(i, j int) bool { return l[i].t.Before(l[j].t) })
	var retires []string
	for _, x := range l {
		if total <= quota {
			break
		}
		if os.Remove(filepath.Join(dossier, x.sha+".zip")) == nil {
			total -= x.n
			delete(ix.Echantillons, x.sha)
			retires = append(retires, x.sha)
		}
	}
	return retires
}

// Lier rattache un EVID et une campagne à la fiche (sans doublon, bornés).
func Lier(e *Echantillon, evid, campagne string) {
	if evid != "" && !contient(e.Evids, evid) && len(e.Evids) < 64 {
		e.Evids = append(e.Evids, evid)
	}
	if campagne != "" && !contient(e.Campagnes, campagne) && len(e.Campagnes) < 32 {
		e.Campagnes = append(e.Campagnes, campagne)
	}
}

// Conservation : 90 jours après la dernière vue (#4463).
const Conservation = 90 * 24 * time.Hour

// PurgerAnciens retire les échantillons vus pour la dernière fois il y a plus de 90 jours, SAUF ceux liés à une
// campagne ouverte. Une date illisible garde l'échantillon.
func PurgerAnciens(dossier string, ix *Index, maintenant time.Time, ouvertes map[string]bool) []string {
	var retires []string
	for sha, e := range ix.Echantillons {
		t, err := time.Parse(time.RFC3339, e.Derniere)
		if err != nil || maintenant.Sub(t) < Conservation {
			continue
		}
		garde := false
		for _, c := range e.Campagnes {
			garde = garde || ouvertes[c]
		}
		if garde {
			continue
		}
		p := filepath.Join(dossier, sha+".zip")
		if st, err := os.Lstat(p); err == nil && !st.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(p); err == nil || os.IsNotExist(err) {
			delete(ix.Echantillons, sha)
			retires = append(retires, sha)
		}
	}
	return retires
}
