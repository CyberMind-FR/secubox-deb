// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

// C2 émulé (#4650, mode 3 de DeviceLab). Deux fichiers, deux propriétaires :
//   - la REQUÊTE <Run>/c2-injecter.json {passage, commande_id, octets_b64}, posée par DeviceLab (utilisateur non
//     privilégié, même uid que l'API) ;
//   - l'AUTORISATION ROOT <C2Autorise>/c2-emule-<passage>.json {passage, commande_id, sha256}, posée par le ctl root
//     `c2-emuler ID COMMANDE SHA256` APRÈS sa ligne d'audit. La requête seule ne vaut rien : une API compromise ne
//     peut pas envoyer d'octets non audités.
// Seulement si c2.json porte `canal_tenu` (mode 3), tant qu'une connexion du canal C2 (19998) du passage courant est
// ouverte et non relayée, le puits relève la requête : O_NOFOLLOW (un lien est refusé et retiré), fichier régulier
// ≤ 4 Kio, passage = passage courant, autorisation root régulière (ni elle ni son répertoire atteints par un lien)
// nommant le même passage, le même commande_id et le sha256 des octets, jamais déjà servie. Sinon la requête est
// retirée et journalisée, JAMAIS envoyée. Une requête valide est retirée AVANT l'envoi (consommée une fois), puis
// écrite sur cette seule connexion (segment ⬇️ d'origine « emule ») ; un envoi réussi pose le témoin
// <Run>/c2-injecter.envoye.json {passage, commande_id, sha256} que DeviceLab lit pour passer la commande de
// « posee » à « injectee ». Le puits ne peut pas retirer l'autorisation (répertoire root en lecture seule) : il
// retient la dernière servie (inode, date, empreinte) ; DeviceLab la fait retirer par le ctl (`c2-emule-retirer`).
// Sans connexion, rien n'est lu : la requête reste jusqu'à la fin du passage (DeviceLab la retire). Aucun chemin
// d'ici ne compose quoi que ce soit : le C2 émulé ne parle qu'à la victime.

const (
	FichierInjection   = "c2-injecter.json"
	FichierEnvoyee     = "c2-injecter.envoye.json"
	InjectionOctetsMax = 4096 // taille du fichier de requête
	InjectionCmdMax    = 256  // octets envoyés (= grammaire.COMMANDE_MAX de DeviceLab)
	// CanalTenuMax : en mode 3, une connexion du canal reste ouverte au plus ce temps (vie maximale du clone de
	// DeviceLab), au lieu de acceptantDelai ; la borne d'octets acceptantMax reste.
	CanalTenuMax = 300 * time.Second
)

// InjectionPasDefaut : période de relève de la requête pendant une connexion du canal (Puits.InjectionPas).
const InjectionPasDefaut = 200 * time.Millisecond

var (
	idCommande = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	empreinte  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type requeteInjection struct {
	Passage    string `json:"passage"`
	CommandeID string `json:"commande_id"`
	OctetsB64  string `json:"octets_b64"`
}

// empreinteAut : identité d'une autorisation root servie (le même fichier n'est jamais servi deux fois).
type empreinteAut struct {
	passage, sha string
	ino          uint64
	mtime        int64
}

// fichierRootRegulier : <C2Autorise>/<nom> régulier, répertoire réel, ni l'un ni l'autre atteint par un lien.
func (p *Puits) fichierRootRegulier(nom string) (os.FileInfo, bool) {
	if p.C2Autorise == "" {
		return nil, false
	}
	if st, err := os.Lstat(p.C2Autorise); err != nil || !st.IsDir() {
		return nil, false
	}
	st, err := os.Lstat(filepath.Join(p.C2Autorise, nom))
	if err != nil || !st.Mode().IsRegular() {
		return nil, false
	}
	return st, true
}

// canalTenu : la connexion du passage `id` peut être tenue CanalTenuMax (mode 3) : réglage `canal_tenu` ET une
// autorisation root de CE passage (c2-canal-<id>.json de l'armement du canal, ou c2-emule-<id>.json d'un geste).
// L'autorisation de relais (c2-autorise-<id>.json, mode relais) n'en tient jamais lieu : modes distincts (I2).
func (p *Puits) canalTenu(reg ReglageC2, id string) bool {
	if !reg.CanalTenu || reg.Relais != nil || !motifPassageC2.MatchString(id) { // jamais avec un relais
		return false
	}
	_, a := p.fichierRootRegulier("c2-canal-" + id + ".json")
	_, e := p.fichierRootRegulier("c2-emule-" + id + ".json")
	return a || e
}

// autorisationEmule : "" et l'identité de l'autorisation si elle couvre ces octets ; sinon la raison du refus.
func (p *Puits) autorisationEmule(id, commandeID string, octets []byte) (empreinteAut, string) {
	var z empreinteAut
	if !motifPassageC2.MatchString(id) {
		return z, "identifiant"
	}
	nom := "c2-emule-" + id + ".json"
	if _, ok := p.fichierRootRegulier(nom); !ok {
		return z, "autorisation absente"
	}
	f, err := os.OpenFile(filepath.Join(p.C2Autorise, nom), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return z, "autorisation illisible"
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > InjectionOctetsMax {
		return z, "autorisation illisible"
	}
	b, err := io.ReadAll(io.LimitReader(f, InjectionOctetsMax))
	var a struct {
		Passage    string `json:"passage"`
		CommandeID string `json:"commande_id"`
		Sha256     string `json:"sha256"`
	}
	if err != nil || json.Unmarshal(b, &a) != nil || !empreinte.MatchString(a.Sha256) {
		return z, "autorisation illisible"
	}
	if a.Passage != id {
		return z, "autorisation d'un autre passage"
	}
	if a.CommandeID != commandeID {
		return z, "autorisation d'une autre commande"
	}
	h := sha256.Sum256(octets)
	if hex.EncodeToString(h[:]) != a.Sha256 {
		return z, "empreinte différente"
	}
	e := empreinteAut{passage: id, sha: a.Sha256, mtime: st.ModTime().UnixNano()}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		e.ino = sys.Ino
	}
	p.mu.Lock()
	deja := p.emuleConsommee == e
	p.mu.Unlock()
	if deja {
		return z, "autorisation déjà servie"
	}
	return e, ""
}

// releverInjection : octets à envoyer pour le passage `id` et leur requête, ou nil (aucune requête, ou requête
// refusée et retirée). Une requête acceptée est retirée et son autorisation marquée servie AVANT tout envoi.
func (p *Puits) releverInjection(id string) ([]byte, requeteInjection) {
	var r requeteInjection
	chemin := filepath.Join(p.Run, FichierInjection)
	f, err := os.OpenFile(chemin, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, r
		}
		p.rejeterInjection(chemin, "illisible ou lien")
		return nil, r
	}
	st, err := f.Stat()
	var x []byte
	if err == nil && st.Mode().IsRegular() && st.Size() <= InjectionOctetsMax {
		x, err = io.ReadAll(io.LimitReader(f, InjectionOctetsMax+1))
	} else {
		err = os.ErrInvalid
	}
	f.Close()
	if err != nil || len(x) > InjectionOctetsMax {
		p.rejeterInjection(chemin, "non régulière ou trop grosse")
		return nil, r
	}
	if json.Unmarshal(x, &r) != nil || !idCommande.MatchString(r.CommandeID) {
		p.rejeterInjection(chemin, "malformée")
		return nil, r
	}
	if id == HorsPassage || r.Passage != id {
		p.rejeterInjection(chemin, "autre passage")
		return nil, r
	}
	octets, err := base64.StdEncoding.DecodeString(r.OctetsB64)
	if err != nil || len(octets) == 0 || len(octets) > InjectionCmdMax {
		p.rejeterInjection(chemin, "octets invalides")
		return nil, r
	}
	aut, raison := p.autorisationEmule(id, r.CommandeID, octets)
	if raison != "" {
		p.rejeterInjection(chemin, raison)
		return nil, r
	}
	if err := os.Remove(chemin); err != nil { // consommée une seule fois : sans retrait, rien n'est envoyé
		p.journalPuits("puits : injection C2 non retirée (%v), rien envoyé", err)
		return nil, r
	}
	p.mu.Lock()
	p.emuleConsommee = aut
	p.mu.Unlock()
	return octets, r
}

func (p *Puits) rejeterInjection(chemin, raison string) {
	os.Remove(chemin) // un lien est retiré, jamais suivi
	p.journalPuits("puits : requête d'injection C2 refusée (%s), retirée sans envoi", raison)
}

// poserEnvoyee : témoin d'envoi réussi (temporaire exclusif puis rename : un lien en place est remplacé).
func (p *Puits) poserEnvoyee(r requeteInjection, octets []byte) {
	h := sha256.Sum256(octets)
	b, _ := json.Marshal(map[string]string{"passage": r.Passage, "commande_id": r.CommandeID,
		"sha256": hex.EncodeToString(h[:])})
	tmp := filepath.Join(p.Run, fmt.Sprintf(".%s.%d.tmp", FichierEnvoyee, time.Now().UnixNano()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		p.journalPuits("puits : témoin d'injection impossible (%v)", err)
		return
	}
	_, err = f.Write(append(b, '\n'))
	f.Close()
	if err == nil {
		err = os.Rename(tmp, filepath.Join(p.Run, FichierEnvoyee))
	}
	if err != nil {
		os.Remove(tmp)
		p.journalPuits("puits : témoin d'injection impossible (%v)", err)
	}
}

// injecterEmule : relève la requête du passage `id` tant que `fin` n'est pas fermé et que `id` reste le passage
// courant ; écrit chaque commande relevée sur `c` (la connexion du canal de la victime).
func (p *Puits) injecterEmule(c net.Conn, conv *conversation, id string, fin <-chan struct{}) {
	pas := p.InjectionPas
	if pas <= 0 {
		pas = InjectionPasDefaut
	}
	t := time.NewTicker(pas)
	defer t.Stop()
	for {
		select {
		case <-fin:
			return
		case <-t.C:
		}
		if id == HorsPassage || p.Passage() != id {
			return
		}
		b, r := p.releverInjection(id)
		if b == nil {
			continue
		}
		m, err := c.Write(b)
		conv.noterOrigine("envoye", OrigineEmule, b[:m])
		if err != nil || m != len(b) {
			p.journalPuits("puits : injection C2 %s non livrée (%v)", r.CommandeID, err)
			return
		}
		p.poserEnvoyee(r, b)
		p.journalPuits("puits : injection C2 émulée %s (passage %s, %d octets)", r.CommandeID, id, len(b))
	}
}
