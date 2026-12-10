// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

// C2 émulé (#4650, mode 3 de DeviceLab) : DeviceLab, APRÈS l'audit root `c2-emuler`, pose UNE requête
// <Run>/c2-injecter.json {passage, commande_id, octets_b64}. Tant qu'une connexion du CANAL C2 (19998) du passage
// courant est ouverte ET n'est pas relayée vers Tor, le puits relève la requête : ouverture O_NOFOLLOW (un lien
// est refusé et retiré), fichier régulier de 4 Kio au plus, passage = passage courant de la connexion, sinon la
// requête est retirée et journalisée, JAMAIS envoyée. Une requête valide est retirée AVANT l'envoi (consommée une
// seule fois : un retrait en échec n'envoie rien), puis écrite sur cette seule connexion (la victime du passage),
// segment ⬇️ d'origine « emule ». Sans connexion, rien n'est lu : la requête reste jusqu'à la fin du passage
// (DeviceLab la retire). Aucun chemin d'ici ne compose quoi que ce soit : le C2 émulé ne parle qu'à la victime.

const (
	FichierInjection   = "c2-injecter.json"
	InjectionOctetsMax = 4096 // taille du fichier de requête
	InjectionCmdMax    = 256  // octets envoyés (= grammaire.COMMANDE_MAX de DeviceLab)
)

// InjectionPasDefaut : période de relève de la requête pendant une connexion du canal (Puits.InjectionPas).
const InjectionPasDefaut = 200 * time.Millisecond

var idCommande = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

type requeteInjection struct {
	Passage    string `json:"passage"`
	CommandeID string `json:"commande_id"`
	OctetsB64  string `json:"octets_b64"`
}

// releverInjection : octets à envoyer pour le passage `id`, ou nil (aucune requête, ou requête refusée et retirée).
func (p *Puits) releverInjection(id string) []byte {
	chemin := filepath.Join(p.Run, FichierInjection)
	f, err := os.OpenFile(chemin, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		p.rejeterInjection(chemin, "illisible ou lien")
		return nil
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
		return nil
	}
	var r requeteInjection
	if json.Unmarshal(x, &r) != nil || !idCommande.MatchString(r.CommandeID) {
		p.rejeterInjection(chemin, "malformée")
		return nil
	}
	if id == HorsPassage || r.Passage != id {
		p.rejeterInjection(chemin, "autre passage")
		return nil
	}
	octets, err := base64.StdEncoding.DecodeString(r.OctetsB64)
	if err != nil || len(octets) == 0 || len(octets) > InjectionCmdMax {
		p.rejeterInjection(chemin, "octets invalides")
		return nil
	}
	if err := os.Remove(chemin); err != nil { // consommée une seule fois : sans retrait, rien n'est envoyé
		p.journalPuits("puits : injection C2 non retirée (%v), rien envoyé", err)
		return nil
	}
	p.journalPuits("puits : injection C2 émulée %s (passage %s, %d octets)", r.CommandeID, id, len(octets))
	return octets
}

func (p *Puits) rejeterInjection(chemin, raison string) {
	os.Remove(chemin) // un lien est retiré, jamais suivi
	p.journalPuits("puits : requête d'injection C2 refusée (%s), retirée sans envoi", raison)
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
		if b := p.releverInjection(id); b != nil {
			m, err := c.Write(b)
			conv.noterOrigine("envoye", OrigineEmule, b[:m])
			if err != nil {
				return
			}
		}
	}
}
