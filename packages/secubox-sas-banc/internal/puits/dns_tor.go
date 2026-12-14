// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Résolution réelle PAR TOR (#4666). Constat gk6 14/12 : toute question A recevait l'adresse du puits ; un robot dont le
// C2 est un NOM se connectait donc au puits (privé), jamais relayé par le mode transparent (destination publique
// exigée). Quand le relais transparent est ARMÉ pour le passage (c2.json, geste administrateur) et sur le banc (SurBanc),
// une question A est résolue pour de vrai par la commande SOCKS RESOLVE de Tor (jamais par le résolveur de l'hôte : pas
// de fuite de l'adresse de la maison) et la VRAIE adresse est rendue au robot ; sa connexion suivante passe par le relais
// transparent existant, avec ses gardes et plafonds. Sans armement, ou en cas d'échec : l'adresse du puits, comme avant.
// Chaque nom résolu est journalisé (le nom du C2 apparaît enfin dans le flux du passage).

const (
	// DNSTorMax : noms DISTINCTS résolus par Tor au plus par passage (un robot de balayage ne fait pas de DNS massif ;
	// borne la charge Tor). Les noms déjà résolus sont resservis depuis la table du passage, sans nouvelle requête.
	DNSTorMax = 32
	// dnsTorSimultanes : résolutions Tor en cours au plus (le serveur UDP ne bloque jamais sur Tor).
	dnsTorSimultanes = 4
	// dnsTorDelai : un client DNS attend ~5 s ; au-delà, repli sur le puits.
	dnsTorDelai = 4 * time.Second
)

// ErrNomInvalide : nom refusé avant tout envoi à Tor (caractères, longueur).
var ErrNomInvalide = errors.New("nom DNS invalide")

// nomResoluble : nom d'hôte ordinaire seulement (lettres, chiffres, '-', '_', '.'), au moins un point, ≤ 253 octets ;
// jamais .onion ni .local/.lan/.arpa (rien d'interne ni de spécial n'est demandé à Tor).
func nomResoluble(nom string) bool {
	if nom == "" || len(nom) > 253 || !strings.Contains(nom, ".") || strings.HasPrefix(nom, ".") || strings.HasSuffix(nom, ".") {
		return false
	}
	for _, s := range []string{".onion", ".local", ".lan", ".arpa", ".internal", ".home"} {
		if strings.HasSuffix(nom, s) {
			return false
		}
	}
	for i := 0; i < len(nom); i++ {
		c := nom[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// resoudreTor : commande SOCKS5 RESOLVE (0xF0, extension Tor) vers le SOCKS local de Tor, vérifié comme pour le relais
// (socksValide, estTor). Rend une adresse IPv4 ; tout autre retour est une erreur.
func resoudreTor(ctx context.Context, socks, nom string) (netip.Addr, error) {
	if !nomResoluble(nom) {
		return netip.Addr{}, ErrNomInvalide
	}
	s, err := socksValide(socks)
	if err != nil {
		return netip.Addr{}, err
	}
	if tor, err := estTor(ctx, s); err != nil {
		return netip.Addr{}, err
	} else if !tor {
		return netip.Addr{}, ErrPasTor
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp4", s.String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return netip.Addr{}, err
	}
	r := make([]byte, 10)
	if _, err := io.ReadFull(c, r[:2]); err != nil || r[0] != 5 || r[1] != 0 {
		return netip.Addr{}, ErrSocks
	}
	req := append([]byte{5, 0xF0, 0, 3, byte(len(nom))}, nom...)
	req = append(req, 0, 0)
	if _, err := c.Write(req); err != nil {
		return netip.Addr{}, err
	}
	if _, err := io.ReadFull(c, r[:4]); err != nil || r[0] != 5 {
		return netip.Addr{}, ErrSocks
	}
	if r[1] != 0 || r[3] != 1 { // échec de résolution, ou réponse non IPv4
		return netip.Addr{}, ErrSocks
	}
	if _, err := io.ReadFull(c, r[4:10]); err != nil {
		return netip.Addr{}, ErrSocks
	}
	return netip.AddrFrom4([4]byte(r[4:8])), nil
}

// dnsTorPermis : relais transparent armé pour CE passage, sur le banc, sans autorisation root DeviceLab (C2Autorise :
// gardée par destination, inconnue à ce stade) ; rend le SOCKS du réglage.
func (p *Puits) dnsTorPermis(id string) (string, bool) {
	if !p.SurBanc || id == HorsPassage || p.C2Autorise != "" {
		return "", false
	}
	r := p.reglageC2().Relais
	if r == nil || !r.Actif || r.Mode != ModeRelaisTransparent || r.Socks == "" {
		return "", false
	}
	return r.Socks, true
}

// adresseDNSTor : adresse réelle d'un nom pour le passage id : table du passage d'abord, sinon résolution Tor bornée
// (DNSTorMax noms distincts). ok faux = repli sur le puits. Le résultat doit être une adresse PUBLIQUE (Permise) :
// un nom qui pointe vers du privé ou du réservé n'est jamais rendu.
func (p *Puits) adresseDNSTor(id, socks, nom string) (netip.Addr, bool) {
	if !nomResoluble(nom) {
		return netip.Addr{}, false
	}
	e := p.etat(id)
	p.mu.Lock()
	if a, ok := e.dnsTor[nom]; ok {
		p.mu.Unlock()
		return a, a.IsValid() // invalide : échec déjà constaté ou résolution en cours (repli sur le puits)
	}
	if len(e.dnsTor) >= DNSTorMax {
		p.mu.Unlock()
		return netip.Addr{}, false
	}
	if e.dnsTor == nil {
		e.dnsTor = map[string]netip.Addr{}
	}
	e.dnsTor[nom] = netip.Addr{} // réservé : compte au plafond même en échec (pas de relance en boucle)
	p.mu.Unlock()
	ctx, annuler := context.WithTimeout(context.Background(), dnsTorDelai)
	defer annuler()
	a, err := p.ResoudreTor(ctx, socks, nom)
	if err != nil || !a.Is4() || !Permise(a) {
		return netip.Addr{}, false
	}
	p.mu.Lock()
	e.dnsTor[nom] = a
	p.mu.Unlock()
	return a, true
}

// repondreDNS : réponse à une requête DNS pour le passage courant. Par défaut l'adresse du puits ; question A avec le
// relais transparent armé : la vraie adresse résolue par Tor (journal « relaye », dest = nom -> adresse masquée).
func (p *Puits) repondreDNS(req []byte, puits netip.Addr) ([]byte, string, error) {
	return p.repondreDNSPour(p.Passage(), req, puits)
}

// repondreDNSPour : comme repondreDNS, pour un passage donné (DoT : celui de la connexion, jamais relu en cours).
func (p *Puits) repondreDNSPour(id string, req []byte, puits netip.Addr) ([]byte, string, error) {
	rep, nom, err := RepondreDNS(req, puits)
	if err != nil {
		p.Journaliser(id, "dns", nom, 53, int64(len(req)), "puits")
		return rep, nom, err
	}
	if len(rep) >= 8 && binary.BigEndian.Uint16(rep[6:8]) == 1 { // question A (IN) : une réponse a été posée
		if socks, ok := p.dnsTorPermis(id); ok {
			if a, ok := p.adresseDNSTor(id, socks, nom); ok {
				if reel, _, err := RepondreDNS(req, a); err == nil {
					p.JournaliserLigne(id, Ligne{Proto: "dns", Dest: nom, Port: 53, Octets: int64(len(req)),
						Verdict: "relaye", Raison: "dns_tor"})
					return reel, nom, nil
				}
			}
			p.JournaliserLigne(id, Ligne{Proto: "dns", Dest: nom, Port: 53, Octets: int64(len(req)),
				Verdict: "puits", Raison: "dns_tor_echec"})
			return rep, nom, nil
		}
	}
	p.Journaliser(id, "dns", nom, 53, int64(len(req)), "puits")
	return rep, nom, nil
}
