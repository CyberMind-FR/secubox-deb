// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// SBX Vivarium, V-vivant (#4663) — relais HTTP du robot iothunt vers le VRAI C2, PAR TOR SEULEMENT. C'est le chemin
// ARMÉ (geste c2-vivant-armer ID DEST…) : la requête /agent/install?token=… (query string conservée, c'est le
// protocole du C2) est relayée vers la destination d'origine SI elle figure dans la liste blanche vivant, et SEULEMENT
// par le SOCKS de Tor (jamais en clair, jamais notre IP). L'artefact rendu (l'install réel et ses évolutions) est
// capté dans c2/modules/<sha>, rangé pour analyse, JAMAIS exécuté ni déposé dans le clone (il transite vers le clone
// confiné, dont la sortie reste coupée au puits). Tor absent ou refus : connexion coupée, rien en clair.
//
// Le refus des query strings du relais NOMMÉ de session (#4657, anti-exfiltration en clair) reste intact : ce chemin-ci
// est distinct, borné, Tor-only, et limité aux seuls C2 explicitement armés.

const (
	// ModulesMax : modules captés par passage (anti-inondation) ; au-delà, le relais a toujours lieu mais l'artefact
	// n'est plus rangé.
	ModulesMax = 64
	// IothuntTorDelai : durée maximale d'un relais HTTP par Tor (poignée Tor comprise).
	IothuntTorDelai = 90 * time.Second
)

// relayerIothuntVivant : vrai si la requête a été relayée par Tor (réponse écrite ou connexion coupée). Faux si le
// mode vivant n'est pas armé pour CETTE destination (le flux normal / path 1 reprend).
func (p *Puits) relayerIothuntVivant(w http.ResponseWriter, r *http.Request, id string, reg ReglageC2,
	schema string, destNu string, orig netip.AddrPort) bool {
	if reg.Relais == nil || len(reg.Vivant) == 0 {
		return false // vivant exige le relais actif (socks) ET une liste blanche
	}
	// prendreRelaisTor : destination dans la liste blanche (destVisee), publique, sous la borne, autorisation root
	// (DeviceLab) ; prend un créneau borné du passage. Hors liste => faux => reste au puits.
	if !p.prendreRelaisTor(id, orig, reg.Relais) {
		return false
	}
	ligne := Ligne{Proto: schema, Dest: destNu, Port: int(orig.Port())}
	ctx, annuler := context.WithTimeout(r.Context(), IothuntTorDelai)
	defer annuler()
	amont, err := p.ComposerTor(ctx, reg.Relais.Socks, orig, "") // vivant/canal : sans isolation (inchangé, #4663)
	if err != nil {
		ligne.Verdict, ligne.Raison = "refuse", "iothunt_tor_"+issueTor(err)
		p.JournaliserLigne(id, ligne)
		couper(w) // jamais en clair
		return true
	}
	defer amont.Close()
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            func(context.Context, string, string) (net.Conn, error) { return amont, nil },
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // C2 auto-signé, Tor-only, aucun secret émis — exception listée RULES-CODE.md § Exceptions (#4663)
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
	}
	// Query string CONSERVÉE (protocole du C2) ; hôte = la destination armée ; en-têtes normalisés.
	u := &url.URL{Scheme: schema, Host: orig.String(), Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		ligne.Verdict, ligne.Raison = "refuse", "iothunt_tor_requete"
		p.JournaliserLigne(id, ligne)
		couper(w)
		return true
	}
	req.Header = http.Header{"User-Agent": {AgentFixe}, "Accept": {"*/*"}}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		ligne.Verdict, ligne.Raison = "refuse", "iothunt_tor_"+raisonErreur(err)
		p.JournaliserLigne(id, ligne)
		couper(w)
		return true
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(resp.StatusCode)
	nom, n := p.capterModule(id, w, resp.Body)
	ligne.Octets, ligne.Fichier = n, nom
	ligne.Verdict, ligne.Raison = "relaye", "iothunt_tor_"+fmt.Sprintf("%d", resp.StatusCode)
	p.JournaliserLigne(id, ligne)
	// Signalement (#4663) : le C2 a poussé un module (install réel capté). Détail = empreinte, jamais le corps.
	if nom != "" {
		p.signaler(id, SignalModule, nom)
	}
	return true
}

// issueTor : code court du refus de composerTor (même vocabulaire que relayerTor).
func issueTor(err error) string {
	switch {
	case errors.Is(err, ErrSocksNonLocal):
		return "socks_non_local"
	case errors.Is(err, ErrPasTor):
		return "socks_pas_tor"
	case errors.Is(err, ErrSocks):
		return "connexion"
	}
	return "indisponible"
}

// capterModule : lit le corps (borné TailleMax), le range dans c2/modules/<sha>.bin ET le rend au clone en un seul
// passage ; jamais exécuté, jamais déposé dans le clone. Rend (nom relatif ou "", octets remis). Au-delà de
// ModulesMax modules, le corps est encore relayé mais n'est plus rangé.
func (p *Puits) capterModule(id string, clone io.Writer, corps io.Reader) (string, int64) {
	d := filepath.Join(p.dossier(id), "c2", "modules")
	garder := true
	p.mu.Lock()
	e := p.etats[id]
	p.mu.Unlock()
	if e != nil {
		p.mu.Lock()
		if e.modules >= ModulesMax {
			garder = false
		} else {
			e.modules++
		}
		p.mu.Unlock()
	}
	if !garder || os.MkdirAll(d, 0o750) != nil {
		n, _ := io.Copy(clone, io.LimitReader(corps, TailleMax))
		return "", n
	}
	tmp, err := os.CreateTemp(d, ".tmp-module-*")
	if err != nil {
		n, _ := io.Copy(clone, io.LimitReader(corps, TailleMax))
		return "", n
	}
	defer os.Remove(tmp.Name()) // retiré sauf renommage réussi
	h := sha256.New()
	n, _ := io.Copy(io.MultiWriter(clone, tmp, h), io.LimitReader(corps, TailleMax))
	tmp.Close()
	if n == 0 {
		return "", 0
	}
	som := hex.EncodeToString(h.Sum(nil))
	nom := filepath.Join("c2", "modules", som+".bin")
	cible := filepath.Join(p.dossier(id), nom)
	if _, err := os.Lstat(cible); err == nil { // déjà capté (même artefact) : on garde l'existant
		return nom, n
	}
	if err := os.Rename(tmp.Name(), cible); err != nil {
		return "", n
	}
	os.Chmod(cible, 0o640)
	return nom, n
}

// moduleRegulier : helper de test — ouvre un module capté sans suivre de lien.
func (p *Puits) moduleRegulier(id, nom string) (*os.File, error) {
	return os.OpenFile(filepath.Join(p.dossier(id), nom), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
