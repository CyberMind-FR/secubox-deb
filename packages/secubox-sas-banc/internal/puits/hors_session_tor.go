// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// Collecte hors session PAR TOR (#4666, constat gk6 du 13/12 : pensionnaire Mozi, collecte armée, 0 charge collectée,
// 21 non collectées, 3 437 GET du clone en « puits/hors_session » — les téléchargements vers d'autres nœuds Mozi
// infectés, absents de la session d'origine). Décision du propriétaire : les collecter, PAR TOR SEULEMENT.
//
// Portée : collecte armée pour CE passage (c2.json : relais actif en mode « transparent », geste collecte-armer ou
// [c2.relais_tor] mode transparent), sur le banc seulement (marqueur /etc/secubox/devicelab/banc, SurBanc), avec
// l'autorisation root du passage quand C2Autorise est posé (transparentPermis). HTTP seulement (GET sans corps, sans
// requête) : TFTP est en UDP (Tor ne le porte pas) et FTP exigerait un second circuit pour la voie de données.
// Destination : l'adresse que le robot a réellement visée (SO_ORIGINAL_DST), IPv4 publique (Permise).
// Sortie : SOCKS de Tor du relais, circuit isolé par destination (isolationTor). Tor en échec : connexion coupée, rien
// en clair, jamais de repli direct. La charge est rangée comme les autres (charges/<sha>.zip AES) et N'EST PAS remise
// au clone : collecte seule, le clone reçoit 404 comme avant.

const (
	HorsSessionMax           = 8        // téléchargements hors session tentés par Tor, par passage
	HorsSessionSimultanesMax = 2        // à la fois
	HorsSessionTailleMax     = 16 << 20 // octets par charge (16 Mio)
	HorsSessionDelai         = 60 * time.Second
	HorsSessionDestMax       = 4 // destinations (ip:port) distinctes par passage
	RaisonHorsSessionTor     = "hors_session_tor"
)

// horsSessionArme : vrai si la collecte hors session par Tor est armée pour ce passage et cette destination.
func (p *Puits) horsSessionArme(id string, dest netip.AddrPort, r *ReglageRelais) bool {
	return p.SurBanc && dest.Addr().Is4() && p.transparentPermis(id, dest, r)
}

// prendreHorsSession : réserve une place (bornes du passage) ; "" si prise, sinon la raison du refus. La place prise
// se rend par rendreHorsSession (simultanéité seulement : la tentative reste comptée).
func (p *Puits) prendreHorsSession(id string, dest netip.AddrPort) string {
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case e.hsTentatives >= HorsSessionMax:
		return "borne_tentatives"
	case !e.hsDest[dest] && len(e.hsDest) >= HorsSessionDestMax:
		return "borne_destinations"
	case e.hsEnCours >= HorsSessionSimultanesMax:
		return "borne_simultanes"
	}
	if e.hsDest == nil {
		e.hsDest = map[netip.AddrPort]bool{}
	}
	e.hsDest[dest] = true
	e.hsTentatives++
	e.hsEnCours++
	return ""
}

func (p *Puits) rendreHorsSession(id string) {
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.hsEnCours > 0 {
		e.hsEnCours--
	}
}

var errTropGrandHS = errors.New("charge hors session trop grande")

// collecterHorsSession : vrai si la requête relevait de la collecte hors session (réponse écrite : 404 ou coupure).
// Faux : collecte non armée pour ce passage/cette destination, le flux normal (puits/hors_session) reprend.
func (p *Puits) collecterHorsSession(w http.ResponseWriter, r *http.Request, id, hote, dest string, orig netip.AddrPort,
	origOk bool) bool {
	reg := p.reglageC2()
	if !origOk || reg.Relais == nil || !p.horsSessionArme(id, orig, reg.Relais) {
		return false
	}
	nom := nomFinal(r.URL.Path)
	ligne := Ligne{Proto: "http", Dest: dest, Port: int(orig.Port())}
	refuser := func(raison string) bool {
		ligne.Verdict, ligne.Raison = "refuse", RaisonHorsSessionTor+"_"+raison
		p.JournaliserLigne(id, ligne)
		p.journalPuits("puits : collecte hors session refusée (passage %s : %s)", id, raison)
		couper(w)
		return true
	}
	if !PortAmontAdmis(int(orig.Port())) { // jamais courriel ni autre port bas (relecture #4666)
		return refuser("port")
	}
	if !hoteValide(hote) {
		return refuser("hote")
	}
	if nom == "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.URL.Path) > CheminMax {
		return refuser("chemin")
	}
	if raison := p.prendreHorsSession(id, orig); raison != "" {
		return refuser(raison)
	}
	defer p.rendreHorsSession(id)
	e := p.etat(id)
	code := 0
	c, err := p.ranger(r.Context(), id, e, HorsSessionDelai, func(ctx context.Context, out io.Writer) error {
		var err error
		code, err = p.telechargerTor(ctx, out, reg.Relais.Socks, orig, hote, cheminNormal(r.URL.Path))
		if err == nil && code != http.StatusOK {
			return errCode
		}
		return err
	})
	switch {
	case errors.Is(err, errCode):
		return refuser("amont_http_" + strconv.Itoa(code))
	case errors.Is(err, errTropGrandHS) || errors.Is(err, ErrTropGrand):
		return refuser("trop_grand")
	case err != nil:
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			return refuser("delai")
		}
		return refuser("tor_" + issueTor(err))
	}
	c.fermer() // collecte seule : rien n'est remis au clone
	ligne.Verdict, ligne.Octets, ligne.Fichier = "relaye", c.taille, "charges/"+c.sha+".zip"
	ligne.Raison = RaisonHorsSessionTor + ";" + nom
	if c.connue {
		ligne.Raison = RaisonHorsSessionTor + "_deja_connue;" + nom
	}
	p.JournaliserLigne(id, ligne)
	http.Error(w, "introuvable", http.StatusNotFound)
	return true
}

// telechargerTor : GET http://<dest>/<chemin> par le SOCKS de Tor (circuit isolé par destination), sans redirection
// suivie, corps borné à HorsSessionTailleMax écrit en flux dans w. Rend le code HTTP (seul 200 produit une charge).
func (p *Puits) telechargerTor(ctx context.Context, w io.Writer, socks string, dest netip.AddrPort, hote,
	chemin string) (int, error) {
	if chemin == "" {
		return 0, ErrRefuse
	}
	amont, err := p.ComposerTor(ctx, socks, dest, isolationTor(dest))
	if err != nil {
		return 0, err
	}
	defer amont.Close()
	if dl, ok := ctx.Deadline(); ok {
		amont.SetDeadline(dl)
	}
	utilise := false
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if utilise { // une seule connexion : jamais une seconde sortie hors du circuit vérifié
				return nil, ErrRefuse
			}
			utilise = true
			return amont, nil
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
	}
	u := &url.URL{Scheme: "http", Host: dest.String(), Path: chemin}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, ErrRefuse
	}
	if hote != "" && hote != dest.Addr().String() {
		req.Host = hote
	}
	req.Header = http.Header{"User-Agent": {AgentFixe}, "Accept": {"*/*"}}
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	if resp.ContentLength > HorsSessionTailleMax {
		return 0, errTropGrandHS
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, HorsSessionTailleMax+1))
	if err != nil {
		return 0, err
	}
	if n > HorsSessionTailleMax {
		return 0, errTropGrandHS
	}
	return http.StatusOK, nil
}

// hoteValide : Host envoyé par le clone — vide (adresse nue), nom DNS valide ou IPv4 littérale, 253 caractères au plus.
func hoteValide(h string) bool {
	if h == "" {
		return true
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Is4()
	}
	return nomValide(h)
}
