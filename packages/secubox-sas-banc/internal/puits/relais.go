// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type cleConn struct{}

// RedirectionsMax : redirections suivies dans une même charge (même contrôle à chaque saut).
const RedirectionsMax = 5

// Ce qui sort vers le tiers est borné et normalisé : User-Agent fixe, aucun en-tête du clone, chemin+requête bornés.
const (
	AgentFixe = "Wget/1.21"
	CheminMax = 1024
)

// telechargerHTTP : GET vers schema://hote:port/chemin, adresse vérifiée à chaque saut, écrit EN FLUX dans w.
// Rend le code HTTP final (seul 200 produit une charge).
// Chaque redirection est revérifiée contre relais-autorise.json (schéma, hôte, port, chemin complet, sans requête) :
// un serveur autorisé ne peut pas renvoyer le puits vers un tiers que la session n'a jamais nommé.
func (p *Puits) telechargerHTTP(ctx context.Context, id string, e *etatPassage, w io.Writer, schema, hote string, port int, chemin string) (int, error) {
	for saut := 0; saut <= RedirectionsMax; saut++ {
		if schema != "http" && schema != "https" || len(chemin) > CheminMax || !strings.HasPrefix(chemin, "/") {
			return 0, ErrRefuse
		}
		ip, err := p.cible(ctx, e, hote)
		if err != nil {
			return 0, err
		}
		tr := &http.Transport{
			Proxy: nil,
			// Connexion à l'adresse VÉRIFIÉE, jamais au nom (pas de rebinding entre contrôle et connect).
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return p.composer(ctx, ip, port) },
			// Charge hostile de toute façon : l'authenticité du serveur n'apporte rien (souvent IP nue ou autosigné).
			TLSClientConfig:        &tls.Config{ServerName: hote, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec
			DisableKeepAlives:      true,
			DisableCompression:     true,
			TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
			ResponseHeaderTimeout:  15 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
		}
		u := &url.URL{Scheme: schema, Host: net.JoinHostPort(hote, strconv.Itoa(port)), Path: "/"}
		if (schema == "http" && port == 80) || (schema == "https" && port == 443) {
			u.Host = hote
		}
		if pu, err := url.ParseRequestURI(chemin); err == nil {
			u.Path, u.RawPath, u.RawQuery = pu.Path, pu.RawPath, pu.RawQuery
		} else {
			return 0, ErrRefuse
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return 0, ErrRefuse
		}
		req.Header = http.Header{"User-Agent": {AgentFixe}, "Accept": {"*/*"}}
		cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := cl.Do(req)
		if err != nil {
			return 0, err
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
			loc, err := u.Parse(resp.Header.Get("Location"))
			resp.Body.Close()
			if err != nil || loc.User != nil || loc.RawQuery != "" || loc.ForceQuery || loc.Fragment != "" {
				return 0, ErrRefuse
			}
			portLogique := map[string]int{"http": 80, "https": 443}[loc.Scheme]
			port = p.PortsAmont[loc.Scheme]
			if loc.Port() != "" {
				port, _ = strconv.Atoi(loc.Port())
				if !PortAmontAdmis(port) {
					return 0, ErrRefuse
				}
				portLogique = port
			}
			if !p.relaisAutorise(id, loc.Scheme, loc.Hostname(), portLogique, loc.Path) {
				return 0, ErrRefuse
			}
			schema, hote, chemin = loc.Scheme, loc.Hostname(), (&url.URL{Path: cheminNormal(loc.Path)}).EscapedPath()
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, nil
		}
		if resp.ContentLength > TailleMax {
			return 0, ErrTropGrand
		}
		_, err = io.Copy(w, resp.Body)
		return http.StatusOK, err
	}
	return 0, ErrRefuse
}

// couper : la requête reste sans réponse (quota, taille, adresse refusée) : connexion fermée sans rien remettre.
func couper(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			c.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
}

var errCode = errors.New("code amont")

// gestionnaire : HTTP (schema "http") ou HTTPS terminé par le puits (schema "https").
func (p *Puits) gestionnaire(schema string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := p.Passage()
		hote := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(hote); err == nil {
			hote = h
		}
		hote = strings.Trim(hote, "[]")
		if hote == "" && r.TLS != nil {
			hote = strings.ToLower(r.TLS.ServerName)
		}
		portDefaut := map[string]int{"http": 80, "https": 443}[schema]
		portOrig, portAmont := portDefaut, p.PortsAmont[schema]
		var origAP netip.AddrPort
		var origOk bool
		if c, ok := r.Context().Value(cleConn{}).(net.Conn); ok {
			if ap, err := p.OrigDst(c); err == nil && !p.estLePuits(ap) {
				origAP, origOk = ap, true
				portOrig = int(ap.Port())
				if portOrig != portDefaut && PortAmontAdmis(portOrig) {
					portAmont = portOrig // ex. 8080 : la charge est demandée au bon port
				}
				if hote == "" {
					hote = ap.Addr().String()
				}
			}
		}
		dest := hote + r.URL.RequestURI()
		// Tout ce qui n'est pas un GET sans corps va au puits : jamais relayé (pas d'exfiltration).
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			if p.emulerIothunt(w, r, id, schema, dest, portOrig) { // #4661 : jamais relayé non plus
				return
			}
			n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
			p.Journaliser(id, schema, r.Method+" "+dest, portOrig, n, "puits")
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "OK\n")
			return
		}
		// SBX Vivarium V1b (#4663) : /agent/install et /agent/agent.sh servis du catalogue (armé) ou relayés par Tor
		// (vivant) ; jamais par défaut. Faux => flux normal (404 hors catalogue, comme #4661).
		if p.servirIothunt(w, r, id, schema, dest, portOrig, origAP, origOk) {
			return
		}
		if id == HorsPassage || hote == "" {
			p.Journaliser(id, schema, dest, portOrig, 0, "puits")
			http.Error(w, "indisponible", http.StatusServiceUnavailable)
			return
		}
		// La place est prise AVANT toute résolution : chaque tentative, même refusée, compte dans les 5.
		remettre := func(raison string) {
			if c := p.chargeCatalogue(id, r.URL.Path); c != nil {
				defer c.fermer()
				p.JournaliserLigne(id, Ligne{Proto: schema, Dest: dest, Port: portOrig, Octets: c.taille,
					Verdict: "catalogue", Raison: raison + ";" + c.nom})
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", strconv.FormatInt(c.taille, 10))
				io.Copy(w, c.f)
				return
			}
			p.JournaliserLigne(id, Ligne{Proto: schema, Dest: dest, Port: portOrig, Verdict: "refuse", Raison: raison})
			couper(w)
		}
		// #4657 : seuls les téléchargements nommés par la session sont relayés ; le reste reste au puits.
		requete := r.URL.RawQuery != "" || r.URL.ForceQuery
		if requete || !p.relaisAutorise(id, schema, hote, portOrig, r.URL.Path) {
			if p.emulerIothunt(w, r, id, schema, dest, portOrig) { // #4661 : réponse inerte au lieu du 404
				return
			}
			if c := p.chargeCatalogue(id, r.URL.Path); c != nil {
				c.fermer()
				remettre(RaisonHorsSession)
				return
			}
			// #4666 : collecte armée sur le banc — le téléchargement hors session part PAR TOR (jamais en clair).
			if schema == "http" && !requete && p.collecterHorsSession(w, r, id, hote, dest, origAP, origOk) {
				return
			}
			p.JournaliserLigne(id, Ligne{Proto: schema, Dest: dest, Port: portOrig, Verdict: "puits", Raison: RaisonHorsSession})
			http.Error(w, "introuvable", http.StatusNotFound)
			return
		}
		if len(r.URL.RequestURI()) > CheminMax {
			remettre("chemin_long")
			return
		}
		if !p.reserver(id) {
			remettre("quota")
			return
		}
		e := p.etat(id)
		code := 0
		c, err := p.relayer(r.Context(), id, e, func(ctx context.Context, out io.Writer) error {
			var err error
			// Seul le chemin normalisé de la liste part à l'amont : ni requête, ni chemin brut de la charge.
			code, err = p.telechargerHTTP(ctx, id, e, out, schema, hote, portAmont, (&url.URL{Path: cheminNormal(r.URL.Path)}).EscapedPath())
			if err == nil && code != http.StatusOK {
				return errCode
			}
			return err
		})
		if errors.Is(err, errCode) {
			if p.chargeCatalogue(id, r.URL.Path) != nil {
				remettre("amont_http_" + strconv.Itoa(code))
				return
			}
			p.JournaliserLigne(id, Ligne{Proto: schema, Dest: dest, Port: portOrig, Verdict: "relaye",
				Raison: "amont_http_" + strconv.Itoa(code)})
			w.WriteHeader(code)
			return
		}
		if err != nil {
			remettre(raisonErreur(err))
			return
		}
		defer c.fermer()
		p.Journaliser(id, schema, dest, portOrig, c.taille, "relaye")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(c.taille, 10))
		io.Copy(w, c.f)
	})
}

// estLePuits : SO_ORIGINAL_DST rend l'écouteur lui-même quand le flux n'a pas été redirigé.
func (p *Puits) estLePuits(ap netip.AddrPort) bool {
	for _, a := range p.Lies {
		if a.String() == ap.String() {
			return true
		}
	}
	return false
}

func (p *Puits) serveurHTTP(schema string) *http.Server {
	return &http.Server{
		Handler:           p.gestionnaire(schema),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				c = tc.NetConn()
			}
			if cp, ok := c.(*connPrefixe); ok {
				c = cp.Conn // GET reçu sur l'écouteur « autre » (http_haut.go)
			}
			if cb, ok := c.(*connBornee); ok {
				c = cb.Conn // SO_ORIGINAL_DST se lit sur la socket TCP réelle
			}
			return context.WithValue(ctx, cleConn{}, c)
		},
		ErrorLog: nil,
	}
}

var errOrigDst = errors.New("destination d'origine inconnue")
