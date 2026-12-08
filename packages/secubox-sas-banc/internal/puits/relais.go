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
	"net/url"
	"strconv"
	"strings"
	"time"
)

type cleConn struct{}

// RedirectionsMax : redirections suivies dans une même charge (même contrôle à chaque saut).
const RedirectionsMax = 5

// telechargerHTTP : GET vers schema://hote/chemin, adresse vérifiée à chaque saut, au débit du passage, ≤ TailleMax.
// Rend (code, corps, url finale).
func (p *Puits) telechargerHTTP(ctx context.Context, e *etatPassage, schema, hote string, port int, chemin, agent string) (int, []byte, error) {
	for saut := 0; saut <= RedirectionsMax; saut++ {
		if schema != "http" && schema != "https" {
			return 0, nil, ErrRefuse
		}
		ip, err := p.cible(ctx, hote)
		if err != nil {
			return 0, nil, err
		}
		tr := &http.Transport{
			Proxy: nil,
			// Connexion à l'adresse VÉRIFIÉE, jamais au nom (pas de rebinding entre contrôle et connect).
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return p.composer(ctx, ip, port) },
			// Charge hostile de toute façon : l'authenticité du serveur n'apporte rien (souvent IP nue ou autosigné).
			TLSClientConfig:        &tls.Config{ServerName: hote, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec
			DisableKeepAlives:      true,
			ForceAttemptHTTP2:      false,
			TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
			ResponseHeaderTimeout:  15 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
		}
		u := &url.URL{Scheme: schema, Host: net.JoinHostPort(hote, strconv.Itoa(port)), Path: "/"}
		if pu, err := url.Parse(chemin); err == nil && strings.HasPrefix(chemin, "/") {
			u.Path, u.RawPath, u.RawQuery = pu.Path, pu.RawPath, pu.RawQuery
		}
		if (schema == "http" && port == 80) || (schema == "https" && port == 443) {
			u.Host = hote
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return 0, nil, ErrRefuse
		}
		if agent == "" {
			agent = "Wget"
		}
		req.Header.Set("User-Agent", agent)
		req.Header.Set("Accept", "*/*")
		cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := cl.Do(req)
		if err != nil {
			return 0, nil, err
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
			loc, err := u.Parse(resp.Header.Get("Location"))
			resp.Body.Close()
			if err != nil || loc.User != nil {
				return 0, nil, ErrRefuse
			}
			schema, hote, chemin = loc.Scheme, loc.Hostname(), loc.RequestURI()
			port = p.PortsAmont[schema]
			if loc.Port() != "" {
				port, _ = strconv.Atoi(loc.Port())
				if !PortAmontAdmis(port) {
					return 0, nil, ErrRefuse
				}
			}
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, nil, nil
		}
		if resp.ContentLength > TailleMax {
			return 0, nil, ErrTropGrand
		}
		corps, err := lireBorne(ctx, resp.Body, e.debit, TailleMax)
		return http.StatusOK, corps, err
	}
	return 0, nil, ErrRefuse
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
		portOrig := map[string]int{"http": 80, "https": 443}[schema]
		if c, ok := r.Context().Value(cleConn{}).(net.Conn); ok {
			if ap, err := origDst(c); err == nil {
				portOrig = int(ap.Port())
				if hote == "" {
					hote = ap.Addr().String()
				}
			}
		}
		dest := hote + r.URL.RequestURI()
		// Tout ce qui n'est pas un GET sans corps va au puits : jamais relayé (pas d'exfiltration).
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
			p.Journaliser(id, schema, r.Method+" "+dest, portOrig, n, "puits")
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "OK\n")
			return
		}
		if id == HorsPassage {
			p.Journaliser(id, schema, dest, portOrig, 0, "puits")
			http.Error(w, "indisponible", http.StatusServiceUnavailable)
			return
		}
		if hote == "" {
			p.Journaliser(id, schema, dest, portOrig, 0, "puits")
			http.NotFound(w, r)
			return
		}
		ctx, annule := context.WithTimeout(r.Context(), DelaiRelais)
		defer annule()
		// Cible privée ou irrésoluble : refusée sans consommer le quota (revérifiée à chaque saut et au connect).
		if _, err := p.cible(ctx, hote); err != nil || !p.reserver(id) {
			p.Journaliser(id, schema, dest, portOrig, 0, "refuse")
			couper(w)
			return
		}
		code, corps, err := p.telechargerHTTP(ctx, p.etat(id), schema, hote, p.PortsAmont[schema], r.URL.RequestURI(), r.UserAgent())
		if err != nil {
			p.Journaliser(id, schema, dest, portOrig, 0, "refuse")
			couper(w)
			return
		}
		if code != http.StatusOK {
			p.Journaliser(id, schema, dest, portOrig, 0, "relaye")
			w.WriteHeader(code)
			return
		}
		if _, err := p.ranger(id, corps); err != nil {
			p.Journaliser(id, schema, dest, portOrig, 0, "refuse")
			couper(w)
			return
		}
		p.Journaliser(id, schema, dest, portOrig, int64(len(corps)), "relaye")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(corps)))
		w.Write(corps)
	})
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
			return context.WithValue(ctx, cleConn{}, c)
		},
		ErrorLog: nil,
	}
}

var errOrigDst = errors.New("destination d'origine inconnue")
