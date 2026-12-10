// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
)

// FTP côté clone : serveur minimal. Seul RETR d'un fichier est relayé (téléchargement passif) ; STOR, PORT et tout
// autre verbe de transfert vont au puits (journalisés, refusés). La connexion de données PASV vise un port haut de
// 10.101.0.1, que nft redirige vers l'acceptant (19999) : il la remet ici par SO_ORIGINAL_DST.

// IdentFTPMax : USER/PASS relayés au tiers seulement jusqu'à cette longueur.
const IdentFTPMax = 64

type attentePASV struct {
	conn chan net.Conn
	fini chan struct{}
}

func clePASV(client netip.Addr, port int) string { return client.String() + "/" + strconv.Itoa(port) }

func (p *Puits) prendrePASV(client netip.Addr, port int) *attentePASV {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := clePASV(client, port)
	a := p.pasv[k]
	delete(p.pasv, k)
	return a
}

func (p *Puits) ouvrirPASV(client netip.Addr) (int, *attentePASV) {
	n, _ := rand.Int(rand.Reader, big.NewInt(20000))
	port := 40000 + int(n.Int64())
	a := &attentePASV{conn: make(chan net.Conn, 1), fini: make(chan struct{})}
	p.mu.Lock()
	if len(p.pasv) < 1024 {
		p.pasv[clePASV(client, port)] = a
	}
	p.mu.Unlock()
	return port, a
}

func (p *Puits) oublierPASV(client netip.Addr, port int) {
	p.mu.Lock()
	delete(p.pasv, clePASV(client, port))
	p.mu.Unlock()
}

// cibleFTP : destination d'origine si elle n'est pas le puits lui-même (le DNS ment), sinon le dernier nom demandé.
func (p *Puits) cibleFTP(c net.Conn) string {
	client := adresseDe(c.RemoteAddr())
	if ap, err := p.OrigDst(c); err == nil {
		puits, _ := netip.ParseAddr(p.Adresse)
		if ap.Addr() != puits && !ap.Addr().IsLoopback() {
			return ap.Addr().String()
		}
	}
	return p.nomRecent(client)
}

func (p *Puits) servirFTP(c net.Conn) {
	id := p.Passage()
	client := adresseDe(c.RemoteAddr())
	hote := p.cibleFTP(c)
	r := bufio.NewReaderSize(c, 1024)
	rep := func(s string) { c.SetWriteDeadline(time.Now().Add(10 * time.Second)); io.WriteString(c, s+"\r\n") }
	rep("220 FTP pret")
	var user, pass, cwd = "anonymous", "anonymous", "/"
	var att *attentePASV
	attPort := 0
	var lu int64
	journalise := false
	defer func() {
		if att != nil {
			p.oublierPASV(client, attPort)
		}
		if !journalise {
			p.Journaliser(id, "ftp", hote, 21, lu, "puits")
		}
	}()
	for i := 0; i < 200; i++ {
		c.SetReadDeadline(time.Now().Add(60 * time.Second))
		ligne, err := r.ReadString('\n')
		lu += int64(len(ligne))
		if err != nil || len(ligne) > 512 {
			return
		}
		ligne = strings.TrimRight(ligne, "\r\n")
		verbe, arg, _ := strings.Cut(ligne, " ")
		switch strings.ToUpper(verbe) {
		case "USER":
			user = arg
			rep("331 Mot de passe")
		case "PASS":
			pass = arg
			rep("230 Connecte")
		case "SYST":
			rep("215 UNIX Type: L8")
		case "TYPE", "MODE", "STRU", "NOOP":
			rep("200 OK")
		case "PWD":
			rep(`257 "` + cwd + `"`)
		case "CWD":
			cwd = path.Clean(path.Join(cwd, arg))
			rep("250 OK")
		case "PASV", "EPSV":
			if att != nil {
				p.oublierPASV(client, attPort)
			}
			attPort, att = p.ouvrirPASV(client)
			if strings.EqualFold(verbe, "EPSV") {
				rep(fmt.Sprintf("229 Passif (|||%d|)", attPort))
			} else {
				a, _ := netip.ParseAddr(p.Adresse)
				b := a.As4()
				rep(fmt.Sprintf("227 Passif (%d,%d,%d,%d,%d,%d)", b[0], b[1], b[2], b[3], attPort>>8, attPort&0xff))
			}
		case "RETR":
			fichier := path.Clean(path.Join(cwd, arg))
			journalise = true
			dest := hote + fichier
			if att == nil {
				rep("425 Pas de connexion de donnees")
				p.Journaliser(id, "ftp", dest, 21, 0, "puits")
				continue
			}
			a := att
			att = nil
			// L'attente reste inscrite le temps que la connexion de données arrive (l'acceptant la retire).
			defer p.oublierPASV(client, attPort)
			// Identifiants transmis au tiers seulement s'ils sont courts (canal borné) ; sinon au puits.
			if id == HorsPassage || hote == "" || len(user) > IdentFTPMax || len(pass) > IdentFTPMax {
				p.Journaliser(id, "ftp", dest, 21, 0, "puits")
				rep("550 Indisponible")
				close(a.fini)
				continue
			}
			var ch *charge
			raison := ""
			switch {
			case !p.relaisAutorise(id, "ftp", hote, 21, fichier): // #4657 : hors session, jamais relayé
				raison = RaisonHorsSession
			case len(fichier) > CheminMax:
				raison = "chemin_long"
			case !p.reserver(id):
				raison = "quota"
			default:
				e := p.etat(id)
				var err error
				ch, err = p.relayer(context.Background(), id, e, func(ctx context.Context, out io.Writer) error {
					return p.telechargerFTP(ctx, e, out, hote, user, pass, fichier)
				})
				raison = raisonErreur(err)
			}
			if ch == nil {
				if ch = p.chargeCatalogue(id, fichier); ch == nil {
					if raison == RaisonHorsSession {
						p.JournaliserLigne(id, Ligne{Proto: "ftp", Dest: dest, Port: 21, Verdict: "puits", Raison: raison})
						rep("550 Indisponible")
						close(a.fini)
						continue
					}
					p.JournaliserLigne(id, Ligne{Proto: "ftp", Dest: dest, Port: 21, Verdict: "refuse", Raison: raison})
					close(a.fini)
					return // sans réponse
				}
				p.JournaliserLigne(id, Ligne{Proto: "ftp", Dest: dest, Port: 21, Octets: ch.taille, Verdict: "catalogue",
					Raison: raison + ";" + ch.nom})
			} else {
				p.Journaliser(id, "ftp", dest, 21, ch.taille, "relaye")
			}
			rep("150 Ouverture")
			select {
			case dc := <-a.conn:
				dc.SetWriteDeadline(time.Now().Add(DelaiRelais))
				io.Copy(dc, ch.f)
				dc.Close()
				rep("226 Transfert termine")
			case <-time.After(10 * time.Second):
				rep("425 Pas de connexion de donnees")
			}
			ch.fermer()
			close(a.fini)
		case "QUIT":
			rep("221 Au revoir")
			return
		default:
			// STOR, APPE, PORT, EPRT, SITE… : au puits, jamais relayé.
			rep("502 Non pris en charge")
		}
	}
}

// ftpLire : réponse (éventuellement multiligne) du serveur amont.
func ftpLire(r *bufio.Reader) (int, string, error) {
	var code int
	for i := 0; i < 50; i++ {
		l, err := r.ReadString('\n')
		if err != nil {
			return 0, "", err
		}
		if len(l) < 4 {
			continue
		}
		n, err := strconv.Atoi(l[:3])
		if err != nil {
			continue
		}
		if code == 0 {
			code = n
		}
		if n == code && l[3] == ' ' {
			return code, strings.TrimSpace(l), nil
		}
	}
	return 0, "", errors.New("réponse FTP trop longue")
}

// telechargerFTP : client FTP passif vers l'adresse vérifiée ; la connexion de données vise TOUJOURS la même adresse
// que le contrôle (l'adresse annoncée par PASV est ignorée : pas de rebond FTP).
func (p *Puits) telechargerFTP(ctx context.Context, e *etatPassage, out io.Writer, hote, user, pass, fichier string) error {
	ip, err := p.cible(ctx, e, hote)
	if err != nil {
		return err
	}
	cc, err := p.composer(ctx, ip, p.PortsAmont["ftp"])
	if err != nil {
		return err
	}
	defer cc.Close()
	if dl, ok := ctx.Deadline(); ok {
		cc.SetDeadline(dl)
	}
	r := bufio.NewReader(cc)
	cmd := func(s string, ok ...int) (string, error) {
		if s != "" {
			if strings.ContainsAny(s, "\r\n") {
				return "", ErrRefuse
			}
			io.WriteString(cc, s+"\r\n")
		}
		code, msg, err := ftpLire(r)
		if err != nil {
			return "", err
		}
		for _, o := range ok {
			if code == o {
				return msg, nil
			}
		}
		return "", fmt.Errorf("FTP %d", code)
	}
	if _, err := cmd("", 220); err != nil {
		return err
	}
	if _, err := cmd("USER "+user, 230, 331); err != nil {
		return err
	}
	if _, err := cmd("PASS "+pass, 230, 202); err != nil {
		return err
	}
	if _, err := cmd("TYPE I", 200); err != nil {
		return err
	}
	msg, err := cmd("PASV", 227)
	if err != nil {
		return err
	}
	o, f := strings.IndexByte(msg, '('), strings.IndexByte(msg, ')')
	if o < 0 || f < o {
		return ErrRefuse
	}
	ch := strings.Split(msg[o+1:f], ",")
	if len(ch) != 6 {
		return ErrRefuse
	}
	p1, _ := strconv.Atoi(ch[4])
	p2, _ := strconv.Atoi(ch[5])
	dc, err := p.composer(ctx, ip, p1<<8|p2)
	if err != nil {
		return err
	}
	defer dc.Close()
	if dl, ok := ctx.Deadline(); ok {
		dc.SetDeadline(dl)
	}
	if _, err := cmd("RETR "+fichier, 150, 125); err != nil {
		return err
	}
	_, err = io.Copy(out, dc)
	return err
}
