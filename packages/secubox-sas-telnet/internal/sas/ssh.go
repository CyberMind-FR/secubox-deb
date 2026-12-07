// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Frontal SSH du sas (#4509). Même émulateur BusyBox SIMULÉ, mêmes plafonds, même journal que le telnet.
//
// Rien n'est exécuté, rien ne sort : seul le côté SERVEUR de golang.org/x/crypto/ssh est utilisé (aucun appel
// client, test dans internal/garde). Redirections de ports, agent, X11 et sous-systèmes (sftp) sont REFUSÉS et
// consignés. Clé publique : toujours refusée, empreinte notée. La clé d'hôte est celle du leurre (/cle), jamais
// celle de l'hôte.
package sas

import (
	"bufio"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/arriereplan"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/conf"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/decor"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/journal"
)

// Bornes propres au SSH.
const (
	VersionSSH   = "SSH-2.0-dropbear_2019.78"
	MaxEssaisSSH = 6
	// MaxSessionsSSH : la fenêtre d'un canal x/crypto/ssh peut retenir 2 Mio ; 8 sessions tiennent sous le cgroup.
	MaxSessionsSSH   = 8
	MaxCommandeExec  = 64 * 1024
	MaxRefusJournal  = 32
	MaxCleFichier    = 16 * 1024
	ProtocoleSSH     = "ssh"
	cleEd25519       = "ssh_host_ed25519_key"
	cleRSA           = "ssh_host_rsa_key"
	tailleRSA        = 2048
	motifRefusCanal  = "administratively prohibited"
	motifRefusSessio = "une seule session par connexion"
)

var errRefus = errors.New("refusé")

// DelaiPoignee : poignée de main et authentification bornées (variable pour les tests).
var DelaiPoignee = 20 * time.Second

// prendreSSH : plafond propre au SSH, en plus du plafond commun (prendre).
func (s *Serveur) prendreSSH() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activesSSH >= MaxSessionsSSH {
		return false
	}
	s.activesSSH++
	return true
}

func (s *Serveur) rendreSSH() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activesSSH--
}

// ChargerCles lit les clés d'hôte DU LEURRE dans dossier, et les génère au premier démarrage (0600, O_EXCL,
// sans suivre de lien). Le dossier est un montage du conteneur : la clé de l'hôte n'y est jamais.
func ChargerCles(dossier string) ([]ssh.Signer, error) {
	var out []ssh.Signer
	for _, k := range []struct {
		nom string
		gen func() (crypto.PrivateKey, error)
	}{
		{cleEd25519, func() (crypto.PrivateKey, error) { _, p, err := ed25519.GenerateKey(rand.Reader); return p, err }},
		{cleRSA, func() (crypto.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, tailleRSA) }},
	} {
		chemin := filepath.Join(dossier, k.nom)
		b, err := lireCle(chemin)
		if errors.Is(err, os.ErrNotExist) {
			if b, err = genererCle(chemin, k.gen); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		}
		sg, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, err
		}
		out = append(out, sg)
	}
	return out, nil
}

func lireCle(chemin string) ([]byte, error) {
	f, err := os.OpenFile(chemin, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("clé d'hôte : fichier ordinaire 0600 attendu")
	}
	return io.ReadAll(io.LimitReader(f, MaxCleFichier))
}

func genererCle(chemin string, gen func() (crypto.PrivateKey, error)) ([]byte, error) {
	pk, err := gen()
	if err != nil {
		return nil, err
	}
	blk, err := ssh.MarshalPrivateKey(pk, "sas")
	if err != nil {
		return nil, err
	}
	b := pem.EncodeToMemory(blk)
	// Écriture complète dans un fichier temporaire, puis renommage : une coupure ne laisse jamais une clé tronquée
	// qui bloquerait le faux SSH pour toujours.
	tmp := chemin + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(tmp, chemin)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return b, nil
}

// connBornee : chaque lecture porte son délai (inactivité, poignée de main, durée) ; la première donnée reçue ouvre
// le fichier de capture (une sonde muette ne laisse rien).
type connBornee struct {
	net.Conn
	maint      func() time.Time
	inactivite time.Duration
	fin        time.Time
	limite     atomic.Int64 // UnixNano ; 0 = fin
	premier    func()
	une        sync.Once
	delai      atomic.Bool
}

func (c *connBornee) Read(b []byte) (int, error) {
	d := c.maint().Add(c.inactivite)
	if d.After(c.fin) {
		d = c.fin
	}
	if l := c.limite.Load(); l != 0 && time.Unix(0, l).Before(d) {
		d = time.Unix(0, l)
	}
	_ = c.Conn.SetReadDeadline(d)
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.une.Do(c.premier)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		c.delai.Store(true)
	}
	return n, err
}

// configSSH : algorithmes anciens admis (vieux robots) en plus des modernes ; rien n'est secret ici.
func configSSH() ssh.Config {
	return ssh.Config{
		KeyExchanges: []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
			"ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1",
			"diffie-hellman-group1-sha1"},
		Ciphers: []string{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com",
			"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-cbc", "3des-cbc"},
	}
}

// ServirSSH traite une connexion SSH jusqu'à sa fin.
func (s *Serveur) ServirSSH(c net.Conn, cles []ssh.Signer) {
	defer c.Close()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("sbx-sas-telnetd: ssh : panique d'une session, session close")
		}
	}()
	if !s.prendreSSH() {
		return
	}
	defer s.rendreSSH()
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil || len(cles) == 0 {
		return
	}
	src := ap.Addr().Unmap()
	debut := s.Maint()
	fin := debut.Add(s.Conf.DureeMax)
	_ = c.SetDeadline(fin)
	if !s.prendre(src) {
		return
	}
	defer s.rendre(src)

	id := debut.UTC().Format("20060102T150405Z") + "-" + identifiant()
	w := &paresseux{ouvrir: func() io.WriteCloser {
		if s.Capture == "" {
			return rien{}
		}
		f, err := s.Ouvrir(id + ".jsonl")
		if err != nil {
			return rien{}
		}
		return f
	}}
	var verrouW sync.Mutex
	j := journal.Nouveau(ecrivainSur{w: w, mu: &verrouW}, id, MaxJournal)
	defer func() { verrouW.Lock(); w.Close(); verrouW.Unlock() }()
	j.Maint = s.Maint
	if !src.IsGlobalUnicast() || src.IsPrivate() {
		j.Test = true
	}
	nomDecor := s.Conf.DecorFixe()
	if s.Decors != nil {
		nomDecor = s.Decors.Pour(src.String())
	}
	dec := decor.Lire(nomDecor)
	j.Ecrire(journal.Evenement{Type: "debut", Src: src.String(), SrcPort: int(ap.Port()), Decor: dec.Nom, Protocole: ProtocoleSSH})

	var mu sync.Mutex
	motif := "fermeture"
	poser := func(m string) { mu.Lock(); motif = m; mu.Unlock() }
	cn := &connBornee{Conn: c, maint: s.Maint, inactivite: s.Conf.Inactivite, fin: fin,
		premier: func() { verrouW.Lock(); w.activer(); verrouW.Unlock() }}
	cn.limite.Store(debut.Add(DelaiPoignee).UnixNano())
	defer func() {
		mu.Lock()
		m := motif
		mu.Unlock()
		if cn.delai.Load() && m == "fermeture" {
			m = "delai"
		}
		j.Ecrire(journal.Evenement{Type: "fin", Motif: m})
	}()

	var refus atomic.Int32
	noterRefus := func(quoi, detail string) {
		if refus.Add(1) <= MaxRefusJournal {
			j.Ecrire(journal.Evenement{Type: "refus", Motif: quoi, Commande: detail})
		}
	}
	var connecte atomic.Bool
	auth := func(m ssh.ConnMetadata, methode, mdp string) (*ssh.Permissions, error) {
		u := m.User()
		ok := u != "" && (s.accepter(src, u) || (s.Conf.Mode == conf.ModeBanzai && CouplesCourants[u+"/"+mdp]))
		j.Ecrire(journal.Evenement{Type: "login", Utilisateur: u, MotDePasse: mdp, Accepte: ok, Methode: methode,
			Client: string(m.ClientVersion())})
		if ok {
			connecte.Store(true)
			return nil, nil
		}
		s.Pause(time.Duration(300+aleatoire(700)) * time.Millisecond)
		return nil, errRefus
	}
	cfg := &ssh.ServerConfig{Config: configSSH(), ServerVersion: VersionSSH, MaxAuthTries: MaxEssaisSSH,
		PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			return auth(m, "password", string(p))
		},
		KeyboardInteractiveCallback: func(m ssh.ConnMetadata, q ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			r, err := q(m.User(), "", []string{"Password: "}, []bool{false})
			if err != nil || len(r) != 1 {
				return nil, errRefus
			}
			return auth(m, "keyboard-interactive", r[0])
		},
		// Clé publique : jamais acceptée (on ne connaît aucune clé), empreinte consignée.
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			j.Ecrire(journal.Evenement{Type: "login", Utilisateur: m.User(), Methode: "publickey",
				Cle: k.Type() + " " + ssh.FingerprintSHA256(k), Client: string(m.ClientVersion())})
			return nil, errRefus
		},
	}
	for _, k := range cles {
		cfg.AddHostKey(k)
	}
	sc, canaux, globales, err := ssh.NewServerConn(cn, cfg)
	if err != nil {
		if connecte.Load() {
			poser("poignee")
		} else {
			poser("login_refuse")
		}
		return
	}
	defer sc.Close()
	cn.limite.Store(0)

	go func() {
		for r := range globales {
			if r.Type == "tcpip-forward" || r.Type == "cancel-tcpip-forward" || r.Type == "streamlocal-forward@openssh.com" {
				noterRefus(r.Type, "")
			}
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()

	servi := false
	for nc := range canaux {
		t := nc.ChannelType()
		if t != "session" {
			noterRefus(t, cibleCanal(t, nc.ExtraData()))
			_ = nc.Reject(ssh.Prohibited, motifRefusCanal)
			continue
		}
		if servi {
			noterRefus("session_supplementaire", "")
			_ = nc.Reject(ssh.ResourceShortage, motifRefusSessio)
			continue
		}
		servi = true
		ch, reqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			poser(s.canal(ch, reqs, dec, j, noterRefus))
			_ = sc.Close()
		}()
	}
}

// ecrivainSur : le journal peut être écrit par plusieurs goroutines (requêtes globales, canal) ; le paresseux non.
type ecrivainSur struct {
	w  *paresseux
	mu *sync.Mutex
}

func (e ecrivainSur) Write(b []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.w.Write(b)
}

// cibleCanal : cible d'une redirection demandée, en TEXTE seulement (jamais suivie ni proposée en indicateur).
func cibleCanal(t string, extra []byte) string {
	if t != "direct-tcpip" && t != "forwarded-tcpip" {
		return ""
	}
	var d struct {
		Hote     string
		Port     uint32
		OrigHote string
		OrigPort uint32
	}
	if ssh.Unmarshal(extra, &d) != nil {
		return ""
	}
	return journal.Assainir(d.Hote, 255) + ":" + itoaU(d.Port)
}

func itoaU(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

type ordre struct {
	exec  string
	shell bool
}

// canal sert l'unique session : requêtes (pty, env, shell, exec ; refus du reste), puis l'émulateur. Rend le motif.
func (s *Serveur) canal(ch ssh.Channel, reqs <-chan *ssh.Request, dec decor.Decor, j *journal.Journal, refus func(string, string)) string {
	defer ch.Close()
	var pty, lance atomic.Bool
	ordres := make(chan ordre, 1)
	go func() {
		for r := range reqs {
			ok := false
			switch r.Type {
			case "pty-req":
				pty.Store(true)
				ok = true
			case "env", "window-change":
				ok = true
			case "shell", "exec":
				if lance.CompareAndSwap(false, true) {
					o := ordre{shell: r.Type == "shell"}
					if !o.shell {
						var p struct{ Commande string }
						if ssh.Unmarshal(r.Payload, &p) != nil {
							lance.Store(false)
							break
						}
						if len(p.Commande) > MaxCommandeExec {
							p.Commande = p.Commande[:MaxCommandeExec]
						}
						o.exec = p.Commande
					}
					ok = true
					ordres <- o
				}
			case "subsystem":
				var p struct{ Nom string }
				_ = ssh.Unmarshal(r.Payload, &p)
				refus("subsystem", journal.Assainir(p.Nom, 64))
			case "x11-req", "auth-agent-req@openssh.com":
				refus(r.Type, "")
			}
			if r.WantReply {
				_ = r.Reply(ok, nil)
			}
		}
	}()
	var o ordre
	select {
	case o = <-ordres:
	case <-time.After(s.Conf.Inactivite):
		return "delai"
	}
	sh, err := arriereplan.Ouvrir(s.Conf.ArrierePlan, dec.Nom)
	if err != nil {
		return "arriere_plan_indisponible"
	}
	statut := func() {
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	}
	n := 0
	jouer := func(ligne string) (string, bool) {
		n++
		r := sh.Executer(ligne)
		j.Ecrire(journal.Evenement{Type: "commande", Commande: ligne, Reponse: r.Sortie, IoC: r.IoC})
		return r.Sortie, r.Fermer
	}
	if !o.shell {
		// exec : chaque ligne de la commande passe par l'émulateur (documents en ligne compris).
		for _, l := range strings.Split(strings.ReplaceAll(o.exec, "\r\n", "\n"), "\n") {
			if n >= s.Conf.CommandesMax {
				return "commandes_max"
			}
			if strings.TrimSpace(l) == "" && sh.Invite() == "# " {
				continue
			}
			sortie, fermer := jouer(l)
			if _, err := ch.Write([]byte(strings.ReplaceAll(sortie, "\r\n", "\n"))); err != nil {
				return "fermeture"
			}
			if fermer {
				break
			}
		}
		if sh.Invite() != "# " && n < s.Conf.CommandesMax {
			// Document en ligne resté ouvert à la fin de l'exec : son corps est capté quand même.
			n++
			r := sh.Clore()
			j.Ecrire(journal.Evenement{Type: "commande", Commande: "(fin implicite du document en ligne)", Reponse: r.Sortie, IoC: r.IoC})
		}
		statut()
		return "exec"
	}
	nl := "\r\n"
	if !pty.Load() {
		nl = "\n"
	}
	if _, err := ch.Write([]byte(strings.ReplaceAll("\r\n"+dec.BusyBox+"\r\n\r\n", "\r\n", nl) + sh.Invite())); err != nil {
		return "fermeture"
	}
	l := &lecteurCanal{r: bufio.NewReaderSize(ch, 4096), w: ch, echo: pty.Load(), max: 4096}
	for n < s.Conf.CommandesMax {
		ligne, err := l.Ligne()
		if err != nil {
			return "fermeture"
		}
		if strings.TrimSpace(ligne) == "" && sh.Invite() == "# " {
			if _, err := ch.Write([]byte(sh.Invite())); err != nil {
				return "fermeture"
			}
			continue
		}
		sortie, fermer := jouer(ligne)
		if fermer {
			statut()
			return "sortie"
		}
		if _, err := ch.Write([]byte(strings.ReplaceAll(sortie, "\r\n", nl) + sh.Invite())); err != nil {
			return "fermeture"
		}
	}
	return "commandes_max"
}

// lecteurCanal : lignes bornées ; avec un pty, écho et effacement comme un vrai terminal.
type lecteurCanal struct {
	r    *bufio.Reader
	w    io.Writer
	echo bool
	max  int
	cr   bool
}

func (l *lecteurCanal) ecrire(t string) {
	if l.echo {
		_, _ = l.w.Write([]byte(t))
	}
}

// Ligne rend la ligne suivante, sans fin de ligne.
func (l *lecteurCanal) Ligne() (string, error) {
	buf := make([]byte, 0, 128)
	for {
		b, err := l.r.ReadByte()
		if err != nil {
			if len(buf) > 0 && err == io.EOF {
				return string(buf), nil
			}
			return string(buf), err
		}
		cr := l.cr
		l.cr = false
		switch {
		case b == '\n' && cr:
			continue // \r\n : déjà rendue au \r
		case b == '\r' || b == '\n':
			l.cr = b == '\r'
			l.ecrire("\r\n")
			return string(buf), nil
		case b == 0x7f || b == 0x08:
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
				l.ecrire("\b \b")
			}
		case b == 0x03:
			l.ecrire("^C\r\n")
			return "", nil
		case b == 0x04:
			if len(buf) == 0 {
				return "", io.EOF
			}
		case b < 0x20 && b != '\t':
		default:
			if len(buf) < l.max {
				buf = append(buf, b)
				l.ecrire(string([]byte{b}))
			}
		}
	}
}
