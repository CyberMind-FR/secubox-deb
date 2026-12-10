// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Écouteur de canal C2 (#4650, port 19998, drapeau -canal-c2). Même motif que l'acceptant (19999) mais :
//   - le dialogue est enregistré en TEXTE, NON TRONQUÉ, dans c2/<base>.canal.txt à côté de l'.echange.json (borné à
//     64 × 512 octets) : l'échange est borné par la boucle de lecture (acceptantMax, ou octets_max du relais) ;
//   - l'entête TLS (0x16 0x03) du client marque le canal « chiffre » (échange.canal) ; sinon « clair » ;
//   - c'est le SEUL écouteur qui peut relayer vers Tor (traiterC2 canal=true) ; le 19999 ne relaie jamais.

const (
	EnteteTLS    = "\x16\x03"
	CanalClair   = "clair"
	CanalChiffre = "chiffre"
)

func (p *Puits) servirCanalC2(ln net.Listener) {
	p.accepter(ln, func(c net.Conn) {
		dest, port := "inconnu", 0
		if ap, err := p.OrigDst(c); err == nil {
			dest, port = ap.Addr().String(), int(ap.Port())
		}
		p.traiterC2(c, c, dest, port, true)
	})
}

// detecterTLS : lit les deux premiers octets du clone (brièvement : un C2 « serveur d'abord » n'en envoie pas),
// marque l'échange « chiffre » s'ils forment un début de poignée de main TLS, et les rend au flux.
func (c *conversation) detecterTLS(conn net.Conn, flux io.Reader, echeance time.Time) io.Reader {
	tete := make([]byte, len(EnteteTLS))
	conn.SetReadDeadline(time.Now().Add(triDelai))
	n, _ := io.ReadFull(conn, tete)
	conn.SetReadDeadline(echeance) // jamais effacée : un client muet ou goutte-à-goutte ne garde pas sa place
	tete = tete[:n]
	if string(tete) == EnteteTLS {
		c.mu.Lock()
		c.e.Canal = CanalChiffre
		c.mu.Unlock()
	}
	return io.MultiReader(strings.NewReader(string(tete)), flux)
}

// ouvrirCanal : c2/<base>.canal.txt (création exclusive, jamais un lien suivi), mode 0640.
func (c *conversation) ouvrirCanal(dossierPassage, base string) *os.File {
	nom := strings.TrimSuffix(base, ".bin") + ".canal.txt"
	f, err := os.OpenFile(filepath.Join(dossierPassage, nom), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return nil
	}
	c.mu.Lock()
	c.txt = f
	c.mu.Unlock()
	c.journal = orJournal(c.journal)
	fmt.Fprintf(f, "# secubox-sas-banc canal C2 port=%d debut=%s\n", c.e.Port, c.e.Debut)
	return f
}

func (c *conversation) fermerCanal() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.txt != nil {
		c.txt.Close()
		c.txt = nil
	}
}

// CanalOctetsMax : plafond de canal.txt par sens (octets reçus du réseau, avant échappement). Variable : tests.
var CanalOctetsMax int64 = 1 << 20

const marqueurPlafond = "--- tronqué à 1 Mio par sens ---\n"

func orJournal(f func(string, ...any)) func(string, ...any) {
	if f == nil {
		return log.Printf
	}
	return f
}

// ecrireCanal : appelé sous c.mu. Un en-tête par segment puis les octets en texte, chaque ligne préfixée « > » (reçu)
// ou « < » (envoyé) : un contenu ne peut pas imiter un en-tête. Octets non imprimables en \xNN, « \ » en « \\ ».
// Plafond CanalOctetsMax par sens : au-delà, une ligne de marqueur explicite puis plus rien. Erreur d'écriture
// (disque plein) : journalisée une fois, échange marqué « canal_tronque = ecriture ».
func (c *conversation) ecrireCanal(sens string, x []byte) {
	if c.txt == nil || c.txtArret {
		return
	}
	if c.txtOctets == nil {
		c.txtOctets = map[string]int64{}
	}
	pre := "> "
	if sens != "recu" {
		pre = "< "
	}
	plein := false
	if r := CanalOctetsMax - c.txtOctets[sens]; int64(len(x)) > r {
		x, plein = x[:max(r, 0)], true
	}
	c.txtOctets[sens] += int64(len(x))
	var b strings.Builder
	if len(x) > 0 {
		fmt.Fprintf(&b, "# t=%dms %s %d octets\n", time.Since(c.debut).Milliseconds(), sens, len(x))
		b.WriteString(pre)
		for _, o := range x {
			switch {
			case o == '\n':
				b.WriteString("\\n\n" + pre)
			case o == '\\':
				b.WriteString(`\\`)
			case o >= 0x20 && o < 0x7f:
				b.WriteByte(o)
			default:
				fmt.Fprintf(&b, "\\x%02x", o)
			}
		}
		b.WriteString("\n")
	}
	if plein {
		b.WriteString(marqueurPlafond)
		c.e.CanalTronque = "plafond"
	}
	_, err := c.txt.WriteString(b.String())
	if err != nil {
		c.e.CanalTronque = "ecriture"
		orJournal(c.journal)("puits : canal.txt %s : écriture impossible (%v), enregistrement arrêté", c.txt.Name(), err)
		c.txt.WriteString("--- tronqué : erreur d'écriture ---\n") // au mieux
		c.txtArret = true
	} else if plein {
		c.txtArret = true
	}
}
