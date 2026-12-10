// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// sbx-sas-bannir-fin — ban de fin de session du sas telnet (#4643). ROOT, oneshot lancé par
// secubox-sas-telnet-ban-fin.path quand sbx-sas-hote (sans privilège) réécrit son plan.
//
// Le plan est une ENTRÉE NON FIABLE (compte du sas) : lu par descripteur sans suivre de lien, fichier ordinaire du
// compte secubox-sas-telnet, 256 Kio au plus, chaque entrée revalidée. Pour chaque source : exclusions (finban),
// gardes root de waf-blocs (`verifier --exiger` : box, pairs, plages protégées dont le routeur amont), déjà dans
// waf_ban ⇒ aucun nouveau ban, sinon `wafctl ban <ip> 7d --exiger-protegees`. Une ligne `sas_ban` par source et par
// passage dans /var/log/secubox/audit.log ; une session n'est jamais auditée deux fois (état root).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/finban"
)

var (
	plan     = env("SBX_SAS_BANS_FIN", "/var/lib/secubox-sas-telnet/hote/"+finban.NomPlan)
	etat     = env("SBX_SAS_BANS_FIN_ETAT", "/var/lib/secubox-sas-telnet/bans-fin-fait.json")
	audit    = env("SBX_AUDIT", "/var/log/secubox/audit.log")
	wafctl   = env("SBX_WAFCTL", "/usr/sbin/wafctl")
	wafblocs = env("SBX_WAFBLOCS", "/usr/sbin/waf-blocs")
	nftBin   = env("SBX_NFT", "/usr/sbin/nft")
	compte   = "secubox-sas-telnet"
)

// NouveauxMax : bans au plus par passage (un plan gonflé ne bloque pas l'unité).
const NouveauxMax = 30

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func lancer(ctx context.Context, delai time.Duration, bin string, args ...string) (string, int, error) {
	ctx, annule := context.WithTimeout(ctx, delai)
	defer annule()
	c := exec.CommandContext(ctx, bin, args...)
	out, err := c.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return string(out), ee.ExitCode(), nil
	}
	if err != nil {
		return string(out), -1, err
	}
	return string(out), 0, nil
}

var motifRefus = regexp.MustCompile(`"motif"\s*:\s*"([a-z_]{1,32})"`)

// protegee : garde commune des bans (waf-blocs). Refus ou garde illisible ⇒ motif ; jamais de ban sans garde.
func protegee(ctx context.Context, ip string) string {
	if st, err := os.Stat(wafblocs); err != nil || st.Mode()&0o111 == 0 {
		return "garde_absente"
	}
	out, rc, err := lancer(ctx, 20*time.Second, wafblocs, "verifier", ip, "--exiger")
	if err != nil {
		return "garde_illisible"
	}
	if rc == 0 {
		return ""
	}
	if m := motifRefus.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return "garde_refus"
}

// dejaBannie : présente dans inet secubox waf_ban (le noyau répond 0 si l'élément existe).
func dejaBannie(ctx context.Context, ip string) bool {
	_, rc, err := lancer(ctx, 20*time.Second, nftBin, "get", "element", "inet", "secubox", "waf_ban", "{ "+ip+" }")
	return err == nil && rc == 0
}

func bannir(ctx context.Context, ip string) (bool, string) {
	out, rc, err := lancer(ctx, 60*time.Second, wafctl, "ban", ip, finban.Duree, "--exiger-protegees")
	if err != nil {
		return false, err.Error()
	}
	return rc == 0, strings.TrimSpace(out)
}

// lirePlan : fichier ordinaire du compte du sas, sans lien, borné.
func lirePlan() ([]finban.Entree, error) {
	f, err := os.OpenFile(plan, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("plan : pas un fichier ordinaire")
	}
	u, err := user.Lookup(compte)
	if err != nil {
		return nil, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	if s, ok := st.Sys().(*syscall.Stat_t); !ok || int(s.Uid) != uid || s.Nlink != 1 {
		return nil, fmt.Errorf("plan : propriétaire ou liens inattendus")
	}
	b, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err != nil || len(b) > 256<<10 {
		return nil, fmt.Errorf("plan illisible ou trop gros")
	}
	var p []finban.Entree
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return finban.Elaguer(p, time.Now()), nil
}

func lireFait() finban.Fait {
	f := finban.Fait{}
	fd, err := os.OpenFile(etat, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return f
	}
	defer fd.Close()
	b, _ := io.ReadAll(io.LimitReader(fd, 4<<20))
	_ = json.Unmarshal(b, &f)
	return f
}

func ecrireFait(f finban.Fait) {
	b, _ := json.Marshal(f)
	tmp, err := os.CreateTemp(filepath.Dir(etat), ".bans-fin-*")
	if err != nil {
		log.Printf("état non écrit : %v", err)
		return
	}
	_, err = tmp.Write(append(b, '\n'))
	tmp.Close()
	if err != nil || os.Chmod(tmp.Name(), 0o640) != nil || os.Rename(tmp.Name(), etat) != nil {
		_ = os.Remove(tmp.Name())
		log.Printf("état non écrit")
	}
}

func auditer(l []byte) {
	f, err := os.OpenFile(audit, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err == nil {
		_, err = f.Write(l)
		f.Close()
	}
	if err != nil {
		log.Printf("audit.log non écrit : %v", err)
	}
}

func main() {
	log.SetFlags(0)
	if os.Geteuid() != 0 && os.Getenv("SBX_SAS_BANS_FIN_ESSAI") == "" {
		log.Fatal("root requis")
	}
	p, err := lirePlan()
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("plan refusé : %v", err)
		}
		return
	}
	ctx := context.Background()
	fait := lireFait()
	n := 0
	for _, e := range p {
		if n >= NouveauxMax {
			break
		}
		nouvelles := fait.Nouvelles(e)
		a, err := netip.ParseAddr(e.Source)
		if len(nouvelles) == 0 || err != nil || !finban.Bannissable(a) {
			continue
		}
		ip := a.String()
		var resultat, detail string
		if motif := protegee(ctx, ip); motif != "" {
			resultat, detail = "refuse", motif
		} else if dejaBannie(ctx, ip) {
			resultat = "deja_banni"
		} else if ok, msg := bannir(ctx, ip); ok {
			resultat = "applique"
		} else {
			resultat, detail = "echec", msg
		}
		auditer(finban.Ligne(time.Now(), "sas_ban", ip, nouvelles, resultat, detail))
		fait.Marquer(nouvelles, time.Now())
		ecrireFait(fait) // au fil de l'eau : une unité tuée ne réécrit pas la ligne
		n++
		if resultat != "deja_banni" {
			log.Printf("ban de fin de session : %s (%d session(s))", resultat, len(nouvelles))
		}
	}
}
