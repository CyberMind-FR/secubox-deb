// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// See LICENCE-CMSD-1.0.md for terms.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fauxNft struct {
	mu   sync.Mutex
	cmds [][]string
	fail bool
}

func (f *fauxNft) run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if j := joint(args); strings.HasPrefix(j, "get element") {
		return []byte("Error: No such file or directory"), errors.New("absent") // pas compté : lecture
	} else if strings.HasPrefix(j, "-j -s list set") {
		return []byte(`{"nftables":[{"set":{"name":"x"}}]}`), nil
	}
	f.cmds = append(f.cmds, args)
	if f.fail {
		return []byte("Operation not permitted"), errors.New("nft fail")
	}
	return nil, nil
}

func (f *fauxNft) script(ctx context.Context, script []byte) ([]byte, error) {
	return f.run(ctx, "-f", "-", string(script))
}

// scriptChaineTest : le script pose la chaîne (Ensure), il ne touche pas aux éléments.
func scriptChaineTest(script []byte) bool { return strings.HasPrefix(string(script), "add table ") }

func (f *fauxNft) dernier() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cmds) == 0 {
		return nil
	}
	return f.cmds[len(f.cmds)-1]
}

func joint(a []string) string { return strings.Join(a, " ") }

func banneurTest(t *testing.T, fx *fauxNft) *NftBanner {
	t.Helper()
	store := NewBanStore(filepath.Join(t.TempDir(), "bans.jsonl"))
	b := NewNftBanner("nft", "secubox", time.Hour, store)
	b.runner, b.scripts = fx.run, fx.script
	b.cooldown = time.Hour // fige le cooldown pour les tests
	return b
}

func TestNftBanner_EnsurePuisBan(t *testing.T) {
	fx := &fauxNft{}
	b := banneurTest(t, fx)

	if err := b.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	// Ce que Ensure DOIT poser. Les sets seuls ne bloquent rien : c'est la
	// chaîne et ses deux règles qui rendent le ban effectif. Le dispositif a
	// vécu ainsi, sets remplis et rien qui les consulte — 91 adresses
	// « bannies » qui passaient toutes (#1218). D'où l'assertion sur la RÈGLE.
	tout := ""
	for _, c := range fx.cmds {
		tout += joint(c) + "\n"
	}
	for _, attendu := range []string{
		"add table inet secubox",
		"add set inet secubox waf_ban",
		"add set inet secubox waf_ban6",
		"add chain inet secubox waf_drop",
		"flush chain inet secubox waf_drop",
		"add rule inet secubox waf_drop meta mark & 0x00100000 == 0 ip saddr @waf_ban counter drop",
		"add rule inet secubox waf_drop meta mark & 0x00100000 == 0 ip6 saddr @waf_ban6 counter drop",
	} {
		if !strings.Contains(tout, attendu) {
			t.Fatalf("Ensure n'a pas posé %q ; commandes:\n%s", attendu, tout)
		}
	}

	b.Ban("203.0.113.7", "host_anomaly:ip_literal", "high")
	got := joint(fx.dernier())
	if !strings.Contains(got, "create element inet secubox waf_ban") ||
		!strings.Contains(got, "203.0.113.7 timeout 3600s") {
		t.Fatalf("commande de ban inattendue: %q", got)
	}
	// journal : un ban actif.
	if act := b.store.ActiveBans(time.Now().Unix()); len(act) != 1 || act[0].IP != "203.0.113.7" {
		t.Fatalf("journal attendu 1 ban actif, obtenu %+v", act)
	}
}

func TestNftBanner_IPv6UtiliseLeBonSet(t *testing.T) {
	fx := &fauxNft{}
	b := banneurTest(t, fx)
	_ = b.Ensure()
	b.Ban("2001:db8::1", "scanners", "medium")
	if got := joint(fx.dernier()); !strings.Contains(got, "waf_ban6") {
		t.Fatalf("IPv6 devait viser waf_ban6, obtenu: %q", got)
	}
}

func TestNftBanner_PasPretNeFaitRien(t *testing.T) {
	fx := &fauxNft{}
	b := banneurTest(t, fx)
	// pas de Ensure → pas prêt
	b.Ban("203.0.113.9", "x", "high")
	if len(fx.cmds) != 0 {
		t.Fatalf("un banneur non prêt ne doit pas toucher nft, obtenu %v", fx.cmds)
	}
}

func TestNftBanner_CooldownDedup(t *testing.T) {
	fx := &fauxNft{}
	b := banneurTest(t, fx)
	_ = b.Ensure()
	n0 := len(fx.cmds)
	b.Ban("203.0.113.5", "x", "high")
	b.Ban("203.0.113.5", "x", "high") // même IP, dans le cooldown
	if got := len(fx.cmds) - n0; got != 1 {
		t.Fatalf("cooldown: attendu 1 commande de ban, obtenu %d", got)
	}
}

func TestNftBanner_ReloadReinjecte(t *testing.T) {
	fx := &fauxNft{}
	b := banneurTest(t, fx)
	_ = b.Ensure()
	// deux bans persistés
	b.Ban("203.0.113.1", "x", "high")
	b.Ban("203.0.113.2", "x", "high")

	// nouveau banneur, même journal → Reload doit ré-injecter 2 éléments.
	fx2 := &fauxNft{}
	b2 := NewNftBanner("nft", "secubox", time.Hour, b.store)
	b2.runner, b2.scripts = fx2.run, fx2.script
	if n := b2.Reload(); n != 2 {
		t.Fatalf("Reload attendait 2 ré-injections, obtenu %d", n)
	}
}

func TestBanStore_UnbanEtEcheance(t *testing.T) {
	s := NewBanStore(filepath.Join(t.TempDir(), "b.jsonl"))
	now := time.Now().Unix()
	_ = s.Append(BanRecord{IP: "1.1.1.1", At: now, Expires: now + 3600, Action: "ban"})
	_ = s.Append(BanRecord{IP: "2.2.2.2", At: now, Expires: now + 3600, Action: "ban"})
	_ = s.Append(BanRecord{IP: "2.2.2.2", At: now, Action: "unban"})                           // levé
	_ = s.Append(BanRecord{IP: "3.3.3.3", At: now - 7200, Expires: now - 3600, Action: "ban"}) // échu

	act := s.ActiveBans(now)
	if len(act) != 1 || act[0].IP != "1.1.1.1" {
		t.Fatalf("attendu seul 1.1.1.1 actif, obtenu %+v", act)
	}
}

// Le flush doit précéder les règles, sinon chaque démarrage empile un doublon.
func TestNftBanner_FlushAvantLesRegles(t *testing.T) {
	fx := &fauxNft{}
	b := banneurTest(t, fx)
	if err := b.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	script := string(b.scriptChaine(nil))
	if joint(fx.dernier()) != "-f - "+script {
		t.Fatalf("une seule transaction attendue : %v", fx.cmds)
	}
	iFlush, iRegle := strings.Index(script, "flush chain"), strings.Index(script, "add rule")
	if iFlush == -1 || iRegle == -1 || iFlush > iRegle {
		t.Fatalf("flush (%d) doit précéder la première règle (%d)", iFlush, iRegle)
	}
}

// Une adresse privée ne doit JAMAIS entrer dans le set : le drop est réel,
// et une erreur en amont couperait l'administration de la box depuis la box.
func TestNftBanner_JamaisDeBanPrive(t *testing.T) {
	for _, ip := range []string{"192.168.1.10", "10.100.0.40", "127.0.0.1", "172.16.0.5", "169.254.1.1"} {
		fx := &fauxNft{}
		b := banneurTest(t, fx)
		if err := b.Ensure(); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		avant := len(fx.cmds)
		b.Ban(ip, "host_anomaly:unrouted", "medium")
		if len(fx.cmds) != avant {
			t.Fatalf("%s ne doit pas être banni, commande émise: %q", ip, joint(fx.dernier()))
		}
		if act := b.store.ActiveBans(time.Now().Unix()); len(act) != 0 {
			t.Fatalf("%s ne doit pas être journalisé comme banni", ip)
		}
	}
}

// ── Auto-réparation (#1693) ──────────────────────────────────────────────────

// noyauNft simule l'état du noyau : la table existe ou non, et un
// `flush ruleset` (rechargement de /etc/nftables.conf) l'efface.
type noyauNft struct {
	mu      sync.Mutex
	table   bool
	regles  bool
	elems   map[string]bool
	creees  int // nombre de `add table`
	absente []byte
}

func nouveauNoyau() *noyauNft {
	return &noyauNft{elems: map[string]bool{},
		absente: []byte("Error: No such file or directory; did you mean table 'secubox-nat' in family inet?")}
}

func (k *noyauNft) flushRuleset() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.table, k.regles, k.elems = false, false, map[string]bool{}
}

func (k *noyauNft) run(_ context.Context, args ...string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	j := joint(args)
	switch {
	case strings.HasPrefix(j, "add table"):
		k.table = true
		k.creees++
	case strings.HasPrefix(j, "flush chain"):
		k.regles = false
	case strings.HasPrefix(j, "add rule"):
		k.regles = true
	case strings.HasPrefix(j, "list chain"):
		if !k.table {
			return k.absente, errors.New("exit status 1")
		}
		if k.regles {
			return []byte("chain waf_drop {\n ip saddr @waf_ban counter drop\n}"), nil
		}
		return []byte("chain waf_drop {\n}"), nil
	case strings.HasPrefix(j, "get element"):
		return []byte("Error: No such file or directory"), errors.New("exit status 1")
	case strings.HasPrefix(j, "-j -s list set"):
		if !k.table {
			return k.absente, errors.New("exit status 1")
		}
		return []byte(`{"nftables":[{"set":{"name":"x"}}]}`), nil
	case strings.HasPrefix(j, "create element"):
		if !k.table {
			return k.absente, errors.New("exit status 1")
		}
		k.elems["{ "+strings.Fields(args[5])[1]+" }"] = true
	}
	return nil, nil
}

func (k *noyauNft) script(_ context.Context, script []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if scriptChaineTest(script) {
		k.table, k.regles = true, true
		k.creees++
		return nil, nil
	}
	if !k.table {
		return k.absente, errors.New("exit status 1")
	}
	for _, l := range strings.Split(strings.TrimSpace(string(script)), "\n") {
		elems := strings.Split(strings.Trim(l[strings.Index(l, "{"):], "{ }"), ", ")
		for _, e := range elems {
			k.elems["{ "+strings.Fields(e)[0]+" }"] = true
		}
	}
	return nil, nil
}

func banneurNoyau(t *testing.T, k *noyauNft) *NftBanner {
	t.Helper()
	store := NewBanStore(filepath.Join(t.TempDir(), "bans.jsonl"))
	b := NewNftBanner("nft", "secubox", time.Hour, store)
	b.runner, b.scripts = k.run, k.script
	b.cooldown = time.Hour
	if err := b.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	return b
}

// Le cas vécu : un postinst recharge le pare-feu, la table disparaît, et le ban
// suivant échouait jusqu'au redémarrage du WAF. Il doit réparer et passer.
func TestNftBanner_BanApresFlushRepare(t *testing.T) {
	k := nouveauNoyau()
	b := banneurNoyau(t, k)
	k.flushRuleset()

	b.Ban("203.0.113.20", "scanners", "high")
	finRepose(b)
	if !k.table || !k.regles {
		t.Fatalf("la table et sa règle de drop devaient être recréées (table=%v règles=%v)", k.table, k.regles)
	}
	if len(k.elems) != 1 {
		t.Fatalf("le ban devait être rejoué après réparation, éléments: %v", k.elems)
	}
	if e := b.Etat(); e.Reparations != 1 || e.DernierBan == 0 || e.DernierEchec != "" {
		t.Fatalf("état inattendu après réparation: %+v", e)
	}
}

// Après un flush, les bans ACTIFS du journal doivent revenir, pas seulement les suivants.
func TestNftBanner_ReparerReappliqueLeJournal(t *testing.T) {
	k := nouveauNoyau()
	b := banneurNoyau(t, k)
	b.Ban("203.0.113.1", "x", "high")
	b.Ban("203.0.113.2", "x", "high")
	k.flushRuleset()

	if !b.Reparer("test") {
		t.Fatal("Reparer devait réparer une table effacée")
	}
	if len(k.elems) != 2 {
		t.Fatalf("2 bans du journal attendus après réparation, obtenu %v", k.elems)
	}
	if b.Reparer("test") {
		t.Fatal("une table présente ne doit pas être réparée une seconde fois")
	}
}

// `flush table` garde la chaîne mais retire la règle : l'ensemble n'est plus
// consulté, rien n'est bloqué. C'est une panne, pas un état sain.
func TestNftBanner_ChaineSansRegleEstUnePanne(t *testing.T) {
	k := nouveauNoyau()
	b := banneurNoyau(t, k)
	k.mu.Lock()
	k.regles = false
	k.mu.Unlock()
	if !b.Reparer("test") || !k.regles {
		t.Fatal("une chaîne qui ne consulte plus @waf_ban doit être réparée")
	}
}

// Une rafale de bans après un flush ne recrée la table qu'une fois.
func TestNftBanner_RafaleUneSeuleReparation(t *testing.T) {
	k := nouveauNoyau()
	b := banneurNoyau(t, k)
	k.flushRuleset()
	avant := k.creees

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b.Ban("203.0.113."+strconv.Itoa(100+i), "scanners", "high")
		}(i)
	}
	wg.Wait()
	finRepose(b)
	if got := k.creees - avant; got != 1 {
		t.Fatalf("une seule recréation attendue, obtenu %d", got)
	}
	if len(k.elems) != 20 {
		t.Fatalf("les 20 bans devaient passer, obtenu %d", len(k.elems))
	}
}

// Un banneur jamais prêt (nft indisponible au démarrage) ne tente rien.
func TestNftBanner_ReparerPasPret(t *testing.T) {
	k := nouveauNoyau()
	store := NewBanStore(filepath.Join(t.TempDir(), "bans.jsonl"))
	b := NewNftBanner("nft", "secubox", time.Hour, store)
	b.runner, b.scripts = k.run, k.script
	if b.Reparer("test") || k.creees != 0 {
		t.Fatal("un banneur non prêt ne doit pas créer de table")
	}
}

// L'état publié dit la vérité au tableau de bord.
func TestNftBanner_EcrireEtat(t *testing.T) {
	k := nouveauNoyau()
	b := banneurNoyau(t, k)
	b.etatFichier = filepath.Join(t.TempDir(), "nft-etat.json")
	k.flushRuleset()
	b.Reparer("test")

	raw, err := os.ReadFile(b.etatFichier)
	if err != nil {
		t.Fatalf("état non écrit: %v", err)
	}
	var e EtatNft
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("état illisible: %v", err)
	}
	if !e.Actif || e.Reparations != 1 || e.Verifie == 0 || e.Table != "inet secubox" {
		t.Fatalf("état publié inattendu: %+v", e)
	}
}
