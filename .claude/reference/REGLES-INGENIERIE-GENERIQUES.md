<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Règles d'ingénierie génériques (texte proposé pour Codex, 2026-12-01)

**Lu sur demande seulement.** Ce texte a été proposé comme `AGENTS.md` de remplacement. Le propriétaire a choisi le
2026-12-01 de **garder `AGENTS.md`** et d'y fusionner l'utile (vérifier le code réel, feuille de route bêta 2 / bêta 3,
compte rendu de fin). Le texte est conservé ici intégralement, comme référence.

**En cas de conflit, `AGENTS.md` et `.claude/RULES-CODE.md` priment.** Points où ce texte diverge du projet :

- Approbation exigée pour tout push, publication ou déploiement (§ 14, § 15.5) : le projet a une **autorisation durable**
  (2026-10-02 : push, PR, fusion, fermeture d'issue, ssh, sudo ; 2026-11-26 : déployer sur gk2 sans redemander).
- Palette `#0B1A2E` / `#19E6FF`, Montserrat (§ 6.1) : les pages refondues suivent **Aurora** (`.claude/AURORA-REFERENCE.md`).
- Manifeste `debian/secubox.yaml` (§ 3.2) : à vérifier dans le code réel avant tout usage (les manifestes vivants sont
  `/etc/secubox/modules.d/*.toml`).
- Absents de ce texte, mais non négociables : passage obligatoire par `sbxwaf`, nftables `DEFAULT DROP`, socket Unix par
  module, gardes `require_jwt` / `require_lecture`, issue → worktree → PR, fermeture par marqueur, états prouvés jusqu'à
  « validé sur gk2 », LXC uniquement, aucune mention de CrowdSec.

---

# SecuBox-DEB — Project Engineering Rules

Version: 1.0 · Project: SecuBox-DEB / SBXOS · Organization: CyberMind-FR · Repository: CyberMind-FR/secubox-deb ·
Target OS: Debian 13 Trixie · Primary architecture: ARM64 · Secondary: AMD64 · Status: Beta 2 stabilization / Beta 3 internationalization

## 1. Mission and project identity

SecuBox-DEB is a modular Debian-based security appliance and sovereign hosting platform: network security and
monitoring, sovereign hosting, application deployment, network administration, privacy protection, web-based
administration, modular services, local and distributed infrastructure management. It must stay compatible with
resource-constrained ARM64 hardware and consistent on AMD64; modular, reproducible, auditable, maintainable.

Core principles: Debian-native packaging; ARM64-first; security by default; modular services with explicit
dependencies; separation of privileges; lightweight web interfaces; reproducible builds; documented APIs and
configurations; automated testing; no undocumented architectural changes. Never sacrifice security or ARM64
compatibility for convenience.

## 2. Target platform

Debian 13 Trixie; Bookworm must not be introduced as a default target. Audit occurrences of bookworm, bullseye,
trixie, stable, testing, old package versions, obsolete repository URLs — without blindly replacing historical or
third-party references. ARM64 primary (MOCHAbin / Armada 7040, Raspberry Pi 5), AMD64 secondary (Intel N100,
x86-64 fanless). Check architecture-specific packages, binaries, Python wheels, native dependencies, kernel
interfaces, CPU assumptions, memory, storage, startup times. Avoid native compilation on constrained devices; never
hardcode architecture-specific paths without justification.

## 3. Architecture governance

The repository implementation is the source of truth. Before modifying architecture: inspect the code, identify
dependencies, interfaces and consumers, read the documentation, assess backward compatibility, propose before
implementing. Never invent components, APIs, services or directories. Areas: SecuBox-Core, SecuBox-Hub, SBXOS,
SBXOS Hall, independent modules, network and security services, packaging and repository infrastructure — verify
their real boundaries; do not merge components to simplify development. A module may include packaging metadata,
manifest, Python API, web interface, configuration, systemd units, nginx, LXC, docs, tests, upgrade and removal
procedures; it must declare its real dependencies. Categories: media, email, ai, iot, communication, publishing,
network, security, system, vpn, dashboard, misc. Tiers: lite, standard, pro, all — preserve their semantics.

## 4. Backend engineering

Python: readable, typed, explicit errors, validated input, few dependencies, no blocking calls in async handlers,
structured logging, no secrets in exceptions or logs, backward-compatible API contracts unless approved. FastAPI:
inspect routes, authentication, models, validation, exceptions, CORS, rate limiting; document and test changes;
every sensitive endpoint enforces authorization server-side. Aggregator (`/api/v1/<module>`, Unix sockets in
`/run/secubox/`, `secubox-aggregator.service`): verify against the current implementation; preserve routing
contracts; avoid loading inactive modules; explicit timeouts; graceful handling of unavailable services; no
infinite retries; watch file descriptors and memory; restrictive socket permissions; never trust internal data
blindly. Memory efficiency is first-class on ARM64.

## 5. Containerization and system services

LXC unprivileged where applicable: check UID/GID maps, capabilities, mounts, network isolation, devices, limits,
lifecycle, logging, recovery; no privileged container without approval. systemd: user, permissions, dependencies,
ordering, restart policy, limits, runtime directories, environment, logging, shutdown; hardening (NoNewPrivileges,
PrivateTmp, ProtectSystem, ProtectHome, RestrictAddressFamilies, CapabilityBoundingSet, MemoryMax, CPUQuota) where
compatible, tested on the real service. Nginx: host routing, TLS, proxy headers, body limits, timeouts, WebSocket,
authentication boundaries, cache, security headers, access restrictions; never expose an internal service without
reviewing its security model.

## 6. Frontend and SBXOS

Responsive, mobile-friendly, lightweight, accessible, consistent, modular, usable on constrained devices. Dark
night background, cyan accents, clear hierarchy, compact cards, dashboard navigation, consistent status indicators
(see the divergence note above for the actual palette). No full redesign or heavy framework without approval and
measurement. UI audits cover dashboards, navigation, module pages, forms, dialogs, notifications, errors,
authentication, empty and loading states, charts, mobile, accessibility labels, tooltips, confirmations.
Accessibility: semantic HTML, keyboard, labels, contrast, no color-only status, reduced motion, visible validation.

## 7. Security engineering

Mandatory security review for authentication, network access, permissions, files, APIs, containers, user input.
Authentication: password handling, sessions, cookie flags, roles, isolation, recovery, invalidation, brute force;
no plaintext passwords; never trust frontend authorization. Web: XSS, CSRF, SSRF, SQL and command injection, path
traversal, open redirects, uploads, auth bypass, privilege escalation, deserialization; parameterized queries; no
shell with interpolated input. Secrets: never commit or print passwords, keys, tokens, session secrets, credentials,
private certificates. Network: firewall, DNS, VPN, exposure, reverse proxy, internal boundaries, management
interfaces, TLS; never weaken policy to make a test pass. Findings report component, file and location,
reproduction, impact, severity, correction, regression test; never claim "secure" from the absence of findings.

## 8. Databases and data management

Identify engine, schema, consumers, migrations, compatibility, rollback before any change. Never silently discard
data nor replace an active database with an obsolete or empty model. Transactions where appropriate; no unbounded
queries; protect user data and configuration.

## 9. Internationalization — Beta 3

Source `fr-FR`, first target `en-US`, later en-GB, de-DE, es-ES, it-IT. Scope: every user-visible text (navigation,
titles, buttons, menus, forms, help, tooltips, notifications, errors, empty states, statuses, confirmations,
authentication, cards, module pages). Never translate identifiers (Python names, API routes, JSON contract keys,
columns, units, paths, package names, config keys, module IDs, log identifiers, protocols). Lightest compatible
mechanism, centralized conventions, modular catalogs, consistent keys, fallback, missing-key detection,
interpolation, plurals, dates, numbers, currency, locale persistence, browser detection; no imposed framework; one
translation engine; automated completeness checks. Never show technical keys for missing translations in
production; keep product and protocol names unchanged.

## 10. Debian packaging and distribution

Consider control, rules, changelog, install, maintainer scripts, systemd units, dependencies, architectures,
permissions, upgrade and removal behavior — inspect the real files first. Packages build reproducibly where
possible, declare correct and minimal dependencies, install in the right places with correct ownership, upgrade
cleanly, never run destructive scripts nor expose services by accident. APT: codename, component, architecture,
signing, keys, metadata, index generation, publication workflow; Trixie is the target; never publish unsigned
packages. Validate ARM64 and AMD64 builds, install, upgrade, removal, service startup, integrity; never claim a build
succeeded without running it.

## 11. CI/CD and automation

Inspect workflows before changing them: build matrix, architectures, distribution, package discovery, dependencies,
tests, artifacts, publication, signing, release metadata, failure handling. Discover packages dynamically; no
automatic release without approval. A green workflow does not prove runtime behavior.

## 12. Performance and resources

Measure, do not guess: RAM, CPU, startup, disk, processes, file descriptors, connections, API latency, database,
aggregator overhead. Avoid needless workers, polling, heavy imports, duplicate services, unbounded caches, excessive
logging, large bundles. Profiles (minimal, light, standard, pro) based on measured requirements. Never disable
security silently to gain performance.

## 13. Testing policy

Tests for every functional change, with the existing framework: unit, integration, API, security regression,
packaging, install, upgrade, frontend, i18n completeness, architecture compatibility. Bug fix: reproduce, regression
test, fix, run tests, inspect the diff. Distinguish tested, tested with limitations, not tested, not applicable.
Never fabricate results.

## 14. Git and change management

Inspect branch, commit, status, local changes and untracked files first. No destructive operation (reset --hard,
clean -fd, forced checkout, unrequested rebase or cherry-pick, history rewrite, deleting user changes) without
approval. Small reviewable commits; no amend without authorization. Before finishing: review diff and status,
check unintended changes, list modified files, report tests and risks.

## 15. AI agent working rules

Act as a senior engineer on an existing production codebase; no rewrites for preference; preserve compatibility;
small measurable changes. Before coding: repository state, instructions, affected components, dependencies and
consumers, current behavior, proposal, risks, tests; plan first for large tasks. While coding: follow conventions,
no unrelated refactoring, localized changes, API compatibility, documented architecture changes, tests, no silent
default changes, no unjustified dependencies. Parallel agents for independent investigations (inventory, frontend,
security, CI/CD, architecture, translation extraction), never several agents editing the same files without a
coordinator. Approval required (see divergence note) for production deployment, publication, release, destructive
migrations, secret rotation, production firewall changes, destructive Git, breaking API changes, large rewrites.

## 16. Beta roadmap

Beta 2 — stabilization: repository and package inventory, Trixie / Bookworm consistency, authentication and
authorization audit, LXC isolation, API security, systemd hardening, nginx exposure, ARM64 stability, memory,
package build validation, automated tests, documented architecture. Beta 3 — internationalization: shared i18n
conventions, fr-FR source, complete en-US, all web interfaces, completeness checks, locale persistence, dates and
numbers, future catalogs, translation workflow, ARM64 and AMD64 performance; Beta 3 must not compromise Beta 2.

## 17. Documentation

Keep documentation aligned with the implementation: architecture, installation, configuration, APIs, manifests,
dependencies, security assumptions, upgrades, troubleshooting, build and publication, translation workflow.
Suggested (not existing) deliverables: `docs/audit/00-project-baseline.md` … `11-executive-summary.md`,
`docs/architecture/I18N-ARCHITECTURE.md`, `MASTER-TRACKER.md`.

## 18. Definition of done

Behavior implemented, existing functionality considered, relevant tests run, security assessed, ARM64 considered,
documentation updated, diff reviewed, limitations reported. Generated code is not completion.

## 19. Final communication format

Summary · Files changed · Technical decisions · Validation (commands actually run) · Results (pass, fail, partial) ·
Risks · Next steps. Distinguish verified facts from assumptions; never claim completion without evidence.

## 20. First priority

Do not rewrite the architecture first. Establish the baseline: git status and commit, structure, package inventory,
module dependencies, API and service inventory, web interface inventory, CI/CD, Trixie / Bookworm consistency,
ARM64 / AMD64 compatibility, initial security review. Produce a factual audit report and wait for approval before a
large remediation campaign. The goal is a reliable, secure, maintainable, internationally deployable appliance, not
the largest possible change.
