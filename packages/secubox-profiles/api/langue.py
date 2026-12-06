# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: profiles — langue des pages du waker (bêta 3, #4376).

Les pages d'attente et de panne n'ont pas de session ni de /shared/i18n.js : la langue se négocie CÔTÉ SERVEUR, sur
l'en-tête Accept-Language du navigateur (premier tag reconnu par ordre de préférence q), repli fr-FR. Les gabarits
traduits sont des variantes pré-générées (templates/<page>.<langue>.html, scripts/i18n-variantes.py) ; les textes de
etat_panne.py sont traduits ici, par l'IDENTIFIANT d'état (jamais en traduisant la valeur).
"""
from __future__ import annotations

LANGUES = ("fr-FR", "en-US", "en-GB", "de-DE", "es-ES", "it-IT")


def _normaliser(tag: str) -> str | None:
    t = tag.strip().replace("_", "-").lower()
    if not t or t == "*":
        return None
    for lg in LANGUES:
        if lg.lower() == t:
            return lg
    base = t[:2]
    if base == "en":
        return "en-US"
    for lg in LANGUES:
        if lg[:2].lower() == base:
            return lg
    return None


try:   # un seul mécanisme : celui de secubox_core.i18n (lot G, secubox-core >= 1.8.57) quand il est installé
    from secubox_core.i18n import depuis_accept_language as _commun
except ImportError:   # secubox-core plus ancien : même règle, ci-dessous
    _commun = None


def negocier(accept_language: str | None) -> str:
    """Langue servie pour un en-tête Accept-Language ; fr-FR si rien n'est reconnu. Borné : 32 tags au plus."""
    if _commun is not None:
        return _commun(accept_language) or "fr-FR"
    choix = []
    for i, part in enumerate((accept_language or "")[:512].split(",")[:32]):
        tag, _, params = part.partition(";")
        q = 1.0
        for p in params.split(";"):
            k, _, v = p.strip().partition("=")
            if k == "q":
                try:
                    q = float(v)
                except ValueError:
                    q = 0.0
        lg = _normaliser(tag)
        if lg and q > 0:
            choix.append((-q, i, lg))
    return min(choix)[2] if choix else "fr-FR"


# Textes de etat_panne.qualifie() par identifiant d'état ; « inconnu » partage le texte d'« arrete ». {redem} : nombre de
# redémarrages. Le français reste dans etat_panne.py (source) ; une langue absente garde le français.
PANNE = {
    "en-US": {
        "lent": ("This service is taking too long to respond",
                 "It is running and accepting connections, but did not finish its response within the allowed time. "
                 "This is a slowness failure, not an absence: restarting it would hide the cause.",
                 "Look at the board's load and the module's dependencies (database, upstream service). A first access "
                 "after a wake-up can legitimately exceed the delay."),
        "demarre": ("This service is starting",
                    "It is being launched. Some modules load indexes or wait for a dependency before opening their port.",
                    "This page refreshes by itself. Give it a moment."),
        "battement": ("This service keeps restarting",
                      "It has already been restarted <strong>{redem} times</strong> and fails on every attempt. The failure "
                      "is therefore reproducible: it is not a passing incident, and one more restart would give the same result.",
                      "Do not restart it — look at its log. A restart loop consumes processor time continuously without "
                      "ever succeeding."),
        "arrete": ("This service is not responding",
                   "It is declared <strong>always on</strong>: it should run permanently, and it is not running. No "
                   "automatic wake-up applies to it — on-demand wake-up only applies to modules deliberately put to sleep.",
                   "Refreshing this page will not change anything. It must be brought back from the console, or you "
                   "should look at why it stopped."),
    },
    "de-DE": {
        "lent": ("Dieser Dienst braucht zu lange für eine Antwort",
                 "Er läuft und nimmt Verbindungen an, hat seine Antwort aber nicht in der vorgesehenen Zeit beendet. "
                 "Das ist ein Langsamkeits-, kein Ausfallproblem: ein Neustart würde die Ursache verdecken.",
                 "Prüfen Sie die Last der Box und die Abhängigkeiten des Moduls (Datenbank, vorgelagerter Dienst). Ein "
                 "erster Zugriff nach dem Aufwecken kann die Frist berechtigterweise überschreiten."),
        "demarre": ("Dieser Dienst startet",
                    "Er wird gerade gestartet. Manche Module laden Indizes oder warten auf eine Abhängigkeit, bevor sie "
                    "ihren Port öffnen.",
                    "Diese Seite aktualisiert sich selbst. Geben Sie ihm einen Moment."),
        "battement": ("Dieser Dienst startet ständig neu",
                      "Er wurde bereits <strong>{redem}-mal</strong> neu gestartet und scheitert bei jedem Versuch. Der "
                      "Fehler ist also reproduzierbar: kein vorübergehender Vorfall, und ein weiterer Neustart brächte "
                      "dasselbe Ergebnis.",
                      "Nicht neu starten — sehen Sie sich sein Protokoll an. Eine Neustartschleife verbraucht ständig "
                      "Rechenzeit, ohne je ans Ziel zu kommen."),
        "arrete": ("Dieser Dienst antwortet nicht",
                   "Er ist als <strong>immer aktiv</strong> deklariert: er sollte dauerhaft laufen, und er läuft nicht. "
                   "Kein automatisches Aufwecken betrifft ihn — das Aufwecken auf Abruf gilt nur für absichtlich in den "
                   "Ruhezustand versetzte Module.",
                   "Diese Seite neu zu laden ändert nichts. Er muss über die Konsole wieder gestartet werden, oder Sie "
                   "prüfen, warum er angehalten hat."),
    },
    "es-ES": {
        "lent": ("Este servicio tarda demasiado en responder",
                 "Está en marcha y acepta conexiones, pero no ha terminado su respuesta en el plazo concedido. Es un "
                 "fallo de lentitud, no de ausencia: reiniciarlo ocultaría la causa.",
                 "Revise la carga de la placa y las dependencias del módulo (base de datos, servicio previo). Un primer "
                 "acceso tras un despertar puede superar legítimamente el plazo."),
        "demarre": ("Este servicio se está iniciando",
                    "Se está lanzando. Algunos módulos cargan índices o esperan una dependencia antes de abrir su puerto.",
                    "Esta página se actualiza sola. Dele un momento."),
        "battement": ("Este servicio se reinicia en bucle",
                      "Ya se ha reiniciado <strong>{redem} veces</strong> y falla en cada intento. El fallo es, por tanto, "
                      "reproducible: no es un incidente pasajero, y un reinicio más daría el mismo resultado.",
                      "No lo reinicie: consulte su registro. Un bucle de reinicios consume procesador continuamente sin "
                      "llegar nunca a buen puerto."),
        "arrete": ("Este servicio no responde",
                   "Está declarado <strong>siempre activo</strong>: debería funcionar permanentemente y no funciona. "
                   "Ningún despertar automático le afecta: el despertar bajo demanda solo se aplica a los módulos "
                   "puestos en reposo deliberadamente.",
                   "Actualizar esta página no cambiará nada. Hay que levantarlo desde la consola, o averiguar por qué "
                   "se detuvo."),
    },
    "it-IT": {
        "lent": ("Questo servizio impiega troppo tempo a rispondere",
                 "È in esecuzione e accetta connessioni, ma non ha completato la risposta nel tempo concesso. È un "
                 "guasto di lentezza, non di assenza: riavviarlo nasconderebbe la causa.",
                 "Controlla il carico della scheda e le dipendenze del modulo (database, servizio a monte). Un primo "
                 "accesso dopo un risveglio può legittimamente superare il limite."),
        "demarre": ("Questo servizio si sta avviando",
                    "È in fase di avvio. Alcuni moduli caricano indici o attendono una dipendenza prima di aprire la porta.",
                    "Questa pagina si aggiorna da sola. Concedigli un istante."),
        "battement": ("Questo servizio si riavvia in loop",
                      "È già stato riavviato <strong>{redem} volte</strong> e fallisce a ogni tentativo. Il guasto è "
                      "quindi riproducibile: non è un incidente passeggero, e un altro riavvio darebbe lo stesso risultato.",
                      "Non riavviarlo: guarda il suo registro. Un ciclo di riavvii consuma processore di continuo senza "
                      "mai riuscire."),
        "arrete": ("Questo servizio non risponde",
                   "È dichiarato <strong>sempre attivo</strong>: dovrebbe funzionare in permanenza, e non funziona. "
                   "Nessun risveglio automatico lo riguarda: il risveglio su richiesta si applica solo ai moduli messi "
                   "in sospensione deliberatamente.",
                   "Aggiornare questa pagina non cambierà nulla. Va riavviato dalla console, oppure bisogna capire "
                   "perché si è fermato."),
    },
}
PANNE["en-GB"] = PANNE["en-US"]

# Page « module désactivé » (épingle off) : (titre, phrase 1 avec {mid}, phrase 2). {mid} est échappé par l'appelant.
EPINGLE = {
    "fr-FR": ("Module desactive", "{mid} est desactive sur cette box.",
              "Ce n'est pas une panne : le module a ete eteint volontairement. Il ne se rallumera pas tout seul."),
    "en-US": ("Module disabled", "{mid} is disabled on this box.",
              "This is not a failure: the module was turned off on purpose. It will not turn itself back on."),
    "de-DE": ("Modul deaktiviert", "{mid} ist auf dieser Box deaktiviert.",
              "Das ist keine Störung: das Modul wurde absichtlich ausgeschaltet. Es schaltet sich nicht von selbst wieder ein."),
    "es-ES": ("Módulo desactivado", "{mid} está desactivado en esta caja.",
              "No es una avería: el módulo se apagó voluntariamente. No volverá a encenderse solo."),
    "it-IT": ("Modulo disattivato", "{mid} è disattivato su questo box.",
              "Non è un guasto: il modulo è stato spento volontariamente. Non si riaccenderà da solo."),
}
EPINGLE["en-GB"] = EPINGLE["en-US"]


def textes_panne(etat: str, langue: str, redem: int) -> tuple[str, str, str] | None:
    """(titre, explication, action) traduits pour un état, ou None (le français de etat_panne reste)."""
    d = PANNE.get(langue)
    if not d:
        return None
    t = d.get("arrete" if etat == "inconnu" else etat)
    if not t:
        return None
    return t[0], t[1].replace("{redem}", str(int(redem))), t[2]
