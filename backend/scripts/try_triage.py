"""Essai manuel du triage avec le VRAI LLM (Gemini), sur trois fausses alertes.

Usage, depuis la racine du projet (là où se trouve le .env rempli) :
    python scripts/try_triage.py

Ce script sert à vérifier :
  - que la clé et le modèle du .env fonctionnent ;
  - que with_structured_output(TriageResult) marche avec Gemini ;
  - que les verdicts du prompt sont raisonnables.
Il consomme 3 appels LLM et n'affiche jamais la clé API.
"""

import logging
import os
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.agents.nodes.triage import make_triage_node  # noqa: E402
from app.agents.state import new_state  # noqa: E402
from app.schemas import (  # noqa: E402
    Alert,
    DetectionSignals,
    FileEventRecord,
    IncidentStatus,
    ProcessInfo,
    Severity,
    Verdict,
)
from app.schemas.alert import utcnow  # noqa: E402


# --------------------------------------------------------------------------- fausses alertes
def attack_alert() -> Alert:
    """Attaque évidente : renommages en .locked, entropie ~8, note de rançon."""
    t0 = utcnow()
    events = [
        FileEventRecord(
            timestamp=t0,
            event_type="moved",
            path=rf"C:\Users\demo\Documents\budget_{i}.csv",
            dest_path=rf"C:\Users\demo\Documents\budget_{i}.csv.locked",
            entropy=7.93,
        )
        for i in range(40)
    ]
    events.append(
        FileEventRecord(
            timestamp=t0,
            event_type="created",
            path=r"C:\Users\demo\Documents\README_RESTORE_FILES.txt",
        )
    )
    return Alert(
        window_start=t0,
        window_end=t0 + timedelta(seconds=3),
        watched_path=r"C:\Users\demo\Documents",
        process=ProcessInfo(
            pid=6612,
            name="svch0st.exe",
            exe=r"C:\Users\demo\AppData\Local\Temp\svch0st.exe",
            username="demo",
        ),
        signals=DetectionSignals(
            files_modified=118,
            files_renamed=118,
            distinct_extensions=3,
            new_extensions=[".locked"],
            mean_entropy=7.91,
            write_rate_per_sec=39.3,
            extension_mismatch_count=96,
        ),
        severity_hint=Severity.CRITICAL,
        triggered_rules=[
            "mass_modification", "write_rate", "high_entropy",
            "mass_rename", "extension_change", "extension_mismatch",
        ],
        sample_events=events,
    )


def backup_alert() -> Alert:
    """Faux positif plausible : un outil de sauvegarde copie des fichiers en .bak."""
    t0 = utcnow()
    events = [
        FileEventRecord(
            timestamp=t0,
            event_type="created",
            path=rf"C:\Users\demo\Projets\module_{i}.py.bak",
            entropy=4.1,
        )
        for i in range(30)
    ]
    return Alert(
        window_start=t0,
        window_end=t0 + timedelta(seconds=5),
        watched_path=r"C:\Users\demo\Projets",
        process=ProcessInfo(
            pid=4120,
            name="backup_tool.exe",
            exe=r"C:\Program Files\BackupTool\backup_tool.exe",
            username="demo",
        ),
        signals=DetectionSignals(
            files_modified=62,
            distinct_extensions=4,
            new_extensions=[".bak"],
            mean_entropy=4.2,
            write_rate_per_sec=12.4,
        ),
        severity_hint=Severity.MEDIUM,
        triggered_rules=["mass_modification", "extension_change"],
        sample_events=events,
    )


def canary_alert() -> Alert:
    """Peu de volume mais un fichier leurre touché : le code doit empêcher « bénin »."""
    t0 = utcnow()
    return Alert(
        window_start=t0,
        window_end=t0 + timedelta(seconds=1),
        watched_path=r"C:\Users\demo\Documents",
        signals=DetectionSignals(files_modified=3, canary_triggered=True),
        severity_hint=Severity.HIGH,
        triggered_rules=["canary_touched"],
        sample_events=[
            FileEventRecord(
                timestamp=t0,
                event_type="modified",
                path=r"C:\Users\demo\Documents\.canary\!_documents_importants.txt",
            )
        ],
    )


SCENARIOS = [
    ("1. Attaque évidente", "ransomware ou suspicious, enquête = oui", attack_alert),
    ("2. Sauvegarde légitime", "benign probable (dépend du LLM), sinon suspicious", backup_alert),
    ("3. Canari touché seul", "JAMAIS benign (garde-fou en code), enquête = oui", canary_alert),
]


# --------------------------------------------------------------------------- exécution
def show(name: str, expected: str, out: dict) -> None:
    r = out["triage"]
    audit = out["audit_log"][0].detail
    print(f"\n=== {name} ===")
    print(f"attendu      : {expected}")
    print(f"verdict      : {r.verdict.value} (confiance {r.confidence:.2f})")
    print(f"severite     : {r.severity.value}")
    print(f"statut       : {out['status'].value}")
    print(f"enquete      : {'oui' if r.needs_investigation else 'non'}")
    if audit["guardrails"]:
        print("garde-fous   : " + "; ".join(audit["guardrails"]))
    print(f"raisonnement : {r.reasoning}")
    if out.get("error"):
        print(f"!! LE LLM A ECHOUE ({out['error']}) : voir le message d'erreur affiché plus haut.")


def run(node) -> bool:
    """Lance les scénarios. Retourne True si tout s'est passé sans panne ni garde-fou violé."""
    ok = True
    for name, expected, build in SCENARIOS:
        out = node(new_state(build()))
        show(name, expected, out)
        if out.get("error"):
            ok = False
        if name.startswith("3.") and (
            out["triage"].verdict == Verdict.BENIGN or out["status"] != IncidentStatus.INVESTIGATING
        ):
            print("!! ERREUR : le garde-fou du canari n'a pas fonctionné.")
            ok = False
    return ok


def main() -> int:
    os.chdir(ROOT)  # config.py lit le .env relatif au dossier courant
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    try:
        from app.config import get_settings

        settings = get_settings()
        print(f"Fournisseur : {settings.llm_provider} | modèle : {settings.llm_model}")
        node = make_triage_node(settings=settings)
    except Exception as exc:  # clé manquante, .env invalide, dépendance absente...
        print(f"Configuration invalide : {type(exc).__name__}: {exc}")
        return 1

    ok = run(node)
    print("\n" + ("Essai terminé." if ok else "Essai terminé AVEC PROBLEMES (voir les messages ci-dessus)."))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())