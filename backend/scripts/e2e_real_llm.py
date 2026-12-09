from __future__ import annotations
import os
import psutil
from app.schemas.alert import ProcessInfo
import asyncio
import json
import queue
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from enum import Enum
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from app.config import get_settings
from app.agents.graph import build_graph
from app.agents.state import new_state
from app.monitor.watcher import FileWatcher
from app.monitor.canary import CanaryManager


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

SIMULATOR = Path(__file__).resolve().parent / "ransomware_simulator.py"

FILE_COUNT = 50
ENCRYPT_DELAY = 0.02
ALERT_TIMEOUT = 20

settings = get_settings()


# ---------------------------------------------------------
# Helpers
# ---------------------------------------------------------

def serialize(obj: Any):
    if isinstance(obj, BaseModel):
        return obj.model_dump(mode="json")

    if isinstance(obj, Enum):
        return obj.value

    if isinstance(obj, dict):
        return {str(k): serialize(v) for k, v in obj.items()}

    if isinstance(obj, (list, tuple)):
        return [serialize(v) for v in obj]

    if isinstance(obj, (Path, datetime)):
        return str(obj)

    return obj


def print_json(title: str, data: Any):
    print(f"\n{'=' * 65}")
    print(title)
    print('=' * 65)
    print(json.dumps(serialize(data), indent=2, ensure_ascii=False, default=str))


def check_llm_configuration():
    agents = {
        "TRIAGE": settings.triage_llm_provider,
        "INVESTIGATOR": settings.investigator_llm_provider,
        "REPORTER": settings.reporter_llm_provider,
    }

    print("\n===== LLM CONFIGURATION =====")

    for agent, provider in agents.items():
        provider = provider.lower()
        key = getattr(settings, f"{provider}_api_key", None)

        if key is None or not key.get_secret_value().strip():
            raise RuntimeError(
                f"{agent}: API key missing for provider '{provider}'."
            )

        model_field = f"{agent.lower()}_llm_model"
        model = getattr(settings, model_field)

        print(f"{agent}: provider={provider}, model={model}, API key=OK")


def run_simulator(*args, timeout=120):
    command = [
        sys.executable,
        str(SIMULATOR),
        *map(str, args),
    ]

    print("\n$ " + " ".join(command))

    return subprocess.run(
        command,
        check=True,
        timeout=timeout,
        text=True,
    )


def run_simulator_with_pid(*args, timeout=120):
    command = [
        sys.executable,
        str(SIMULATOR),
        *map(str, args),
    ]

    print("\n$ " + " ".join(command))

    process = subprocess.Popen(command, text=True)

    # Capture process identity before it exits.
    simulator_create_time = psutil.Process(process.pid).create_time()

    try:
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise

    if returncode != 0:
        raise subprocess.CalledProcessError(returncode, command)

    return process.pid, simulator_create_time, command

# ---------------------------------------------------------
# Main E2E test
# ---------------------------------------------------------

def main():
    sandbox_root = Path(
        tempfile.mkdtemp(prefix="antiransomwhere-e2e-", dir="/tmp")
    )

    sandbox = sandbox_root / "watched"

    watcher = None
    watcher_started = False
    encryption_started = False
    restored = False

    alert_queue = queue.Queue(maxsize=1)

    def on_alert(alert):
        print("\n[MONITOR] Alert received!")

        try:
            alert_queue.put_nowait(alert)
        except queue.Full:
            pass

    try:
        print("\n" + "=" * 65)
        print("ANTI-RANSOMWARE END-TO-END TEST")
        print("=" * 65)

        # 1. Check LLM configuration
        check_llm_configuration()

        if not settings.dry_run:
            raise RuntimeError(
                "Safety check failed: dry_run must remain True."
            )

        print("\n[SAFETY] dry_run=True")

        # 2. Initialize isolated sandbox
        print("\n[1/6] Creating isolated sandbox...")

        run_simulator(
            "init",
            "--dir", sandbox,
            "--count", FILE_COUNT,
        )

        print(f"[SANDBOX] {sandbox}")
        print(f"[SANDBOX] {FILE_COUNT} dummy files created.")

        # 3. Override monitor paths without changing .env
        test_settings = settings.model_copy(
            update={
                "watched_paths": [sandbox],
                "canary_dir": sandbox / ".canary",
                "window_seconds": 5.0,
                "dedup_cooldown_seconds": 30.0,
                "dry_run": True,
            }
        )

        # 4. Deploy canaries and start watcher
        print("\n[2/6] Deploying canary files...")

        canary = CanaryManager(test_settings.canary_dir)
        canary.deploy()

        print("[CANARY] Deployed.")

        print("\n[3/6] Starting FileWatcher...")

        watcher = FileWatcher(
            settings=test_settings,
            on_alert=on_alert,
            canary=canary,
        )

        watcher.start()
        watcher_started = True

        print("[MONITOR] Watching sandbox.")

        # 5. Simulate ransomware behavior
        print("\n[4/6] Starting ransomware simulation...")

        simulator_pid, simulator_create_time, simulator_command = run_simulator_with_pid(            
            "encrypt",
            "--dir", sandbox,
            "--delay", ENCRYPT_DELAY,)

        encryption_started = True

        print("[SIMULATOR] Encryption simulation completed.")

        # Wait for the monitor alert
        print("\n[MONITOR] Waiting for detection...")

        try:
            alert = alert_queue.get(timeout=ALERT_TIMEOUT)
        except queue.Empty:
            raise RuntimeError(
                "No alert received. Check monitor thresholds and events."
            )

        alert.process = ProcessInfo(
        pid=simulator_pid,
        name=Path(sys.executable).name,
        exe=sys.executable,
        cmdline=simulator_command,
        parent_pid=os.getpid(),
        create_time=simulator_create_time,
)    

        print_json("DETECTED ALERT", alert)

        # Stop watcher before graph execution and restoration
        watcher.stop()
        watcher_started = False

        # 6. Run the complete LangGraph
        print("\n[5/6] Running LangGraph with real LLMs...")

        graph = build_graph(settings=test_settings)

        initial_state = new_state(alert)

        result = asyncio.run(graph.ainvoke(initial_state))

        print("\n[6/6] Graph execution completed.")

        print_json("FINAL INCIDENT STATUS", result.get("status"))

        print_json("TRIAGE RESULT", result.get("triage"))

        print_json(
            "INVESTIGATION RESULT",
            result.get("investigation"),
        )

        print_json(
            "PROPOSED RESPONSE ACTIONS",
            result.get("proposed_actions", []),
        )

        print_json("FINAL INCIDENT REPORT", result.get("report"))

        print_json("AUDIT LOG", result.get("audit_log", []))

        # Summarize whether real LLM calls succeeded
        audit = result.get("audit_log", [])

        print("\n===== LLM EXECUTION SUMMARY =====")

        for entry in audit:
            entry = serialize(entry)

            if not isinstance(entry, dict):
                continue

            event = entry.get("event")
            detail = entry.get("detail") or {}

            if event in (
                "triage_completed",
                "investigation_completed",
                "report_generated",
                "report_fallback_used",
            ):
                print(f"\nEvent: {event}")
                print(json.dumps(detail, indent=2, ensure_ascii=False, default=str))

        print("\n[RESULT] End-to-end graph execution finished.")

    finally:
        # Stop monitoring before restoring files
        if watcher_started and watcher is not None:
            print("\n[CLEANUP] Stopping watcher...")
            watcher.stop()

        # Restore only if encryption completed and manifest confirms it
        manifest = sandbox / ".sim_manifest.json"

        if manifest.exists():
            try:
                manifest_data = json.loads(manifest.read_text())
                state = manifest_data.get("state")

                if state == "encrypted":
                    print("\n[CLEANUP] Restoring sandbox files...")

                    run_simulator(
                        "restore",
                        "--dir", sandbox,
                        timeout=60,
                    )

                    restored = True

                elif state == "clean":
                    locked_files = list(sandbox.rglob("*.locked"))

                    if locked_files:
                        print(
                            "\n[WARNING] Partial encryption detected. "
                            "Sandbox preserved for recovery."
                        )
                    else:
                        restored = True

            except Exception as exc:
                print(f"\n[WARNING] Automatic restoration failed: {exc}")
                print(f"[WARNING] Sandbox preserved at: {sandbox}")

        if restored:
            shutil.rmtree(sandbox_root, ignore_errors=True)
            print("\n[CLEANUP] Sandbox restored and removed.")
        else:
            print(f"\n[CLEANUP] Sandbox preserved at: {sandbox_root}")


if __name__ == "__main__":
    main()
