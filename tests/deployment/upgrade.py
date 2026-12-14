"""Rehearse a v0.3.2 upgrade and restore using synthetic data and trusted checkouts."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def exercise(phase, previous):
    # Each phase runs in a fresh interpreter, with only the intended checkout on the import path.
    source = ROOT if phase == "upgrade" else previous
    sys.path.insert(0, str(source))
    from sqlalchemy import select
    import crab_risk_scan
    from crab_risk_scan.server import db, service

    check(Path(crab_risk_scan.__file__).resolve().parent == source / "crab_risk_scan", "wrong checkout")
    if phase != "upgrade":
        check(crab_risk_scan.__version__ == "0.3.2", "expected the v0.3.2 checkout")
    report = json.loads((previous / "tests/fixtures/report-v3.json").read_bytes())
    fingerprint = next(f["fingerprint"] for f in report["findings"] if f["rule"] == "B323")
    engine = db.make_engine(os.environ["TEST_UPGRADE_URL"])
    try:
        if phase == "refuse":
            try:
                db.initialize(engine)
            except RuntimeError as exc:
                if "newer than this CRAB release" in str(exc):
                    return
                raise
            raise RuntimeError("v0.3.2 accepted the upgraded database")

        sessions = db.initialize(engine)
        check(db.schema_version(sessions) == (db.SCHEMA_VERSION if phase == "upgrade" else 2), "wrong schema")
        if phase == "seed":
            with sessions.begin() as session:
                project = db.Project(key="demo", name="Upgrade rehearsal")
                session.add(project)
                session.flush()
                service.store_scan(session, project, report)
                session.add(db.ProjectException(project_id=project.id, fingerprint=fingerprint,
                                                status="false_positive", reason="Synthetic", reviewer="fixture"))
        elif phase == "upgrade":
            from crab_risk_scan.server import history, posture

            with sessions() as session:
                check(history.process_pending(session) == 1, "missing history backfill")
                check(posture.process_pending(session) == 1, "missing posture decision")
            sessions = db.initialize(engine)  # Restart after migration and backfill.

        with sessions() as session:
            scan = session.scalars(select(db.Scan)).one()
            original = service.unpack(scan.report_gz)
            check(original == report, "stored report changed")
            triaged = service.apply_exceptions(original, service.project_exceptions(session, scan.project_id))
            item = next(f for f in triaged["findings"] if f["fingerprint"] == fingerprint)
            check(item["suppressed"] and item["exception"]["reviewer"] == "fixture", "lost triage decision")
            if phase == "upgrade":
                row = session.scalars(select(db.FindingHistory).filter_by(fingerprint=fingerprint)).one()
                check(scan.posture and scan.scanned_at == scan.created_at, "lost scan time or posture")
                check(row.last_seen_scan_id == scan.id and row.stream_id == scan.stream_id, "lost finding history")
    finally:
        engine.dispose()


def rehearse(previous, postgres):
    def run(phase, url):
        subprocess.run([sys.executable, "-I", __file__, previous, "--phase", phase],
                       env=dict(os.environ, TEST_UPGRADE_URL=url), check=True)

    def backup(source, destination):
        with closing(sqlite3.connect(source)) as src, closing(sqlite3.connect(destination)) as dst:
            src.backup(dst)

    with tempfile.TemporaryDirectory() as tmp:
        live, snapshot, restored = (Path(tmp) / name for name in ("live.db", "backup.db", "restored.db"))
        url = f"sqlite:///{live.as_posix()}"
        run("seed", url)
        backup(live, snapshot)
        run("upgrade", url)
        run("refuse", url)
        backup(snapshot, restored)
        run("restore", f"sqlite:///{restored.as_posix()}")
        print("SQLite upgrade and restore passed", flush=True)

    if postgres:
        # Use the disposable Test workflow service and its matching dump/restore tools.
        def pg(*args, data=None):
            return subprocess.run(["docker", "exec", "-i", postgres, *args], input=data,
                                  stdout=subprocess.PIPE, check=True).stdout

        name = "upgrade_" + secrets.token_hex(8)
        url = "postgresql+psycopg://postgres:ci-fixture@localhost:5432/" + name
        pg("createdb", "-U", "postgres", name)
        run("seed", url)
        dump = pg("pg_dump", "-U", "postgres", "-Fc", name)
        run("upgrade", url)
        run("refuse", url)
        pg("createdb", "-U", "postgres", name + "_restore")
        pg("pg_restore", "-U", "postgres", "--exit-on-error", "-d", name + "_restore", data=dump)
        run("restore", url + "_restore")
        print("PostgreSQL upgrade and restore passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path, help="trusted v0.3.2 checkout")
    parser.add_argument("--postgres-container", help="disposable PostgreSQL service ID from the Test workflow")
    parser.add_argument("--phase", choices=("seed", "upgrade", "refuse", "restore"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.phase:
        exercise(args.phase, args.previous.resolve())
    else:
        rehearse(args.previous.resolve(), args.postgres_container)
