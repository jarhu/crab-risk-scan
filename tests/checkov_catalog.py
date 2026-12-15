"""Regenerate crab_risk_scan/engines/checkov-checks.json from the pinned Checkov engine.

Maintainer tool, not a test: run it with the interpreter of the pinned Checkov virtual environment,
for example `DIR/venvs/checkov/bin/python -I tests/checkov_catalog.py > crab_risk_scan/engines/checkov-checks.json`
(`Scripts\\python.exe` on Windows). It never imports crab_risk_scan, and the core never imports it.
"""
import contextlib
import io
import json
import re
import sys
from pathlib import Path

SOURCE = "https://github.com/bridgecrewio/checkov"
LINK = "https://github.com/bridgecrewio/checkov/blob/main/"
# Every framework for which checkov.docs_generator.get_checks lists checks, except `secrets`, whose
# findings get a fixed CRAB message. Helm, Kustomize and Terraform plan reuse these entries.
FRAMEWORKS = ("ansible", "argo_workflows", "arm", "azure_pipelines", "bicep", "bitbucket_configuration",
              "bitbucket_pipelines", "circleci_pipelines", "cloudformation", "dockerfile", "github_actions",
              "github_configuration", "gitlab_ci", "gitlab_configuration", "kubernetes", "openapi", "serverless",
              "terraform")
PATH = re.compile(r"checkov/[A-Za-z0-9_./-]+\.(?:py|json|yaml)")


def notice(version):
    return (f"Check IDs, names and source paths are copied from Checkov {version} (Apache-2.0, {SOURCE}). "
            "All other content of this file is written by the CRAB project and licensed under Apache-2.0.")


def render(catalog):
    """Deterministic JSON: sorted keys, one check ID per line, ASCII only, LF line endings."""
    blocks = []
    for name in sorted(catalog["frameworks"]):
        checks = catalog["frameworks"][name]
        rows = ",\n".join(f"      {json.dumps(check)}: {json.dumps(checks[check])}" for check in sorted(checks))
        blocks.append(f"    {json.dumps(name)}: {{\n{rows}\n    }}")
    return (f'{{\n  "checkov": {json.dumps(catalog["checkov"])},\n  "frameworks": {{\n' + ",\n".join(blocks)
            + f'\n  }},\n  "notice": {json.dumps(catalog["notice"])},\n  "source": {json.dumps(catalog["source"])},'
            f'\n  "version": {json.dumps(catalog["version"])}\n}}\n')


def collect():
    from checkov import version as checkov_version
    from checkov.docs_generator import get_checks

    version = checkov_version.version.split("+", 1)[0]
    root = Path(checkov_version.__file__).resolve().parent.parent
    frameworks = {}
    for framework in FRAMEWORKS:
        checks = {}
        for check, _, _, name, _, link in get_checks([framework]):
            path = link[len(LINK):] if link.startswith(LINK) else ""
            if not PATH.fullmatch(path) or ".." in path.split("/") or not (root / path).is_file():
                raise SystemExit(f"unexpected source link for {framework} {check}")
            entry = [name, path]
            if entry not in checks.setdefault(check, []):
                checks[check].append(entry)
        if not checks:
            raise SystemExit(f"no checks for {framework}")
        frameworks[framework] = {check: sorted(entries) for check, entries in checks.items()}
    return {"version": 1, "checkov": version, "source": f"{SOURCE}/tree/{version}", "notice": notice(version),
            "frameworks": frameworks}


def main():
    # Loading the registries may log; keep stdout for the catalogue alone.
    with contextlib.redirect_stdout(io.StringIO()):
        catalog = collect()
    sys.stdout.buffer.write(render(catalog).encode("ascii"))


if __name__ == "__main__":
    main()
