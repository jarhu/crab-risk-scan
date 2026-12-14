"""CVSS v3 base metrics for advisory evidence, independent of scanner-specific severity labels."""
import math

# FIRST CVSS v3.1 specification sections 6–7 and Appendix A. The v3.0 and
# v3.1 base equations are identical. Optional metrics do not affect the base score.
_BASE = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "NLH", "I": "NLH", "A": "NLH"}
_OPTIONAL = {"E": "XUPFH", "RL": "XOTWU", "RC": "XURC", "CR": "XLMH", "IR": "XLMH", "AR": "XLMH",
             **{"M" + key: "X" + values for key, values in _BASE.items()}}
_ALLOWED = {**_BASE, **_OPTIONAL}


def base_score(vector):
    """Return a CVSS 3.0/3.1 base score or None for malformed or unsupported evidence."""
    if not isinstance(vector, str) or len(vector) > 256:
        return None
    version, *parts = vector.split("/")
    if version not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics = {}
    for part in parts:
        key, _, value = part.partition(":")
        if key in metrics or len(value) != 1 or value not in _ALLOWED.get(key, ""):
            return None
        metrics[key] = value
    if not _BASE.keys() <= metrics.keys():
        return None

    impact_weight = {"N": 0, "L": 0.22, "H": 0.56}
    iss = 1 - math.prod(1 - impact_weight[metrics[key]] for key in "CIA")
    changed = metrics["S"] == "C"
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
    ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[metrics["PR"]]
    ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
    score = (impact + 8.22 * av * ac * pr * ui) * (1.08 if changed else 1)
    # FIRST Roundup converts to five decimal places before rounding up to a tenth.
    return (round(min(score, 10) * 100000) + 9999) // 10000 / 10


def score_severity(score):
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "none"
