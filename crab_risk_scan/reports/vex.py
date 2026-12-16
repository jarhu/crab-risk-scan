"""CycloneDX 1.6 VEX document for dependency and container vulnerabilities.

License findings are policy results, not vulnerabilities, and are excluded.
Each correlation group of eligible findings becomes one vulnerability, named
after its lead observation; the other identifiers become references.
Exceptions only set an analysis state while they suppress the finding; an
expired exception, or members whose analyses differ, leave the vulnerability
``in_triage``.
"""
import hashlib
import uuid

from ..cvss import score_severity
from ..evidence import purl_identity
from ..triage import TIEBREAK_QUALIFIERS
from . import summary

CATEGORIES = ("sca", "container")
STATES = {"accepted": "exploitable", "false_positive": "false_positive", "not_affected": "not_affected"}


def cvss_method(vector):
    if not vector:
        return "other"
    if vector.startswith("CVSS:4.0/"):
        return "CVSSv4"
    if vector.startswith("CVSS:3.1/"):
        return "CVSSv31"
    if vector.startswith("CVSS:3.0/"):
        return "CVSSv3"
    if vector.startswith(("AV:", "(AV:")):
        return "CVSSv2"
    return "other"


def ratings(finding):
    cvss = finding.get("cvss")
    if cvss:
        rating = {"score": cvss["score"], "severity": score_severity(cvss["score"]),
                  "method": cvss_method(cvss.get("vector"))}
        if cvss.get("vector"):
            rating["vector"] = cvss["vector"]
        if cvss.get("source"):
            rating["source"] = {"name": cvss["source"]}
        return [rating]
    return [{"severity": finding["severity"], "method": "other", "source": {"name": "crab-risk-scan"}}]


def source(identifier):
    url = summary.advisory_url(identifier)
    upper = identifier.upper()
    if upper.startswith("CVE-"):
        return {"name": "NVD", "url": url}
    if upper.startswith("GHSA-"):
        return {"name": "GitHub", "url": url}
    if url:
        return {"name": "OSV", "url": url}
    return None


def component_ref(finding):
    package = finding.get("package") or {}
    if package.get("purl"):
        return package["purl"]
    digest = hashlib.sha256("\0".join(str(package.get(key) or "") for key in ("ecosystem", "name", "version"))
                            .encode("utf-8")).hexdigest()[:16]
    return f"crab-component-{digest}"


def analysis(finding):
    exception = finding.get("exception") if finding.get("suppressed") else None
    if not exception or exception.get("status") not in STATES:
        return {"state": "in_triage"}
    result = {"state": STATES[exception["status"]]}
    if exception["status"] == "accepted":
        result["response"] = ["will_not_fix"]
    if exception["status"] == "not_affected" and exception.get("justification"):
        result["justification"] = exception["justification"]
    if exception.get("reason"):
        result["detail"] = exception["reason"]
    return result


def identity(finding):
    """The component identity of a finding's package: the base package URL key with only the `arch`, `type` and
    `classifier` qualifiers and the subpath, so qualifier-only spellings of one package share a component. An
    unparsable package URL keeps today's identity, the raw purl or a CRAB component reference."""
    package = finding["package"]
    purl = package.get("purl")
    parsed = (purl_identity(purl, package.get("version")) or purl_identity(purl, None)) if purl else None
    if parsed is None:
        return ("raw", component_ref(finding))
    key, pairs, subpath = parsed
    return ("purl", key, tuple(pair for pair in pairs if pair[0] in TIEBREAK_QUALIFIERS), subpath)


def spelling_key(finding):
    """Prefer the package URL with the fewest qualifiers, then the shortest, then the first in sort order."""
    package = finding["package"]
    purl = package["purl"]
    parsed = purl_identity(purl, package.get("version")) or purl_identity(purl, None)
    return (len(parsed[1]), len(purl), purl)


def components_of(findings):
    """(identity -> component, identity -> bom-ref) for the packages of `findings`."""
    spellings = {}
    for finding in findings:
        spellings.setdefault(identity(finding), []).append(finding)
    components, refs = {}, {}
    for key, members in spellings.items():
        if key[0] == "raw":
            chosen, ref = members[0], key[1]
        else:
            chosen = min(members, key=spelling_key)
            ref = chosen["package"]["purl"]
        package = chosen["package"]
        component = {"type": "library", "bom-ref": ref, "name": package["name"]}
        if package.get("version"):
            component["version"] = package["version"]
        if package.get("purl"):
            component["purl"] = package["purl"]
        components[ref] = component
        refs[key] = ref
    return components, refs


def recommendation(members, name):
    fixed = []
    for finding in members:
        if finding.get("fixed_version") and finding["fixed_version"] not in fixed:
            fixed.append(finding["fixed_version"])
    if len(fixed) == 1:
        return f"Upgrade {name} to {fixed[0]}."
    if fixed:
        return (f"The correlated advisories record different fixed versions of {name}: {', '.join(sorted(fixed))}. "
                "Verify the applicable release line in the advisories before upgrading.")
    if any(finding.get("risk_type") == "malicious" for finding in members):
        return f"Remove {name} and rebuild from a clean lockfile."
    return None


def render(report, generated_at=None):
    findings = [f for f in report["findings"]
                if f["category"] in CATEGORIES and f.get("package") and f.get("risk_type") != "license"]
    components, refs = components_of(findings)
    vulnerabilities = []
    # One vulnerability per correlation group of eligible findings, represented by its lead. Exceptions do not
    # choose the lead, so adding one changes the analysis, not the vulnerability's identity.
    for group, members in summary.units(report, findings):
        first = summary.lead(members, open_first=False)
        others = [finding for finding in members if finding is not first]
        package = first["package"]
        vulnerability = {"bom-ref": "crab-" + first["fingerprint"], "id": first["rule"]}
        origin = source(first["rule"])
        if origin:
            vulnerability["source"] = origin
        identifiers = []
        for value in [*(f["rule"] for f in others), *(a for f in (first, *others) for a in f.get("aliases") or ())]:
            if value != first["rule"] and value not in identifiers:
                identifiers.append(value)
        references = []
        for alias in identifiers:
            entry = {"id": alias}
            alias_source = source(alias)
            if alias_source:
                entry["source"] = alias_source
            else:
                entry["source"] = {"name": "unknown"}
            references.append(entry)
        if references:
            vulnerability["references"] = references
        rated = []
        for finding in (first, *others):
            for rating in ratings(finding):
                if rating not in rated:
                    rated.append(rating)
        vulnerability["ratings"] = rated
        cwes = sorted({number for finding in members for number in summary.cwe_numbers(finding)})
        if cwes:
            vulnerability["cwes"] = cwes
        advice = recommendation((first, *others), package["name"])
        if advice:
            vulnerability["recommendation"] = advice
        states = [analysis(finding) for finding in members]
        vulnerability["analysis"] = states[0] if all(state == states[0] for state in states) else {"state": "in_triage"}
        affects = []
        for finding in (first, *others):
            affected = {"ref": refs[identity(finding)]}
            if finding["package"].get("version"):
                affected["versions"] = [{"version": finding["package"]["version"], "status": "affected"}]
            if affected not in affects:
                affects.append(affected)
        vulnerability["affects"] = affects
        properties = [{"name": "crab:fingerprint", "value": first["fingerprint"]},
                      {"name": "crab:observations", "value": ",".join(sorted(f["fingerprint"] for f in members))}]
        if group and isinstance(group.get("id"), str):
            properties.append({"name": "crab:group", "value": group["id"]})
        properties += [{"name": "crab:category", "value": first["category"]},
                       {"name": "crab:severity", "value": first["severity"]}]
        if first.get("risk_type"):
            properties.append({"name": "crab:risk_type", "value": first["risk_type"]})
        if any(finding.get("kev") is True for finding in members):
            properties.append({"name": "crab:kev", "value": "true"})
        scores = [finding["epss"]["score"] for finding in members if finding.get("epss")]
        if scores:
            properties.append({"name": "crab:epss", "value": str(max(scores))})
        digest = next((finding["image_digest"] for finding in (first, *others) if finding.get("image_digest")), None)
        if digest:
            properties.append({"name": "crab:image_digest", "value": digest})
        vulnerability["properties"] = properties
        vulnerabilities.append(vulnerability)

    seed = "\n".join(["crab-risk-scan:vex", report["target"], report.get("revision") or "",
                      *sorted(f["fingerprint"] + ":" + analysis(f)["state"] for f in findings)])
    serial = uuid.uuid5(uuid.NAMESPACE_URL, hashlib.sha256(seed.encode("utf-8")).hexdigest())
    subject = {"type": "application", "bom-ref": "crab-subject", "name": report["target"]}
    if report.get("revision"):
        subject["version"] = report["revision"]
    metadata = {"tools": {"components": [{"type": "application", "name": report["tool"]["name"],
                                          "version": report["tool"]["version"]}]},
                "component": subject}
    stamp = summary.timestamp(generated_at)
    if stamp:
        metadata = {"timestamp": stamp, **metadata}
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": metadata,
        "components": [components[key] for key in sorted(components)],
        "vulnerabilities": vulnerabilities,
    }
