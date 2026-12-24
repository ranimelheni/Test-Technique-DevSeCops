import argparse
import datetime as dt
import json
import os
import sys
from collections import Counter
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"]
REFERENCES = {
    "gitleaks": ("A.8.4, A.5.17", "Art. 9"),
    "trivy": ("A.8.8", "Art. 25"),
    "sbom": ("A.5.9", "Art. 8"),
    "grype": ("A.8.8", "Art. 10"),
}


def load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_exceptions(path: Path, today: dt.date):
    data = json.loads(path.read_text(encoding="utf-8"))
    active, expired = {}, []
    for entry in data["exceptions"]:
        missing = [k for k in ("id", "package", "justification", "owner", "expires") if not entry.get(k)]
        if missing:
            raise ValueError(f"exception incomplète {entry.get('id', '?')} : {', '.join(missing)}")
        if dt.date.fromisoformat(entry["expires"]) < today:
            expired.append(entry)
        else:
            active[(entry["id"], entry["package"])] = entry
    return active, expired


def trivy_vulns(report):
    return [v for r in report.get("Results") or [] for v in r.get("Vulnerabilities") or []]


def evaluate(reports: Path, exceptions: Path, today: dt.date):
    result = {"controls": {}, "counts": {}, "blocking": [], "accepted": [], "expired": []}

    def control(name, ok, detail):
        iso, dora = REFERENCES[name]
        result["controls"][name] = {"ok": ok, "detail": detail, "iso27001": iso, "dora": dora}

    leaks = load(reports / "gitleaks.json")
    if leaks is None:
        control("gitleaks", False, "rapport absent ou illisible")
    else:
        control("gitleaks", not leaks, f"{len(leaks)} secret(s) détecté(s)")
        result["blocking"] += [
            f"Secret {x['RuleID']} dans {x['File']} (commit {x.get('Commit', '')[:8]})" for x in leaks
        ]

    try:
        active, expired = load_exceptions(exceptions, today)
        result["expired"] = [f"{e['id']} ({e['package']}), expirée le {e['expires']}" for e in expired]
        exception_error = None
    except (OSError, ValueError, KeyError) as exc:
        active, exception_error = {}, f"fichier d'exceptions invalide : {exc}"
        result["blocking"].append(exception_error)

    trivy = load(reports / "trivy.json")
    if trivy is None:
        control("trivy", False, "rapport absent ou illisible")
    else:
        vulns = trivy_vulns(trivy)
        result["counts"]["trivy"] = dict(Counter(v.get("Severity", "UNKNOWN") for v in vulns))
        blocked = []
        for v in vulns:
            if v.get("Severity") != "CRITICAL" or not v.get("FixedVersion"):
                continue
            label = f"{v['VulnerabilityID']} {v['PkgName']} {v['InstalledVersion']} -> {v['FixedVersion']}"
            if (v["VulnerabilityID"], v["PkgName"]) in active:
                result["accepted"].append(label)
            else:
                blocked.append(label)
        result["blocking"] += blocked
        control("trivy", not blocked and not exception_error,
                exception_error or f"{len(blocked)} critique(s) avec correctif")

    sbom = load(reports / "sbom.cdx.json")
    components = (sbom or {}).get("components") or []
    control("sbom", bool(components), f"{len(components)} composant(s) inventorié(s)")

    grype = load(reports / "grype.json")
    if grype is None:
        control("grype", False, "rapport absent ou illisible")
    else:
        matches = grype.get("matches") or []
        result["counts"]["grype"] = dict(
            Counter(m["vulnerability"].get("severity", "Unknown").upper() for m in matches))
        control("grype", True, f"{len(matches)} correspondance(s), informatif")

    result["passed"] = all(c["ok"] for c in result["controls"].values()) and not result["blocking"]
    return result


def to_markdown(result):
    lines = [f"## Résultat : {'✅ RÉUSSI' if result['passed'] else '❌ ÉCHEC'}", "",
             "| Contrôle | État | Détail | ISO 27001 | DORA |", "|---|---|---|---|---|"]
    for name, c in result["controls"].items():
        lines.append(f"| {name} | {'✅' if c['ok'] else '❌'} | {c['detail']} | {c['iso27001']} | {c['dora']} |")
    lines += ["", "| Outil | " + " | ".join(SEVERITIES) + " |", "|---" * (len(SEVERITIES) + 1) + "|"]
    for tool, counts in result["counts"].items():
        lines.append(f"| {tool} | " + " | ".join(str(counts.get(s, 0)) for s in SEVERITIES) + " |")
    for title, key in (("Points bloquants", "blocking"), ("Vulnérabilités acceptées (exception active)", "accepted"),
                       ("Exceptions expirées", "expired")):
        if result[key]:
            lines += ["", f"### {title}"] + [f"- {item}" for item in result[key]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, default=Path("reports"))
    parser.add_argument("--exceptions", type=Path, default=Path("security/exceptions.json"))
    args = parser.parse_args()

    result = evaluate(args.reports, args.exceptions, dt.date.today())
    result["date"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    result["run"] = int(os.environ.get("GITHUB_RUN_NUMBER", 0))
    result["commit"] = os.environ.get("GITHUB_SHA", "local")

    args.reports.mkdir(exist_ok=True)
    markdown = to_markdown(result)
    (args.reports / "summary.md").write_text(markdown, encoding="utf-8")
    (args.reports / "summary.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(markdown)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(markdown)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
