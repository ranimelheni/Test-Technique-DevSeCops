set -uo pipefail

IMAGE="${1:-devis:ci}"
OUT="reports"

rm -rf "$OUT"
mkdir -p "$OUT"

run() {
    local report="$1"
    shift

    if ! "$@"; then
        echo "::error::Échec d'exécution de ${1}" >&2
        rm -f "$report"
    fi
}


run "$OUT/gitleaks-dir.json" 
    gitleaks dir . 
    --redact 
    --exit-code 0 
    --report-format json 
    --report-path "$OUT/gitleaks-dir.json"


run "$OUT/gitleaks-history.json" 
    gitleaks git . 
    --log-opts="--all" 
    --redact 
    --exit-code 0 
    --report-format json 
    --report-path "$OUT/gitleaks-history.json"




python3 - <<'PY'
import json
from pathlib import Path

out = Path("reports")

report_files = [
    "gitleaks-dir.json",
    "gitleaks-history.json"
]

findings = []

for filename in report_files:
    path = out / filename

    if not path.exists():
        raise SystemExit(
            f"ERREUR : rapport Gitleaks absent : {filename}"
        )

    try:
        with path.open(encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        raise SystemExit(
            f"ERREUR : rapport Gitleaks illisible : {filename}: {e}"
        )

    if not isinstance(data, list):
        raise SystemExit(
            f"ERREUR : format JSON invalide : {filename}"
        )

    findings.extend(data)

with (out / "gitleaks.json").open("w", encoding="utf-8") as f:
    json.dump(findings, f, indent=2)

print(f"Gitleaks : {len(findings)} détection(s)")
PY



run "$OUT/trivy.json" 
    trivy image 
    --scanners vuln 
    --format json 
    --output "$OUT/trivy.json" 
    "$IMAGE"




run "$OUT/sbom.cdx.json" 
    syft scan "docker:$IMAGE" 
    -o "cyclonedx-json=$OUT/sbom.cdx.json"




run "$OUT/grype.json" 
    grype "sbom:$OUT/sbom.cdx.json" 
    -o json 
    --file "$OUT/grype.json"

echo "Rapports disponibles dans : $OUT/"
ls -lh "$OUT/"