
set -uo pipefail

IMAGE="${1:-devis:ci}"
OUT="reports"

rm -rf "$OUT"
mkdir -p "$OUT"

run() {
    local report="$1"
    local tool="$2"
    shift 2

    echo ""
    echo "======================================"
    echo "Exécution : $tool"
    echo "======================================"

    if "$@"; then
        if [[ ! -s "$report" ]]; then
            echo "::error::$tool : rapport absent ou vide"
            rm -f "$report"
            return 0
        fi

        if ! python3 -m json.tool "$report" > /dev/null 2>&1; then
            echo "::error::$tool : rapport JSON invalide"
            rm -f "$report"
            return 0
        fi

        echo "$tool : rapport généré avec succès"
    else
        echo "::error::$tool : échec d'exécution"
        rm -f "$report"
    fi
}



run "$OUT/gitleaks-dir.json" "Gitleaks Directory" \
    gitleaks dir . \
    --redact \
    --exit-code 0 \
    --report-format json \
    --report-path "$OUT/gitleaks-dir.json"


run "$OUT/gitleaks-history.json" "Gitleaks Git History" \
    gitleaks git . \
    --log-opts="--all" \
    --redact \
    --exit-code 0 \
    --report-format json \
    --report-path "$OUT/gitleaks-history.json"



echo ""
echo "Fusion des rapports Gitleaks..."

if python3 - <<'PY'
import json
from pathlib import Path

out = Path("reports")

files = [
    "gitleaks-dir.json",
    "gitleaks-history.json"
]

findings = []

for filename in files:
    path = out / filename

    if not path.exists():
        raise SystemExit(f"Rapport absent : {filename}")

    with path.open(encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise SystemExit(f"Format JSON invalide : {filename}")

    findings.extend(data)

with (out / "gitleaks.json").open("w", encoding="utf-8") as f:
    json.dump(findings, f, indent=2)

print(f"Gitleaks : {len(findings)} secret(s) détecté(s)")
PY
then
    echo "Fusion Gitleaks terminée."
else
    echo "::error::Impossible de produire le rapport Gitleaks global"
    rm -f "$OUT/gitleaks.json"
fi



run "$OUT/trivy.json" "Trivy" \
    trivy image \
    --scanners vuln \
    --format json \
    --output "$OUT/trivy.json" \
    "$IMAGE"


run "$OUT/sbom.cdx.json" "Syft SBOM" \
    syft scan "docker:$IMAGE" \
    -o "cyclonedx-json=$OUT/sbom.cdx.json"


run "$OUT/grype.json" "Grype" \
    grype "sbom:$OUT/sbom.cdx.json" \
    -o json \
    --file "$OUT/grype.json"



echo ""
echo "======================================"
echo "RAPPORTS DE SÉCURITÉ"
echo "======================================"

ls -lah "$OUT/"

echo ""
echo "Scan terminé."