set -uo pipefail
IMAGE="${1:-devis:ci}"
OUT=reports
rm -rf "$OUT" && mkdir -p "$OUT"

run() { 
  local report="$1"; shift
  if ! "$@"; then echo "::error::Echec d'execution de $1" >&2; rm -f "$report"; fi
}

run $OUT/gitleaks.json gitleaks git . --log-opts=HEAD --redact --exit-code 0 \
  --report-format json --report-path $OUT/gitleaks.json
run $OUT/trivy.json trivy image --scanners vuln --format json --output $OUT/trivy.json "$IMAGE"
run $OUT/sbom.cdx.json syft scan "docker:$IMAGE" -o "cyclonedx-json=$OUT/sbom.cdx.json"
run $OUT/grype.json grype "sbom:$OUT/sbom.cdx.json" -o json --file $OUT/grype.json
