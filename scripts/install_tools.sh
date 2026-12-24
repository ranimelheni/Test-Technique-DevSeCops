set -euo pipefail
DEST="${TOOLS_DIR:-$PWD/.tools}"
mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
GH=https://github.com

fetch() { # url sha256 fichier
  curl -sSfL --retry 3 -o "$TMP/$3" "$1"
  echo "$2  $TMP/$3" | sha256sum -c - >/dev/null || { echo "Empreinte invalide : $3" >&2; exit 1; }
}

for tool in "$@"; do
  case "$tool" in
    gitleaks) url=$GH/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
              sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
    trivy)    url=$GH/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz
              sha=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;;
    syft)     url=$GH/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz
              sha=8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8 ;;
    grype)    url=$GH/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz
              sha=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe ;;
    hadolint) fetch $GH/hadolint/hadolint/releases/download/v2.17.0/hadolint-linux-x86_64 \
                f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3 hadolint
              install -m 0755 "$TMP/hadolint" "$DEST/hadolint"; continue ;;
    *) echo "Outil inconnu : $tool" >&2; exit 1 ;;
  esac
  fetch "$url" "$sha" "$tool.tar.gz"
  tar -xzf "$TMP/$tool.tar.gz" -C "$TMP" "$tool"
  install -m 0755 "$TMP/$tool" "$DEST/$tool"
done
if [ -n "${GITHUB_PATH:-}" ]; then echo "$DEST" >> "$GITHUB_PATH"; fi
