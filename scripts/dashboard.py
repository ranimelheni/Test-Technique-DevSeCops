#!/usr/bin/env python3
import html
import io
import json
import os
import subprocess
import zipfile
from pathlib import Path


def gh(path):
    return subprocess.run(["gh", "api", path], check=True, capture_output=True).stdout


def history(repo, limit=30):
    artifacts = json.loads(gh(f"repos/{repo}/actions/artifacts?per_page=100"))["artifacts"]
    runs = []
    for a in artifacts:
        # seules les exécutions de main alimentent le tableau (pas les PR ni les forks)
        if not a["name"].startswith("evidence-") or a["expired"] or a["workflow_run"]["head_branch"] != "main" \
                or a["workflow_run"]["head_repository_id"] != a["workflow_run"]["repository_id"]:
            continue
        with zipfile.ZipFile(io.BytesIO(gh(f"repos/{repo}/actions/artifacts/{a['id']}/zip"))) as z:
            if "summary.json" in z.namelist():
                runs.append(json.loads(z.read("summary.json")))
        if len(runs) == limit:
            break
    return sorted(runs, key=lambda r: r["run"])


def render(runs):
    esc = lambda value: html.escape(str(value))
    peak = max((sum(r["counts"].get("trivy", {}).values()) for r in runs), default=0) or 1
    colors = {"CRITICAL": "#b00020", "HIGH": "#e8710a", "MEDIUM": "#f2b600", "LOW": "#5b8def", "UNKNOWN": "#999"}
    rows = []
    for r in runs:
        counts = r["counts"].get("trivy", {})
        bar = "".join(f'<span style="display:inline-block;height:14px;width:{counts.get(s, 0) / peak * 300:.1f}px;'
                      f'background:{c}" title="{s}: {counts.get(s, 0)}"></span>' for s, c in colors.items())
        numbers = " / ".join(str(counts.get(s, 0)) for s in colors)
        states = "".join(f"<td>{'✅' if c['ok'] else '❌'}</td>" for c in r["controls"].values())
        rows.append(f"<tr><td>#{esc(r['run'])}</td><td>{esc(r['commit'][:8])}</td><td>{bar}</td>"
                    f"<td>{numbers}</td>{states}</tr>")
    controls = runs[-1]["controls"] if runs else {}
    head = "".join(f"<th>{esc(n)}</th>" for n in controls)
    refs = "".join(f"<tr><td>{esc(n)}</td><td>{esc(c['iso27001'])}</td><td>{esc(c['dora'])}</td></tr>"
                   for n, c in controls.items())
    return f"""<!doctype html><html lang="fr"><meta charset="utf-8"><title>Tableau de bord sécurité</title>
<style>body{{font-family:sans-serif;margin:2rem}}td,th{{border:1px solid #ccc;padding:4px 8px}}table{{border-collapse:collapse;margin-bottom:2rem}}</style>
<h1>Tableau de bord sécurité</h1>
<table><tr><th>Build</th><th>Commit</th><th>Vulnérabilités (Trivy)</th><th>C / H / M / L / U</th>{head}</tr>{''.join(rows)}</table>
<h2>Références</h2><table><tr><th>Contrôle</th><th>ISO 27001</th><th>DORA</th></tr>{refs}</table></html>"""


if __name__ == "__main__":
    Path("site").mkdir(exist_ok=True)
    Path("site/index.html").write_text(render(history(os.environ["GITHUB_REPOSITORY"])), encoding="utf-8")
