from pathlib import Path
def scan_dependency_files(root: Path) -> list[dict]:
    findings = []
    checks = {
        "requirements.txt": "Python dependency list found; pin and audit dependency versions.",
        "Pipfile": "Pipenv dependency manifest found; review lockfile and package sources.",
        "poetry.lock": "Poetry lockfile found; run a dependency vulnerability audit.",
        "package-lock.json": "NPM lockfile found; run npm audit in the project environment.",
        "yarn.lock": "Yarn lockfile found; audit dependencies with the matching package manager.",
        "pnpm-lock.yaml": "PNPM lockfile found; audit dependencies with the matching package manager.",
        "composer.lock": "Composer lockfile found; audit PHP dependencies.",
        "Cargo.lock": "Cargo lockfile found; audit Rust dependencies.",
        "Gemfile.lock": "Bundler lockfile found; audit Ruby dependencies.",
    }
    for name, advice in checks.items():
        for p in root.rglob(name):
            if any(part in {".git", ".venv", "venv", "node_modules"} for part in p.parts): continue
            findings.append({"rule_id":"CG201","title":"Dependency manifest detected","severity":"info","path":str(p.relative_to(root)),"line":None,"evidence":"Filename only","recommendation":advice})
    return findings
