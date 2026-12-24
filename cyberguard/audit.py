from pathlib import Path
from datetime import datetime, timezone
from .analyzers.secrets import scan_secrets
from .analyzers.configuration import scan_configuration
from .analyzers.dependencies import scan_dependency_files
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
def audit_project(target: Path) -> dict:
    root = target.expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Target is not a directory: {root}")
    findings = scan_secrets(root) + scan_configuration(root) + scan_dependency_files(root)
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["path"], f["rule_id"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    return {"tool": "CyberGuard CLI", "version": "1.0.0", "generated_at": datetime.now(timezone.utc).isoformat(), "target": str(root), "scope": "local static review only; no network requests or exploitation", "summary": counts, "total_findings": len(findings), "findings": findings}
