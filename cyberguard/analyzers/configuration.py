from __future__ import annotations
import json, os, stat
from pathlib import Path
SENSITIVE_NAMES={".env",".env.production","id_rsa","id_ed25519","credentials.json","service-account.json"}
def scan_configuration(root: Path) -> list[dict]:
    findings=[]
    for path in root.rglob("*"):
        if not path.is_file() or any(p in {".git",".venv","venv","node_modules","__pycache__"} for p in path.parts): continue
        rel=str(path.relative_to(root)); name=path.name.lower()
        try: mode=path.stat().st_mode
        except OSError: continue
        if name in SENSITIVE_NAMES:
            findings.append({"rule_id":"CG101","title":"Sensitive configuration file present","severity":"medium","path":rel,"line":None,"evidence":"Filename only","recommendation":"Confirm this file is excluded from version control and has restrictive permissions."})
        if os.name=="posix" and mode & stat.S_IROTH and name in SENSITIVE_NAMES:
            findings.append({"rule_id":"CG102","title":"Sensitive file is readable by other users","severity":"high","path":rel,"line":None,"evidence":oct(stat.S_IMODE(mode)),"recommendation":"Restrict permissions, for example chmod 600 on the sensitive file."})
        if name==".gitignore":
            try:
                text=path.read_text(encoding="utf-8",errors="ignore")
                if ".env" not in text and "*.pem" not in text:
                    findings.append({"rule_id":"CG103","title":"Git ignore may not exclude secrets","severity":"low","path":rel,"line":None,"evidence":"Missing common ignore entries","recommendation":"Review whether .env and private key files should be ignored."})
            except OSError: pass
        if name in {"firebase.json",".firebaserc"}:
            findings.append({"rule_id":"CG104","title":"Firebase configuration detected","severity":"info","path":rel,"line":None,"evidence":"Configuration filename only","recommendation":"Review Firestore/Storage rules and verify access is least-privilege; this tool does not contact Firebase."})
        if name=="package.json":
            try:
                data=json.loads(path.read_text(encoding="utf-8")); scripts=data.get("scripts",{}) if isinstance(data,dict) else {}
                for key,value in scripts.items():
                    if key=="start" and isinstance(value,str) and ("--host 0.0.0.0" in value or "--host=0.0.0.0" in value):
                        findings.append({"rule_id":"CG105","title":"Development server may bind to all interfaces","severity":"low","path":rel,"line":None,"evidence":"start script binding","recommendation":"Confirm public network exposure is intentional and protected."})
            except (OSError,json.JSONDecodeError):
                findings.append({"rule_id":"CG106","title":"Invalid package.json","severity":"low","path":rel,"line":None,"evidence":"JSON parse failed","recommendation":"Validate the JSON syntax."})
    return findings
