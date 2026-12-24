from __future__ import annotations
import re
from pathlib import Path
from typing import Iterable
PATTERNS = [
("CG001","Possible private key",re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),"high"),
("CG002","Possible cloud access key",re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),"high"),
("CG003","Possible hard-coded password or secret",re.compile(r"""(?i)\b(password|passwd|client_secret|api_secret|secret_key)\b\s*[:=]\s*['"][^'"]{6,}['"]"""),"medium"),
("CG004","Possible token embedded in source",re.compile(r"""(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*['"][A-Za-z0-9_\-./+=]{12,}['"]"""),"medium")]
SKIP_DIRS={".git",".venv","venv","node_modules","__pycache__",".tox","dist","build"}
TEXT_SUFFIXES={".py",".js",".jsx",".ts",".tsx",".java",".go",".rb",".php",".env",".ini",".cfg",".conf",".yaml",".yml",".json",".toml",".sh",".properties",".xml",".txt",".md"}
MAX_FILE_BYTES=1_000_000
def iter_text_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.parts): continue
        if path.suffix.lower() in TEXT_SUFFIXES or path.name in {"Dockerfile","Makefile"}:
            try:
                if path.stat().st_size <= MAX_FILE_BYTES: yield path
            except OSError: continue
def scan_secrets(root: Path) -> list[dict]:
    findings=[]
    for path in iter_text_files(root):
        try: lines=path.read_text(encoding="utf-8",errors="ignore").splitlines()
        except OSError: continue
        for number,line in enumerate(lines,1):
            if any(x in line.lower() for x in ("your_api_key","example_secret","changeme","replace_me","<your_","dummy")): continue
            for rule_id,title,pattern,severity in PATTERNS:
                if pattern.search(line):
                    findings.append({"rule_id":rule_id,"title":title,"severity":severity,"path":str(path.relative_to(root)),"line":number,"evidence":"[REDACTED]","recommendation":"Move the value to a secret manager or environment variable; rotate it if it was real."})
                    break
    return findings
