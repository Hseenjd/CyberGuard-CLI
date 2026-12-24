from __future__ import annotations
import argparse, platform
from pathlib import Path
from . import __version__
from .audit import audit_project
from .reports.writers import write_json, write_html
BLUE="\033[94m"; CYAN="\033[96m"; GREEN="\033[92m"; RED="\033[91m"; RESET="\033[0m"
def banner():
 print(f"{CYAN}╔══════════════════════════════════════════════╗\n║              C Y B E R G U A R D             ║\n╚══════════════════════════════════════════════╝{RESET}")
 print(f" {BLUE}Defensive Security Auditor | Kali Linux{RESET} v{__version__}\n")
def is_kali():
 try: return "id=kali" in Path("/etc/os-release").read_text(encoding="utf-8").lower()
 except OSError: return False
def build_parser():
 p=argparse.ArgumentParser(prog="cyberguard",description="Local defensive security audit for authorized project folders.")
 p.add_argument("--version",action="version",version=f"CyberGuard CLI {__version__}")
 sub=p.add_subparsers(dest="command"); sub.add_parser("doctor"); scan=sub.add_parser("scan")
 scan.add_argument("target",type=Path); scan.add_argument("--out",type=Path,default=Path("cyberguard-report.json")); scan.add_argument("--html",type=Path)
 scan.add_argument("--fail-on",choices=["critical","high","medium","low","never"],default="never"); sub.add_parser("rules")
 return p
def main(argv=None):
 args=build_parser().parse_args(argv)
 if args.command is None: banner(); build_parser().print_help(); return 0
 if args.command=="doctor":
  banner(); print(f"Python: {platform.python_version()} | Platform: {platform.system()}")
  if not is_kali(): print(f"{RED}Kali Linux was not detected.{RESET}"); return 2
  print(f"{GREEN}Kali Linux detected. Runtime looks ready.{RESET}"); return 0
 if args.command=="rules":
  banner(); print("CG001-CG004 Potential exposed secrets (values redacted)"); print("CG101-CG106 Sensitive files and configuration review"); print("CG201 Dependency manifest inventory"); return 0
 if args.command=="scan":
  banner()
  if not is_kali(): print(f"{RED}This release is restricted to Kali Linux.{RESET}"); return 2
  try: report=audit_project(args.target)
  except (ValueError,OSError) as exc: print(f"{RED}Error: {exc}{RESET}"); return 2
  write_json(report,args.out)
  if args.html: write_html(report,args.html)
  print(f"{GREEN}Scan completed.{RESET} Findings: {report['total_findings']}")
  for severity,count in report["summary"].items():
   if count: print(f"  {severity.upper():8} {count}")
  print(f"JSON report: {args.out}")
  if args.html: print(f"HTML report: {args.html}")
  if args.fail_on!="never":
   order=["critical","high","medium","low"]
   if any(report["summary"].get(s,0) for s in order[:order.index(args.fail_on)+1]): return 1
  return 0
 return 0
if __name__=="__main__": raise SystemExit(main())
