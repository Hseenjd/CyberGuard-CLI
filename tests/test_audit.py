import json
from cyberguard.audit import audit_project
from cyberguard.reports.writers import write_json, write_html
def test_secret_is_redacted_and_detected(tmp_path):
    (tmp_path/"app.py").write_text("API_KEY = 'sk_test_abcdefghijklmnop'\n",encoding="utf-8")
    report=audit_project(tmp_path)
    assert report["total_findings"]>=1
    assert "[REDACTED]" in str(report["findings"])
    assert "sk_test_abcdefghijklmnop" not in json.dumps(report)
def test_gitignore_recommendation(tmp_path):
    (tmp_path/".gitignore").write_text("*.log\n",encoding="utf-8")
    report=audit_project(tmp_path)
    assert any(f["rule_id"]=="CG103" for f in report["findings"])
def test_reports(tmp_path):
    report=audit_project(tmp_path)
    j=write_json(report,tmp_path/"out"/"report.json")
    h=write_html(report,tmp_path/"out"/"report.html")
    assert j.exists() and h.exists()
    assert "CyberGuard" in h.read_text(encoding="utf-8")
def test_invalid_target(tmp_path):
    try:
        audit_project(tmp_path/"missing")
        assert False
    except ValueError:
        assert True
