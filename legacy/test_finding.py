from core.finding import Finding

finding = Finding(
    vuln_type="Command Injection",
    severity="CRITICAL",
    file="test_app.py",
    line=10,
    function="run",
    variable="cmd",
    description="Entrada do usuario chega ate os.system().",
    owasp="A03:2021 - Injection",
    evidence="os.system(cmd)",
)

print(finding.to_dict())
