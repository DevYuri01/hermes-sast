from pathlib import Path


class Finding:

    def __init__(
        self,
        vuln_type,
        severity,
        file,
        line,
        function="Global",
        variable="",
        description="",
        owasp="",
        evidence="",
        category="General",
        cwe="",
        recommendation="",
        confidence="MEDIUM",
        rule_id="",
        source="",
        sink="",
        data_flow=None,
        validation_status="needs_review",
        confidence_reason="",
        fix_suggestion="",
        introduced_in_diff=False,
        full_path=None,
    ):
        self.vuln_type = vuln_type
        self.category = category
        self.severity = severity
        self.file = Path(file).name
        self.full_path = full_path or str(file)
        self.line = line
        self.function = function
        self.variable = variable
        self.description = description
        self.owasp = owasp
        self.cwe = cwe
        self.evidence = evidence
        self.recommendation = recommendation
        self.confidence = confidence
        self.rule_id = rule_id
        self.source = source
        self.sink = sink
        self.data_flow = data_flow or []
        self.validation_status = validation_status
        self.confidence_reason = confidence_reason
        self.fix_suggestion = fix_suggestion
        self.introduced_in_diff = introduced_in_diff

    def to_dict(self):
        return {
            "type": self.vuln_type,
            "category": self.category,
            "severity": self.severity,
            "file": self.file,
            "full_path": self.full_path,
            "line": self.line,
            "function": self.function,
            "variable": self.variable,
            "description": self.description,
            "owasp": self.owasp,
            "cwe": self.cwe,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
            "rule_id": self.rule_id,
            "source": self.source,
            "sink": self.sink,
            "data_flow": self.data_flow,
            "validation_status": self.validation_status,
            "confidence_reason": self.confidence_reason,
            "fix_suggestion": self.fix_suggestion,
            "introduced_in_diff": self.introduced_in_diff,
        }

    def __str__(self):
        return (
            f"[{self.severity}/{self.confidence}] {self.vuln_type} "
            f"in {self.file}:{self.line} ({self.function}) - {self.evidence}"
        )
