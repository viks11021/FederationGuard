"""Render only model-generated labels and evidence."""

import json

from .model import Report


def render(report: Report, fmt: str) -> str:
    if fmt == "json":
        return report.model_dump_json(indent=2)
    if fmt == "markdown":
        lines = [
            "# FederationGuard",
            "",
            "| Pipeline | Account | Modeled access | Expected |",
            "|---|---|---|---|",
        ]
        for p in report.paths:
            lines.append(f"| {p.pipeline} | {p.account} | {p.state} | {p.expected} |")
        lines.extend(["", "## Evidence", ""])
        for f in report.findings:
            lines.append(f"- **{f.rule} · {f.result}** ({f.source}) {f.evidence}")
        return "\n".join(lines)
    results = [
        {
            "ruleId": f.rule,
            "level": "note" if f.result == "unknown" else "warning",
            "message": {"text": f"{f.result}: {f.evidence} ({f.source})"},
        }
        for f in report.findings
        if f.result not in ("pass", "compatible")
    ]
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": "FederationGuard"}}, "results": results}
            ],
        },
        indent=2,
    )
