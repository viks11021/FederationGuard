"""Evaluate configured direct grants only. Missing evidence never proves access."""

from .model import (
    Account,
    Connection,
    Edge,
    Finding,
    Inventory,
    PathResult,
    Provider,
    Report,
    Route,
    State,
)


def state(value: bool | None) -> State:
    return "unknown" if value is None else "allowed" if value else "denied"


def combine(values: list[State], *, alternatives: bool = False) -> State:
    decisive: State = "allowed" if alternatives else "denied"
    if decisive in values:
        return decisive
    if not values or "unknown" in values:
        return "unknown"
    return "denied" if alternatives else "allowed"


def authorization(c: Connection, pipeline: str) -> Edge:
    permitted = c.all_pipelines is True or pipeline in (c.pipelines or [])
    complete = c.all_pipelines is False and c.pipelines is not None
    return Edge(
        kind="authorization",
        source=c.source,
        state=state(permitted if permitted or complete else None),
        reason="all pipelines or explicit pipeline list",
    )


def federation(c: Connection, p: Provider) -> Edge:
    checks = {
        "enabled": state(p.enabled),
        "issuer": state(c.issuer == p.issuer if c.issuer and p.issuer else None),
        "audience": state(
            c.audience in p.audiences if c.audience and p.audiences else None
        ),
        "subject": state(True if c.subject and p.mapping == "assertion.sub" else None),
        "condition": state(None if p.conditional else True),
    }
    return Edge(
        kind="federation",
        state=combine(list(checks.values())),
        source=p.source,
        reason=", ".join(f"{k}={v}" for k, v in checks.items()),
    )


def grant(c: Connection, a: Account, p: Provider) -> Edge:
    allowed = a.wildcard or bool(c.subject and c.subject in (a.subjects or []))
    known = a.subjects is not None and not a.incomplete
    if not a.wildcard and (not c.subject or p.mapping != "assertion.sub"):
        known = allowed = False
    return Edge(
        kind="binding",
        source=a.source,
        state=state(allowed if allowed or known else None),
        reason="direct pool grant or mapped subject",
    )


def evaluate(inv: Inventory) -> Report:
    report = Report()
    for index, key in enumerate(sorted(inv.connections), 1):
        c = inv.connections[key]
        match = federation(c, inv.provider)
        ref = f"connection-{index}"
        legacy = bool(
            c.issuer and c.issuer.startswith("https://vstoken.dev.azure.com/")
        )
        modern = bool(
            c.issuer
            and c.issuer.startswith("https://login.microsoftonline.com/")
            and c.issuer.endswith("/v2.0")
        )
        report.findings.extend(
            [
                Finding(
                    rule="FG-001",
                    source=c.source,
                    evidence=ref + " issuer family",
                    result="fail" if legacy else "pass" if modern else "unknown",
                ),
                Finding(
                    rule="FG-002",
                    source=match.source,
                    evidence=ref + " " + match.reason,
                    result="pass"
                    if match.state == "allowed"
                    else "fail"
                    if match.state == "denied"
                    else "unknown",
                ),
                Finding(
                    rule="FG-004",
                    source=c.source,
                    evidence=ref + " all-pipelines permission",
                    result="unknown"
                    if c.all_pipelines is None
                    else "fail"
                    if c.all_pipelines
                    else "pass",
                ),
                Finding(
                    rule="FG-005",
                    source=c.source,
                    evidence=ref + " issuer and provider compatibility",
                    result="requires-redesign"
                    if legacy or match.state == "denied"
                    else "compatible"
                    if modern and match.state == "allowed"
                    else "unknown",
                ),
            ]
        )
    for i, pipeline in enumerate(sorted(inv.pipelines), 1):
        for j, account in enumerate(sorted(inv.accounts), 1):
            pid, aid = f"pipeline-{i}", f"account-{j}"
            states: list[State] = []
            for k, key in enumerate(sorted(inv.connections), 1):
                c = inv.connections[key]
                edges = [
                    authorization(c, pipeline),
                    federation(c, inv.provider),
                    grant(c, inv.accounts[account], inv.provider),
                ]
                outcome = combine([e.state for e in edges])
                states.append(outcome)
                report.routes.append(
                    Route(
                        pipeline=pid,
                        account=aid,
                        connection=f"connection-{k}",
                        edges=edges,
                        state=outcome,
                    )
                )
            outcome = combine(states, alternatives=True)
            expected = account in inv.pipelines[pipeline]
            report.paths.append(
                PathResult(pipeline=pid, account=aid, state=outcome, expected=expected)
            )
            report.findings.append(
                Finding(
                    rule="FG-003",
                    source=inv.accounts[account].source,
                    evidence=f"{pid} to {aid}: {outcome}, expected={expected}",
                    result="unknown"
                    if outcome == "unknown"
                    else "fail"
                    if (outcome == "allowed") != expected
                    else "pass",
                )
            )
    return report
