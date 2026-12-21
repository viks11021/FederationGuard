import json
from pathlib import Path
from unittest.mock import patch

import pytest

from federationguard.adapters import (
    Azure,
    Google,
    azure_inventory,
    decode,
    google_inventory,
    read,
    terraform,
)
from federationguard.cli import main
from federationguard.engine import evaluate
from federationguard.model import Inventory, Report
from federationguard.reporting import render

EXAMPLE = Path("examples/isolation.json")
EMAIL = "demo@example.iam.gserviceaccount.com"
SCOPE = Google(
    number="123",
    pool="demo",
    provider="test",
    accounts={"deploy-a": EMAIL, "deploy-b": "other@example.iam.gserviceaccount.com"},
)


@pytest.fixture
def inv() -> Inventory:
    return Inventory.model_validate_json(EXAMPLE.read_bytes())


def test_matrix(inv: Inventory) -> None:
    report = evaluate(inv)
    assert [p.state for p in report.paths] == ["allowed", "denied", "denied", "allowed"]
    assert len(report.routes) == 8
    assert {f.rule for f in report.findings} == {f"FG-00{i}" for i in range(1, 6)}
    assert all(f.result in ("pass", "compatible") for f in report.findings)
    assert Report.model_validate_json(render(report, "json")) == report
    assert json.loads(render(report, "sarif"))["runs"][0]["results"] == []


def test_broad(inv: Inventory) -> None:
    inv.connections["alpha"].all_pipelines = True
    report = evaluate(inv)
    assert report.paths[2].state == "allowed"
    assert {f.rule for f in report.findings if f.result == "fail"} == {
        "FG-003",
        "FG-004",
    }
    assert len(json.loads(render(report, "sarif"))["runs"][0]["results"]) == 2


@pytest.mark.parametrize("field", ["issuer", "subject", "audience", "all_pipelines"])
def test_missing(inv: Inventory, field: str) -> None:
    setattr(inv.connections["alpha"], field, None)
    report = evaluate(inv)
    if field == "all_pipelines":
        assert report.paths[2].state == "unknown"
        assert report.findings[2].result == "unknown"
    else:
        assert report.paths[0].state == "unknown"
        assert report.findings[1].result == "unknown"
        assert report.findings[3].result == "unknown"


def test_legacy(inv: Inventory) -> None:
    inv.connections["alpha"].issuer = "https://vstoken.dev.azure.com/example"
    report = evaluate(inv)
    assert [f.result for f in report.findings[:4]] == [
        "fail",
        "fail",
        "pass",
        "requires-redesign",
    ]
    assert report.paths[0].state == "denied"


def test_mapping(inv: Inventory) -> None:
    inv.provider.mapping = "assertion.other"
    assert evaluate(inv).paths[0].state == "unknown"
    inv.provider.audiences = ["wrong"]
    assert evaluate(inv).paths[0].state == "denied"


def test_conditional(inv: Inventory) -> None:
    inv.provider.conditional = True
    assert evaluate(inv).paths[0].state == "unknown"
    inv.accounts["deploy-b"].wildcard = True
    inv.provider.conditional = False
    assert evaluate(inv).paths[1].state == "allowed"


@pytest.mark.parametrize("fmt", ["markdown", "json", "sarif"])
def test_safe_output(inv: Inventory, fmt: str) -> None:
    inv.connections["alpha"].subject = "SECRET_CANARY"
    output = render(evaluate(inv), fmt)
    assert "SECRET_CANARY" not in output and "login.microsoftonline" not in output
    assert "FG-003" in output


def test_invalid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    file = tmp_path / "fixture"
    file.write_text('{"secret":"SECRET_CANARY"}')
    assert main(["scan", str(file)]) == 2
    assert "SECRET_CANARY" not in capsys.readouterr().err
    with pytest.raises(ValueError):
        decode(b'{"a":1,"a":2}')


def test_cli_offline(
    tmp_path: Path, inv: Inventory, capsys: pytest.CaptureFixture[str]
) -> None:
    inv.accounts["deploy-a"].subjects = None
    file = tmp_path / "fixture"
    file.write_text(inv.model_dump_json())
    with patch("federationguard.adapters.HTTPSConnection") as http:
        assert main(["scan", str(file), "--fail-on-findings"]) == 1
        http.assert_not_called()
    assert "unknown" in capsys.readouterr().out


def test_azure(inv: Inventory) -> None:
    scope = Azure(
        organization="demo",
        project="test",
        endpoints={"alpha": "one", "beta": "two"},
        pipeline_ids={"build-a": 1, "build-b": 2},
    )
    endpoint = {
        "authorization": {
            "parameters": {
                "workloadIdentityFederationSubject": "example",
                "secret": "SECRET_CANARY",
            }
        }
    }
    perms = {
        "allPipelines": {"authorized": False},
        "pipelines": [{"id": 1, "authorized": True}],
    }
    with patch("federationguard.adapters.read", side_effect=[endpoint, perms] * 2):
        azure_inventory(inv, scope)
    assert inv.connections["alpha"].pipelines == ["build-a"]
    assert "SECRET_CANARY" not in inv.model_dump_json()
    assert inv.connections["alpha"].audience is None


def test_google(inv: Inventory) -> None:
    active = {"state": "ACTIVE"}
    provider = {**active, "oidc": {"issuerUri": "example"}}
    grant = {
        "role": "roles/iam.workloadIdentityUser",
        "members": [f"principalSet://iam.googleapis.com/{SCOPE.resource()}/*"],
    }
    with patch(
        "federationguard.adapters.read",
        side_effect=[
            active,
            provider,
            {"bindings": [grant]},
            {"bindings": [{**grant, "condition": {}}]},
        ],
    ) as fetch:
        google_inventory(inv, SCOPE)
    assert fetch.call_args.kwargs == {"policy": True}
    assert inv.accounts["deploy-a"].wildcard
    assert inv.accounts["deploy-b"].incomplete
    assert not inv.accounts["deploy-b"].wildcard


@pytest.mark.parametrize("policy", [True, False])
def test_transport(policy: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FG_GOOGLE_TOKEN", "synthetic")
    with patch("federationguard.adapters.HTTPSConnection") as cls:
        http = cls.return_value
        http.getresponse.return_value.status = 302
        with pytest.raises(ValueError):
            read("/v1/test:getIamPolicy" if policy else "/v1/test", policy=policy)
        http.request.assert_called_once()
        assert http.request.call_args.args[0] == ("POST" if policy else "GET")
        http.close.assert_called_once()


def test_terraform(inv: Inventory) -> None:
    data = {
        "workload_identity_pool_provider_id": "test",
        "workload_identity_pool_id": "demo",
        "project": "123",
        "oidc": [{"issuer_uri": "example"}],
    }
    member = {
        "service_account_id": f"projects/123/serviceAccounts/{EMAIL}",
        "role": "roles/iam.workloadIdentityUser",
        "member": f"principal://iam.googleapis.com/{SCOPE.resource()}/subject/abc",
    }
    terraform(
        inv,
        SCOPE,
        {
            "resource": {
                "google_iam_workload_identity_pool_provider": {"example": data},
                "google_service_account_iam_member": {"example": member},
            }
        },
    )
    assert inv.accounts["deploy-a"].subjects == ["abc"]
    assert inv.accounts["deploy-b"].incomplete
    with pytest.raises(ValueError):
        terraform(inv, SCOPE, {"value": "${var.project}"})


@pytest.mark.parametrize("name", ["scope", "inventory", "report"])
def test_schema(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["schema", name]) == 0
    expected = json.loads(Path(f"docs/schemas/{name}.json").read_text())
    assert json.loads(capsys.readouterr().out) == expected
