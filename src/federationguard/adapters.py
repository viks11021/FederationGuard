"""Explicitly scoped metadata reads. Never follow redirects or return raw responses."""

import json
import os
from http.client import HTTPSConnection
from typing import Annotated, Any

from pydantic import Field

from .model import Account, Alias, Connection, Inventory, Model, Provider, Source

Segment = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")]
Data = dict[str, Any]
LIMIT = 4_000_000


class Azure(Model):
    organization: Segment
    project: Segment
    endpoints: dict[Alias, Segment]
    pipeline_ids: dict[Alias, int]


class Google(Model):
    number: Annotated[str, Field(pattern=r"^[0-9]+$")]
    pool: Segment
    provider: Segment
    accounts: dict[
        Alias,
        Annotated[
            str, Field(pattern=r"^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$")
        ],
    ]

    def resource(self) -> str:
        return (
            f"projects/{self.number}/locations/global/workloadIdentityPools/{self.pool}"
        )


class Scope(Model):
    azure: Azure | None = None
    google: Google | None = None


def unique(pairs: list[tuple[str, Any]]) -> Data:
    result: Data = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = val
    return result


def decode(raw: bytes) -> Data:
    if len(raw) > LIMIT:
        raise ValueError("oversize")
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("expected object")
    return data


def read(path: str, *, policy: bool = False) -> Data:
    azure = path.startswith("/ado/")
    host = "dev.azure.com" if azure else "iam.googleapis.com"
    token = os.environ["FG_AZURE_TOKEN" if azure else "FG_GOOGLE_TOKEN"]
    http = HTTPSConnection(host, timeout=15)
    try:
        http.request(
            "POST" if policy else "GET",
            path.removeprefix("/ado"),
            body='{"options":{"requestedPolicyVersion":3}}' if policy else None,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        response = http.getresponse()
        if response.status != 200 or response.getheader("x-ms-continuationtoken"):
            raise ValueError("incomplete read")
        return decode(response.read(LIMIT + 1))
    finally:
        http.close()


def azure_inventory(inv: Inventory, scope: Azure) -> None:
    if (
        scope.endpoints.keys() != inv.connections.keys()
        or scope.pipeline_ids.keys() != inv.pipelines.keys()
    ):
        raise ValueError("scope mismatch")
    root = f"/ado/{scope.organization}/{scope.project}/_apis"
    for key, endpoint in scope.endpoints.items():
        data = read(f"{root}/serviceendpoint/endpoints/{endpoint}?api-version=7.1")
        permissions = read(
            f"{root}/pipelines/pipelinepermissions/endpoint/{endpoint}?api-version=7.1-preview.1"
        )
        params = data["authorization"]["parameters"]
        entries = permissions.get("pipelines")
        ids = {e["id"] for e in entries or [] if e.get("authorized") is True}
        inv.connections[key] = Connection(
            source="azure",
            issuer=params.get("workloadIdentityFederationIssuer"),
            subject=params.get("workloadIdentityFederationSubject"),
            audience=params.get("workloadIdentityFederationAudience"),
            all_pipelines=permissions.get("allPipelines", {}).get("authorized"),
            pipelines=[p for p, n in scope.pipeline_ids.items() if n in ids]
            if isinstance(entries, list)
            and all(isinstance(e.get("authorized"), bool) for e in entries)
            else None,
        )


def binding(
    rows: list[Data], pool: str, source: Source, *, partial: bool = False
) -> Account:
    subjects: list[str] = []
    wildcard = False
    prefix = f"principal://iam.googleapis.com/{pool}/subject/"
    for row in rows:
        if row["role"] != "roles/iam.workloadIdentityUser":
            continue
        if "condition" in row:
            partial = True
            continue
        for member in row["members"]:
            if member.startswith(prefix):
                subjects.append(member[len(prefix) :])
            elif member == f"principalSet://iam.googleapis.com/{pool}/*":
                wildcard = True
            else:
                partial = True
    return Account(
        subjects=subjects, wildcard=wildcard, incomplete=partial, source=source
    )


def google_inventory(inv: Inventory, s: Google) -> None:
    if s.accounts.keys() != inv.accounts.keys():
        raise ValueError("scope mismatch")
    root = "/v1/" + s.resource()
    pool = read(root)
    data = read(f"{root}/providers/{s.provider}")
    oidc = data["oidc"]
    active = all(
        x.get("state") == "ACTIVE" and not x.get("disabled") for x in (pool, data)
    )
    inv.provider = Provider(
        source="gcp",
        issuer=oidc.get("issuerUri"),
        audiences=oidc.get("allowedAudiences"),
        mapping=data.get("attributeMapping", {}).get("google.subject"),
        conditional=bool(data.get("attributeCondition")),
        enabled=True
        if active
        else False
        if pool.get("disabled") or data.get("disabled")
        else None,
    )
    for key, email in s.accounts.items():
        policy = read(
            f"/v1/projects/-/serviceAccounts/{email}:getIamPolicy", policy=True
        )
        inv.accounts[key] = binding(policy.get("bindings", []), s.resource(), "gcp")


def terraform(inv: Inventory, s: Google, doc: Data) -> None:
    """Literal .tf.json only. Never execute Terraform or interpolate expressions."""
    if (
        s.accounts.keys() != inv.accounts.keys()
        or "${" in json.dumps(doc)
        or "%{" in json.dumps(doc)
    ):
        raise ValueError("unresolved configuration")
    resources = doc["resource"]
    providers = resources["google_iam_workload_identity_pool_provider"]
    matches = [
        v
        for v in providers.values()
        if v["workload_identity_pool_provider_id"] == s.provider
        and v["workload_identity_pool_id"] == s.pool
        and str(v["project"]) == s.number
    ]
    (data,) = matches
    (oidc,) = data["oidc"]
    if {"count", "for_each", "dynamic"} & data.keys():
        raise ValueError("dynamic provider")
    inv.provider = Provider(
        source="terraform",
        issuer=oidc.get("issuer_uri"),
        audiences=oidc.get("allowed_audiences"),
        mapping=data.get("attribute_mapping", {}).get("google.subject"),
        conditional=bool(data.get("attribute_condition")),
        enabled=not data.get("disabled", False),
    )
    for key, email in s.accounts.items():
        rows = []
        for kind in ("binding", "member"):
            for item in resources.get(
                "google_service_account_iam_" + kind, {}
            ).values():
                if (
                    item["service_account_id"]
                    != f"projects/{s.number}/serviceAccounts/{email}"
                ):
                    continue
                if {"count", "for_each", "dynamic"} & item.keys():
                    raise ValueError("dynamic binding")
                rows.append(
                    {
                        **item,
                        "members": [item["member"]]
                        if kind == "member"
                        else item["members"],
                    }
                )
        inv.accounts[key] = binding(rows, s.resource(), "terraform", partial=True)
