"""Versioned, closed inventory and public report contracts."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

Alias = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,39}$")]
State = Literal["allowed", "denied", "unknown"]
Source = Literal["fixture", "azure", "gcp", "terraform"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_max_length=2048)


class Connection(Model):
    issuer: str | None = None
    audience: str | None = None
    subject: str | None = None
    all_pipelines: bool | None = None
    pipelines: list[Alias] | None = None
    source: Source = "fixture"


class Provider(Model):
    issuer: str | None = None
    audiences: list[str] | None = None
    mapping: str | None = None
    enabled: bool | None = None
    conditional: bool = False
    source: Source = "fixture"


class Account(Model):
    subjects: list[str] | None = None
    wildcard: bool = False
    incomplete: bool = False
    source: Source = "fixture"


class Inventory(Model):
    version: Literal["0.1"]
    pipelines: dict[Alias, list[Alias]]
    connections: dict[Alias, Connection]
    provider: Provider
    accounts: dict[Alias, Account]

    @model_validator(mode="after")
    def references(self) -> Self:
        if not self.accounts or not self.connections or not self.pipelines:
            raise ValueError("empty inventory")
        if len(self.accounts) * len(self.connections) * len(self.pipelines) > 10000:
            raise ValueError("inventory too large")
        for expected in self.pipelines.values():
            if set(expected) - self.accounts.keys():
                raise ValueError("unknown target")
        for c in self.connections.values():
            if set(c.pipelines or []) - self.pipelines.keys():
                raise ValueError("unknown pipeline")
        return self


class Edge(Model):
    kind: Literal["authorization", "federation", "binding"]
    state: State
    source: Source
    reason: str


class Route(Model):
    pipeline: Alias
    account: Alias
    connection: Alias
    edges: list[Edge]
    state: State


class Finding(Model):
    rule: Literal["FG-001", "FG-002", "FG-003", "FG-004", "FG-005"]
    result: Literal["pass", "fail", "unknown", "compatible", "requires-redesign"]
    evidence: str
    source: Source


class PathResult(Model):
    pipeline: Alias
    account: Alias
    state: State
    expected: bool


class Report(Model):
    version: Literal["0.1"] = "0.1"
    paths: list[PathResult] = []
    routes: list[Route] = []
    findings: list[Finding] = []
