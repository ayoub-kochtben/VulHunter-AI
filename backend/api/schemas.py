"""Pydantic request/response models for the API."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class TestAccount(BaseModel):
    label: str
    role: str = "owner"  # "owner" or "attacker"
    cookies: dict[str, str] = {}
    headers: dict[str, str] = {}
    bearer: str | None = None


class TargetCreate(BaseModel):
    name: str
    base_url: str
    allowed_hosts: list[str] = []
    allowed_path_prefixes: list[str] = []
    excluded_paths: list[str] = []
    environment: str = "local"  # local | portswigger-lab | bug-bounty
    authorization_note: str = ""
    active_testing_authorized: bool = False
    rate_limit_rps: float = 2.0
    max_requests: int = 150
    test_accounts: list[TestAccount] = []


class ScopeUpdate(BaseModel):
    allowed_hosts: list[str] | None = None
    allowed_path_prefixes: list[str] | None = None
    excluded_paths: list[str] | None = None
    active_testing_authorized: bool | None = None
    rate_limit_rps: float | None = None
    max_requests: int | None = None
    authorization_note: str | None = None


class InvestigationCreate(BaseModel):
    target_id: str
    skill: str = Field(pattern="^(xss|sqli|idor)$")
    mode: str = Field(default="passive", pattern="^(passive|active)$")
    options: dict[str, Any] = {}


class HttpProbe(BaseModel):
    target_id: str
    method: str = "GET"
    url: str
    params: dict[str, str] = {}
    data: dict[str, str] | None = None
    active: bool = False


class RagQuery(BaseModel):
    category: str = Field(pattern="^(xss|sqli|idor)$")
    query: str
    top_k: int = 5


class MlPredict(BaseModel):
    text: str


class ScopeCheck(BaseModel):
    target_id: str
    url: str
    method: str = "GET"
