"""``darla`` CLI — behavioral tests against a mocked API transport.

Every command funnels through ``httpx.Client``; patching it to use an
``httpx.MockTransport`` exercises the real request/response handling
(status checks, JSON decoding, error output) without a running API.
"""

from __future__ import annotations

import httpx
import pytest
from typer.testing import CliRunner

from darla import cli

runner = CliRunner()


@pytest.fixture
def api(monkeypatch):
    """Route the CLI's HTTP calls to a handler; record each request."""
    calls: list[httpx.Request] = []
    state: dict = {"handler": None}

    def _transport(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return state["handler"](request)

    real_client = httpx.Client

    def _client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(_transport)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(cli.httpx, "Client", _client)

    def set_handler(handler):
        state["handler"] = handler

    set_handler.calls = calls
    return set_handler


def test_health_reads_detail_endpoint(api):
    # ``/health`` is the body-less LB probe (503 in no-auth mode); the
    # status JSON lives at ``/health/detail``.
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/health/detail":
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "services": {
                        "database": {"status": "ok", "detail": None},
                        "redis": {"status": "ok", "detail": None},
                    },
                },
            )
        return httpx.Response(503)

    api(handler)
    result = runner.invoke(cli.app, ["health"])

    assert result.exit_code == 0, result.output
    assert "Overall: ok" in result.output
    assert "database: ok" in result.output
    assert [c.url.path for c in api.calls] == ["/api/v1/health/detail"]


def test_health_reports_degraded_service(api):
    api(
        lambda r: httpx.Response(
            200,
            json={
                "status": "degraded",
                "services": {"redis": {"status": "error", "detail": "Connection refused"}},
            },
        )
    )
    result = runner.invoke(cli.app, ["health"])

    assert result.exit_code == 0, result.output
    assert "Overall: degraded" in result.output
    assert "redis: error — Connection refused" in result.output


def test_connect_error_names_the_api_url(api):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    api(handler)
    result = runner.invoke(cli.app, ["kits", "list"])

    assert result.exit_code == 1
    assert "{API_BASE}" not in result.output
    assert "http://localhost:8000/api/v1" in result.output


def test_api_url_override_from_env(api, monkeypatch):
    monkeypatch.setenv("DARLA_API_URL", "http://darla.internal:9000/api/v1/")
    api(lambda r: httpx.Response(200, json={"items": [], "total": 0}))

    result = runner.invoke(cli.app, ["kits", "list"])

    assert result.exit_code == 0, result.output
    assert str(api.calls[0].url).startswith("http://darla.internal:9000/api/v1/kits")
