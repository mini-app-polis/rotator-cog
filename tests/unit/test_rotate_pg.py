"""rotate.py pg-roles: a Railway Postgres database's passwords in one run,
against a fake Railway API, psql and Doppler."""

from __future__ import annotations

import argparse
import importlib.util
import sys
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rotate.py"

INVENTORY = {
    "doppler_project": "proj",
    "secrets": {
        "POSTGRES_PASSWORD": {
            "kind": "manual",
            "provider": "railway",
            "tier": 1,
            "configs": [],
            "railway_database": {
                "project_id": "p1",
                "environment": "production",
                "service": "Postgres",
            },
            "also": ["DB_POLLER_URL", "SUPER_URL"],
            "railway_also": [{"service": "api", "name": "MIGRATIONS_URL"}],
            "redeploy": ["api", "db-poller", "lambda-only"],
        }
    },
}

DOPPLER = {
    "DB_POLLER_URL": "postgresql://metrics:old1@postgres.railway.internal:5432/railway",
    "SUPER_URL": "postgresql://postgres:x@postgres.railway.internal:5432/railway",
}


@pytest.fixture(scope="module")
def rotate() -> Any:
    spec = importlib.util.spec_from_file_location("rotate_script_pg", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["rotate_script_pg"] = module
    spec.loader.exec_module(module)
    return module


def _args(**kw: Any) -> argparse.Namespace:
    base = dict(
        name="POSTGRES_PASSWORD",
        reason="scheduled",
        compromised=False,
        config="prd",
        api="x",
    )
    base.update(kw)
    return argparse.Namespace(**base)


class FakeRailway:
    def __init__(self, proxies: list | None = None, in_progress: bool = False) -> None:
        self.calls: list[str] = []
        self.proxies = proxies if proxies is not None else []
        self.in_progress = in_progress
        self.vars = {
            "db": {
                "PGUSER": "postgres",
                "PGPASSWORD": "new-super",
                "PGDATABASE": "railway",
            },
            "api-id": {
                "MIGRATIONS_URL": "postgresql://migrations:old2@postgres.railway.internal:5432/railway"
            },
            "poller-id": {},
        }

    def __call__(self, document: str, variables: dict) -> dict:
        op = document.split("{", 2)[1].split("(")[0].strip()
        self.calls.append(op)
        if op == "project":
            names = {"Postgres": "db", "api": "api-id", "db-poller": "poller-id"}
            return {
                "project": {
                    "environments": {
                        "edges": [{"node": {"id": "env", "name": "production"}}]
                    },
                    "services": {
                        "edges": [
                            {"node": {"id": i, "name": n}} for n, i in names.items()
                        ]
                    },
                }
            }
        if op == "tcpProxies":
            return {"tcpProxies": self.proxies}
        if op == "tcpProxyCreate":
            return {
                "tcpProxyCreate": {
                    "id": "px",
                    "domain": "x.proxy.rlwy.net",
                    "proxyPort": 4321,
                }
            }
        if op == "databasePasswordReset":
            return {"databasePasswordReset": {"rotationInProgress": self.in_progress}}
        if op == "variables":
            return {"variables": dict(self.vars[variables["s"]])}
        if op == "variableUpsert":
            i = variables["i"]
            self.vars[i["serviceId"]][i["name"]] = i["value"]
            return {"variableUpsert": True}
        return {op: True}


@pytest.fixture
def world(rotate: Any, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {
        "railway": FakeRailway(),
        "sql": [],
        "psql": [],
        "stored": {},
        "recorded": [],
    }
    monkeypatch.setattr(rotate, "railway_gql", lambda d, v: seen["railway"](d, v))
    monkeypatch.setattr(rotate, "confirm", lambda prompt: True)
    monkeypatch.setattr(rotate, "actor", lambda: "owner")
    monkeypatch.setattr(rotate, "doppler_get", lambda p, c, n: DOPPLER[n])
    monkeypatch.setattr(
        rotate, "doppler_set", lambda p, c, n, v: seen["stored"].__setitem__(n, v)
    )
    monkeypatch.setattr(
        rotate,
        "run",
        lambda cmd, stdin=None, **kw: seen["sql"].append((cmd[1], stdin)) or "",
    )

    class Done:
        returncode = 0

    monkeypatch.setattr(
        rotate.subprocess,
        "run",
        lambda cmd, **kw: seen["psql"].append(cmd[1]) or Done(),
    )
    monkeypatch.setattr(
        rotate,
        "write_events",
        lambda args, record: seen["recorded"].extend(record) or True,
    )
    monkeypatch.setattr(rotate.time, "sleep", lambda s: None)
    return seen


def test_the_whole_database_rotates_in_one_run(rotate: Any, world: dict) -> None:
    assert rotate.cmd_pg_roles(_args(), INVENTORY) == 0
    calls = world["railway"].calls
    # A proxy is opened, the superuser regenerated, and the proxy removed after.
    assert calls.index("tcpProxyCreate") < calls.index("databasePasswordReset")
    assert calls.index("tcpProxyDelete") < calls.index("serviceInstanceRedeploy")
    assert calls[-1] == "serviceInstanceRedeploy"
    admin = "postgresql://postgres:new-super@x.proxy.rlwy.net:4321/railway"
    roles = [stdin for url, stdin in world["sql"] if stdin]
    assert len(roles) == 2 and all(url == admin for url, stdin in world["sql"] if stdin)
    assert 'ALTER ROLE "metrics"' in roles[0] and 'ALTER ROLE "migrations"' in roles[1]
    # The superuser URL is skipped: Railway regenerated it.
    assert set(world["stored"]) == {"DB_POLLER_URL"}
    new = urllib.parse.urlsplit(world["stored"]["DB_POLLER_URL"])
    assert new.hostname == "postgres.railway.internal" and new.password != "old1"
    migrations = urllib.parse.urlsplit(
        world["railway"].vars["api-id"]["MIGRATIONS_URL"]
    )
    assert migrations.username == "migrations" and migrations.password != "old2"
    (event,) = world["recorded"]
    assert event["name"] == "POSTGRES_PASSWORD" and event["verification"] == "ok"


def test_only_services_on_railway_are_redeployed(
    rotate: Any, world: dict, capsys: pytest.CaptureFixture[str]
) -> None:
    rotate.cmd_pg_roles(_args(), INVENTORY)
    assert world["railway"].calls.count("serviceInstanceRedeploy") == 2
    assert "lambda-only" in capsys.readouterr().out


def test_an_existing_proxy_is_used_and_left(rotate: Any, world: dict) -> None:
    world["railway"].proxies = [
        {"id": "keep", "domain": "y.proxy.rlwy.net", "proxyPort": 1, "deletedAt": None}
    ]
    rotate.cmd_pg_roles(_args(), INVENTORY)
    assert "tcpProxyCreate" not in world["railway"].calls
    assert "tcpProxyDelete" not in world["railway"].calls


def test_an_unknown_service_stops_before_anything_changes(
    rotate: Any, world: dict
) -> None:
    inv = {
        "doppler_project": "proj",
        "secrets": {
            "POSTGRES_PASSWORD": {
                **INVENTORY["secrets"]["POSTGRES_PASSWORD"],
                "railway_database": {
                    "project_id": "p1",
                    "environment": "production",
                    "service": "Nope",
                },
            }
        },
    }
    with pytest.raises(SystemExit, match="Nope"):
        rotate.cmd_pg_roles(_args(), inv)
    assert world["railway"].calls == ["project"]


def test_a_superuser_that_does_not_connect_leaves_the_roles_and_closes_the_proxy(
    rotate: Any, world: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Failed:
        returncode = 1

    monkeypatch.setattr(rotate.subprocess, "run", lambda cmd, **kw: Failed())
    monkeypatch.setattr(rotate, "PSQL_WAIT_SECONDS", 0.0)
    with pytest.raises(SystemExit, match="roles were left alone"):
        rotate.cmd_pg_roles(_args(), INVENTORY)
    assert world["sql"] == [] and world["stored"] == {}
    assert "tcpProxyDelete" in world["railway"].calls


def test_a_cluster_still_rotating_stops_the_run(rotate: Any, world: dict) -> None:
    world["railway"].in_progress = True
    with pytest.raises(SystemExit, match="still rotating"):
        rotate.cmd_pg_roles(_args(), INVENTORY)
    assert world["sql"] == []
    assert "tcpProxyDelete" in world["railway"].calls


def test_the_redeploy_waits_for_doppler_to_reach_the_service(
    rotate: Any, world: dict
) -> None:
    rotate.cmd_pg_roles(_args(), INVENTORY)
    calls = world["railway"].calls
    first_redeploy = calls.index("serviceInstanceRedeploy")
    assert calls[first_redeploy - 1] == "variables"


def test_a_database_in_another_environment_is_refused(rotate: Any, world: dict) -> None:
    with pytest.raises(SystemExit, match="not development"):
        rotate.cmd_pg_roles(_args(config="dev"), INVENTORY)
    assert world["railway"].calls == []


PROVIDER_INVENTORY = {
    "doppler_project": "proj",
    "secrets": {
        **INVENTORY["secrets"],
        "RAILWAY_TOKEN": {"kind": "manual", "provider": "railway", "tier": 0},
    },
}


def _rotate_args(**kw: Any) -> argparse.Namespace:
    base = dict(
        names=[],
        tier=None,
        kind=None,
        railway_exposed=False,
        provider="railway",
        value_file=None,
        compromised=False,
        config="prd",
        dry_run=False,
        reason="scheduled",
        api="x",
    )
    base.update(kw)
    return argparse.Namespace(**base)


@pytest.fixture
def delegated(rotate: Any, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {"configs": [], "pg": [], "confirms": 0}

    def confirm(prompt: str) -> bool:
        seen["confirms"] += 1
        return True

    monkeypatch.setattr(rotate, "confirm", confirm)
    monkeypatch.setattr(
        rotate,
        "rotate_config",
        lambda args, inv, cfg, names, *a, **kw: (
            seen["configs"].append((cfg, names)) or 0
        ),
    )
    monkeypatch.setattr(
        rotate,
        "cmd_pg_roles",
        lambda args, inv, ask=True: (
            seen["pg"].append((args.name, args.reason, ask)) or 0
        ),
    )
    return seen


def test_the_provider_run_rotates_its_databases_with_pg_roles_after_the_rest(
    rotate: Any, delegated: dict
) -> None:
    assert rotate.cmd_rotate(_rotate_args(), PROVIDER_INVENTORY) == 0
    assert delegated["configs"] == [("prd", ["RAILWAY_TOKEN"])]
    assert delegated["pg"] == [("POSTGRES_PASSWORD", "scheduled", False)]
    # One go-ahead covers the run.
    assert delegated["confirms"] == 1


def test_a_provider_dry_run_names_the_database_and_runs_nothing(
    rotate: Any, delegated: dict, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rotate.cmd_rotate(_rotate_args(dry_run=True), PROVIDER_INVENTORY) == 0
    out = capsys.readouterr().out
    assert "database: POSTGRES_PASSWORD" in out and "would run pg-roles" in out
    assert delegated["pg"] == [] and delegated["confirms"] == 0


def test_a_database_named_alone_runs_pg_roles(rotate: Any, delegated: dict) -> None:
    rotate.cmd_rotate(
        _rotate_args(provider=None, names=["POSTGRES_PASSWORD"]), PROVIDER_INVENTORY
    )
    assert delegated["pg"] == [("POSTGRES_PASSWORD", "scheduled", True)]
    assert delegated["configs"] == []


def test_a_database_is_not_rotated_alongside_other_names(
    rotate: Any, delegated: dict
) -> None:
    with pytest.raises(SystemExit, match="on its own"):
        rotate.cmd_rotate(
            _rotate_args(provider=None, names=["POSTGRES_PASSWORD", "RAILWAY_TOKEN"]),
            PROVIDER_INVENTORY,
        )
