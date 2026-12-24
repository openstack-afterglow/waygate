"""Destination policy: API contract, old-agent/old-API safety, bundles and agent ordering.

Packet-level evidence is separate: tests/destination_policy_smoke.py (privileged Docker).
"""

import importlib.util
import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_waygate_jobs import deletion_store  # noqa: F401 - shared SQLite store fixture

from waygate.auth import require_token
from waygate.main import app
from waygate.models.orm import WaygateClient, WaygateServer
from waygate.services import waygate_agent_auth, waygate_db, waygate_migration

CLIENTS = "/v1/servers/server-1/clients"
POLL = "/v1/servers/server-1/agent/desired-state"
OLD_AGENT = {"Authorization": "Bearer agent"}
NEW_AGENT = {**OLD_AGENT, "X-Waygate-Destination-Policy": "1"}
SSH = {"cidr": "10.20.0.5/32", "protocol": "tcp", "ports": [22]}


@pytest.fixture
async def http(deletion_store, monkeypatch):  # noqa: F811
    from waygate.api import clients as client_api

    async def verify(server_id, bearer):
        return {"server_id": server_id} if bearer == "agent" else None

    # No outstanding rotation: every other durable token helper is out of scope here.
    monkeypatch.setattr(waygate_agent_auth, "_load_server_token", AsyncMock(return_value=(None, None, None, None)))
    monkeypatch.setattr(waygate_agent_auth, "verify_report_token", verify)
    monkeypatch.setattr(waygate_agent_auth, "get_status_result", AsyncMock(return_value=None))
    monkeypatch.setattr(client_api, "is_db_available", lambda: True)
    monkeypatch.setattr("waygate.api.servers.is_db_available", lambda: True)
    monkeypatch.setattr("waygate.crypto.get_settings", lambda: SimpleNamespace(waygate_encryption_key="a" * 64))
    monkeypatch.setattr(client_api, "validate_client_owner", AsyncMock())
    with Session(deletion_store) as session:
        session.delete(session.get(WaygateClient, "client-1"))
        for name in ("server-1", "server-2"):
            session.get(WaygateServer, name).server_public_key = "A" * 43 + "="
            session.get(WaygateServer, name).endpoint_ip = "203.0.113.10"
        session.commit()
    caller = {"project_id": "project-1", "user_id": "user-1", "roles": ["member"], "is_system_admin": False}

    async def identity():
        return caller

    app.dependency_overrides[require_token] = identity
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            client.caller = caller
            client.engine = deletion_store
            yield client
    finally:
        app.dependency_overrides.pop(require_token, None)


async def _create(http, name="laptop", policy=None, status=201):
    response = await http.post(CLIENTS, json={"name": name, "allowed_destinations": policy})
    assert response.status_code == status, response.text
    return response.json()


async def _support(http):
    assert (await http.get(POLL, headers=NEW_AGENT)).status_code == 200


async def test_policy_needs_reported_support_and_old_agents_never_receive_policy_peers(http):
    async def supported():
        return (await http.get("/v1/servers/server-1")).json()["supports_destination_policy"]

    plain = await _create(http, "plain")
    assert plain["allowed_destinations"] is None and await supported() is None
    # An old agent keeps polling as before and does not enable the feature.
    desired = (await http.get(POLL, headers=OLD_AGENT)).json()
    assert [set(peer) for peer in desired["peers"]] == [{"public_key", "preshared_key", "allowed_ips", "enabled"}]
    assert await supported() is None
    assert (await _create(http, "early", [SSH], 409))["detail"] == "destination_policy_unsupported"
    refused = await http.patch(f"{CLIENTS}/{plain['id']}", json={"allowed_destinations": []})
    assert (refused.status_code, refused.json()["detail"]) == (409, "destination_policy_unsupported")
    assert (await http.patch(f"{CLIENTS}/{plain['id']}", json={"allowed_destinations": None})).status_code == 200

    await _support(http)
    assert await supported() is True
    limited = await _create(http, "limited", [SSH])
    peers = {p["public_key"]: p for p in (await http.get(POLL, headers=NEW_AGENT)).json()["peers"]}
    assert peers[limited["public_key"]]["allowed_destinations"] == [SSH]
    assert "allowed_destinations" not in peers[plain["public_key"]]

    # Rolled back to an old agent: the peer disappears instead of losing its policy.
    old = (await http.get(POLL, headers=OLD_AGENT)).json()["peers"]
    assert [p["public_key"] for p in old] == [plain["public_key"]]
    assert await supported() is False
    await _create(http, "late", [SSH], 409)


async def test_support_needs_valid_agent_credentials(http):
    headers = {**NEW_AGENT, "Authorization": "Bearer wrong"}
    assert (await http.get(POLL, headers=headers)).status_code == 401
    assert (await http.get("/v1/servers/server-1")).json()["supports_destination_policy"] is None


async def test_patch_changes_policy_and_enabled_independently(http):
    await _support(http)
    client = await _create(http, "limited", [SSH])
    url = f"{CLIENTS}/{client['id']}"

    async def peers():
        return (await http.get(POLL, headers=NEW_AGENT)).json()["peers"]

    disabled = (await http.patch(url, json={"enabled": False})).json()
    assert disabled["enabled"] is False and disabled["allowed_destinations"] == [SSH]
    assert await peers() == []
    # A policy edit must not silently enable a disabled client.
    assert (await http.patch(url, json={"allowed_destinations": []})).json()["enabled"] is False
    enabled = (await http.patch(url, json={"enabled": True})).json()
    assert enabled["enabled"] is True and enabled["allowed_destinations"] == []
    assert [p["allowed_destinations"] for p in await peers()] == [[]]
    assert (await http.patch(url, json={"name": "renamed"})).json()["allowed_destinations"] == []
    cleared = (await http.patch(url, json={"allowed_destinations": None})).json()
    assert cleared["allowed_destinations"] is None and cleared["enabled"] is True
    assert "allowed_destinations" not in (await peers())[0]


async def test_rendered_profile_routes_only_destinations_and_gateway(http):
    await _support(http)
    with Session(http.engine) as session:
        session.execute(text("UPDATE waygate_network_attachments SET allowed_ips = '[\"192.168.7.0/24\"]'"))
        session.commit()
    any_net = {"cidr": "10.30.0.0/16", "protocol": "any", "ports": None}
    limited = await _create(http, "limited", [SSH, any_net, {**SSH, "ports": [443]}])
    expected = "AllowedIPs = 10.20.0.5/32, 10.30.0.0/16, 10.8.0.1/32\n"
    assert expected in limited["tunnel_conf"]
    assert expected in (await http.get(f"{CLIENTS}/{limited['id']}/config")).text
    assert "AllowedIPs = 10.8.0.1/32\n" in (await _create(http, "nothing", []))["tunnel_conf"]
    plain = await _create(http, "plain")
    assert "AllowedIPs = 10.8.0.0/24, 192.168.7.0/24\n" in plain["tunnel_conf"]


@pytest.mark.parametrize(
    "entry",
    [
        {"cidr": "0.0.0.0/0", "protocol": "any"},
        {"cidr": "10.20.0.5/24", "protocol": "any"},
        {"cidr": "10.20.0.5", "protocol": "any"},
        {"cidr": "10.20.0.0/255.255.0.0", "protocol": "any"},
        {"cidr": "2001:db8::/64", "protocol": "any"},
        {"cidr": "10.8.0.0/28", "protocol": "any"},
        {"cidr": "10.0.0.0/8", "protocol": "any"},
        {"cidr": "10.20.0.0/24 -j ACCEPT", "protocol": "any"},
        {"cidr": "10.20.0.0/24", "protocol": "icmp"},
        {"cidr": "10.20.0.0/24"},
        {"cidr": "10.20.0.0/24", "protocol": "any", "ports": [22]},
        {"cidr": "10.20.0.0/24", "protocol": "tcp", "ports": []},
        {"cidr": "10.20.0.0/24", "protocol": "tcp", "ports": [0]},
        {"cidr": "10.20.0.0/24", "protocol": "tcp", "ports": [65536]},
        {"cidr": "10.20.0.0/24", "protocol": "tcp", "ports": ["22"]},
        {"cidr": "10.20.0.0/24", "protocol": "tcp", "ports": [True]},
        {"cidr": "10.20.0.0/24", "protocol": "tcp", "ports": list(range(1, 34))},
        {"cidr": "10.20.0.0/24", "protocol": "tcp", "port": 22},
    ],
)
async def test_invalid_destinations_are_rejected_on_create_and_patch(http, entry):
    await _support(http)
    client = await _create(http, "plain")
    await _create(http, "limited", [entry], 422)
    patched = await http.patch(f"{CLIENTS}/{client['id']}", json={"allowed_destinations": [entry]})
    assert patched.status_code == 422


async def test_policy_length_limit(http):
    await _support(http)
    entries = [{"cidr": f"10.20.{n}.0/24", "protocol": "any"} for n in range(51)]
    await _create(http, "over", entries, 422)
    assert len((await _create(http, "max", entries[:50]))["allowed_destinations"]) == 50


async def test_foreign_projects_and_readers_cannot_change_a_policy(http):
    await _support(http)
    client = await _create(http, "limited", [SSH])
    url = f"{CLIENTS}/{client['id']}"
    http.caller["project_id"] = "project-2"
    assert (await http.patch(url, json={"allowed_destinations": None})).status_code == 404
    # Support is per server: the other project's gateway has not reported it.
    other = await http.post("/v1/servers/server-2/clients", json={"name": "x", "allowed_destinations": []})
    assert other.status_code == 409
    http.caller.update(project_id="project-1", roles=["reader"])
    assert (await http.patch(url, json={"allowed_destinations": None})).status_code == 403
    assert (await http.post(CLIENTS, json={"name": "y", "allowed_destinations": []})).status_code == 403
    assert (await http.get(CLIENTS)).json()[0]["allowed_destinations"] == [SSH]


async def test_api_older_than_migration_009_sees_policy_clients_as_disabled(http):
    await _support(http)
    await _create(http, "limited", [SSH])
    with Session(http.engine) as session:
        # An old API renders desired state and bundles from `enabled` alone.
        assert session.execute(text("SELECT enabled FROM waygate_clients")).scalars().all() == [0]
        with pytest.raises(IntegrityError):
            session.execute(text("UPDATE waygate_clients SET enabled = 1"))


async def test_bundle_keeps_policy_and_never_drops_it(http):
    await _support(http)
    await _create(http, "plain")
    source = await waygate_db.get_server("project-1", "server-1")

    async def export():
        return await waygate_migration.export_bundle("project-1", source, "pw-abcdefgh", caller_user_id="user-1")

    assert (await export())["version"] == 1  # still importable by older releases
    await _create(http, "limited", [SSH])
    await _create(http, "blocked", [])
    bundle = await export()
    # Older importers accept only version 1, so they refuse instead of ignoring the policy.
    assert bundle["version"] == 2

    with Session(http.engine) as session:
        session.add(WaygateServer(id="target", project_id="project-1", name="target", status="ACTIVE"))
        session.commit()

    async def load(data):
        target = await waygate_db.get_server("project-1", "target")
        return await waygate_migration.import_bundle("project-1", target, data, "pw-abcdefgh")

    async def stored():
        rows = await waygate_db.list_clients("target", "project-1")
        return {row["name"]: (row["allowed_destinations"], row["enabled"]) for row in rows}

    entries = {entry["name"]: entry for entry in bundle["clients"]}
    stripped = {k: v for k, v in entries["limited"].items() if k != "allowed_destinations"}
    refused = await load({**bundle, "clients": [stripped]})
    assert refused["skipped"] == [{"name": "limited", "reason": "destination_policy_missing"}]
    refused = await load({**bundle, "version": 1, "clients": [entries["limited"]]})
    assert refused["skipped"] == [{"name": "limited", "reason": "destination_policy_requires_bundle_v2"}]

    result = await load(bundle)  # target gateway has not reported support
    assert {s["name"]: s["reason"] for s in result["skipped"]} == dict.fromkeys(
        ("limited", "blocked"), "destination_policy_unsupported"
    )
    assert await stored() == {"plain": (None, True)}

    await waygate_db.set_destination_policy_support("target", True)
    assert (await load({**bundle, "clients": [entries["limited"], entries["blocked"]]}))["imported"] == 2
    assert await stored() == {"plain": (None, True), "limited": ([SSH], True), "blocked": ([], True)}

    # The same key without a policy would make the restriction ambiguous.
    twin = {**entries["limited"], "name": "twin", "allowed_destinations": None}
    assert (await load({**bundle, "clients": [twin]}))["imported"] == 0


# ---------------------------------------------------------------------------
# Agent: command order and failure behaviour
# ---------------------------------------------------------------------------

CFG = {"tunnel_cidr": "10.8.0.0/24", "tunnel_address": "10.8.0.1/24", "listen_port": 51820}


class Gateway:
    """Models the wg peer table and filter rules, checking the invariant after every command."""

    def __init__(self, agent):
        self.agent, self.calls, self.fail = agent, [], set()
        self.active, self.chains, self.link_up = {}, set(), True
        self.guarded = set()  # keys that must never be active without rules

    def run(self, args, input=None, check=False, **_kwargs):
        assert isinstance(args, list)
        self.calls.append(args)
        name = " ".join(args[:2])
        if name in self.fail:
            if check:
                raise subprocess.CalledProcessError(1, args)
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        output = ""
        if name == "wg-quick strip":
            output = Path(self.agent.WG_CONF).read_text()
        elif name == "wg syncconf":
            self.active = dict(re.findall(r"PublicKey = (\S+)\n(?:PresharedKey.*\n)?AllowedIPs = (\S+)", input))
        elif name == "wg set":
            for key in args[4::3]:
                self.active.pop(key, None)
        elif args[0] == "iptables-restore":
            self.chains = set(re.findall(r"-s (\S+) -j WAYGATE-P-", input))
        elif name == "ip link":
            self.link_up = args[-1] == "up"
        self.check()
        return SimpleNamespace(returncode=0, stdout=output, stderr="")

    def check(self):
        for key in self.guarded & self.active.keys():
            assert self.active[key] in self.chains or not self.link_up, f"{key} active without rules"


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    path = Path(__file__).parents[1] / "waygate/agent/waygate_agent.py"
    spec = importlib.util.spec_from_file_location("destination_policy_agent", path)
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    monkeypatch.setattr(agent, "WG_CONF", str(tmp_path / "wg0.conf"))
    monkeypatch.setattr(agent, "POLICY_JOURNAL", str(tmp_path / "journal.json"))
    monkeypatch.setattr(agent, "log", lambda _msg: None)
    model = Gateway(agent)
    monkeypatch.setattr(agent.subprocess, "run", model.run)
    return model


def _peer(key, address, policy=None):
    peer = {"public_key": key, "allowed_ips": [f"{address}/32"], "enabled": True}
    return peer if policy is None else {**peer, "allowed_destinations": policy}


def _apply(gateway, *peers):
    policy_keys = {p["public_key"] for p in peers if "allowed_destinations" in p}
    # A peer that was open before this poll may stay open only until its removal command.
    was_open = {k for k, address in gateway.active.items() if address not in gateway.chains}
    gateway.guarded = policy_keys - was_open
    before = len(gateway.calls)
    result = gateway.agent.reconcile_peers(CFG, "private", {"peers": list(peers)})
    gateway.guarded = policy_keys
    gateway.check()
    return result, gateway.calls[before:]


def test_plain_gateway_never_touches_the_filter_table(gateway):
    ok, calls = _apply(gateway, _peer("a", "10.8.0.2"))
    assert ok and calls == [["wg-quick", "strip", "wg0"], ["wg", "syncconf", "wg0", "/dev/stdin"]]


def test_policy_lifecycle_never_exposes_a_peer_without_rules(gateway):
    a, b = _peer("a", "10.8.0.2"), _peer("b", "10.8.0.3", [SSH])
    assert _apply(gateway, a, b)[0]
    assert gateway.active == {"a": "10.8.0.2/32", "b": "10.8.0.3/32"}
    # The file wg-quick reads at boot never contains a policy peer.
    conf = Path(gateway.agent.WG_CONF).read_text()
    assert "PublicKey = a" in conf and "PublicKey = b" not in conf

    # A policy edit keeps the peer connected and swaps the rules in one commit.
    _, calls = _apply(gateway, a, _peer("b", "10.8.0.3", []))
    assert not [c for c in calls if c[:2] == ["wg", "set"]]
    # Open client gets a policy: it is removed before anything else changes.
    _, calls = _apply(gateway, _peer("a", "10.8.0.2", [SSH]), b)
    assert calls[0] == ["wg", "set", "wg0", "peer", "a", "remove"]
    # Removal together with address reuse: the old key leaves before its rules do.
    _, calls = _apply(gateway, _peer("c", "10.8.0.3"), a)
    assert calls[0] == ["wg", "set", "wg0", "peer", "a", "remove", "peer", "b", "remove"]
    assert gateway.active == {"a": "10.8.0.2/32", "c": "10.8.0.3/32"} and gateway.chains == set()
    # No policy left: back to the two plain commands.
    assert len(_apply(gateway, a)[1]) == 2


def test_reboot_and_unreadable_journal(gateway):
    b = _peer("b", "10.8.0.3", [SSH])
    _apply(gateway, b)
    gateway.active, gateway.chains = {}, set()  # reboot
    assert _apply(gateway, b)[0] and gateway.active == {"b": "10.8.0.3/32"}
    Path(gateway.agent.POLICY_JOURNAL).write_text("{broken")
    _apply(gateway, _peer("c", "10.8.0.4", []))  # b was deleted meanwhile
    assert gateway.active == {"c": "10.8.0.4/32"}
    assert json.loads(Path(gateway.agent.POLICY_JOURNAL).read_text()) == {"c": "10.8.0.4/32"}


@pytest.mark.parametrize("failure", ["iptables-restore --wait", "iptables -w"])
def test_rule_failure_disconnects_only_policy_peers(gateway, failure):
    a, b = _peer("a", "10.8.0.2"), _peer("b", "10.8.0.3", [SSH])
    _apply(gateway, a, b)
    gateway.fail = {failure}
    assert _apply(gateway, _peer("d", "10.8.0.4"), b)[0] is False
    # Plain clients still follow the desired state (a revoked, d added).
    assert gateway.active == {"d": "10.8.0.4/32"}
    gateway.fail = set()
    assert _apply(gateway, a, b)[0] and set(gateway.active) == {"a", "b"}


def test_wg0_goes_down_when_peers_cannot_be_removed_and_recovers(gateway):
    b = _peer("b", "10.8.0.3", [SSH])
    _apply(gateway, b)
    gateway.fail = {"iptables -w", "wg set"}
    assert _apply(gateway, b)[0] is False and gateway.link_up is False
    gateway.fail = set()
    assert _apply(gateway)[0] and gateway.link_up is True


@pytest.mark.parametrize(
    "policy",
    [
        [{"cidr": "0.0.0.0/0", "protocol": "any"}],
        [{"cidr": "10.8.0.0/28", "protocol": "any"}],
        [{"cidr": "10.20.0.0/24\n-I FORWARD -j ACCEPT", "protocol": "any"}],
        [{"cidr": "10.20.0.0/24", "protocol": "tcp -j ACCEPT"}],
        [{"cidr": "10.20.0.0/24", "protocol": "tcp", "ports": ["22 -j ACCEPT"]}],
        "any",
    ],
)
def test_agent_revalidates_policy(gateway, policy):
    ok, calls = _apply(gateway, _peer("a", "10.8.0.2"), _peer("b", "10.8.0.3", policy))
    assert ok is False and gateway.active == {"a": "10.8.0.2/32"}
    assert not [c for c in calls if c[0] == "iptables-restore"]


def test_agent_announces_support_when_polling():
    source = (Path(__file__).parents[1] / "waygate/agent/waygate_agent.py").read_text()
    assert 'POLICY_HEADER = "X-Waygate-Destination-Policy"' in source
    assert 'headers[POLICY_HEADER] = "1"' in source
