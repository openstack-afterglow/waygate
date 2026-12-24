"""Render client configs, agent desired state, and config-driven cloud-init userdata."""

import base64
import ipaddress
import json
import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from waygate.services.ipam import server_tunnel_ip

TEMPLATE_DIR = Path(__file__).parent.parent / "templates"
AGENT_DIR = Path(__file__).parent.parent / "agent"
AGENT_FILES: tuple[tuple[str, str, str], ...] = (
    ("waygate_agent.py", "/opt/afterglow/waygate_agent.py", "0750"),
    ("afterglow-waygate-reconcile.service", "/etc/systemd/system/afterglow-waygate-reconcile.service", "0644"),
    ("99-afterglow-wg-forward.conf", "/etc/sysctl.d/99-afterglow-wg-forward.conf", "0644"),
)


def agent_packages() -> list[str]:
    return [
        line for raw in agent_asset("packages.txt").splitlines() if (line := raw.strip()) and not line.startswith("#")
    ]


def agent_asset(name: str) -> str:
    return (AGENT_DIR / name).read_text(encoding="utf-8")


_jinja = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    # Inputs are validated and serialized as JSON; executable assets contain no interpolation.
    autoescape=False,
)

# 서버 이름은 이미 WaygateServerCreateRequest 에서 화이트리스트 검증되지만, cloud-init
# 렌더 직전 심층 방어로 재검증한다 (개행/쉘 메타문자 → YAML 구조 파괴 차단).
_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}\Z")
_URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-:\[\]]+(?:/[A-Za-z0-9._~\-%/]*)?\Z")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,256}\Z")


def _validate_cloudinit_inputs(
    server_name: str,
    register_url: str,
    desired_state_url: str,
    status_url: str,
    bootstrap_token: str,
    listen_port: int,
    tunnel_cidr: str,
) -> None:
    """VPN cloud-init 템플릿 보간 값 형식 검증. 불일치 시 ValueError."""
    if not _NAME_RE.match(server_name):
        raise ValueError(f"유효하지 않은 server_name 형식: {server_name!r}")
    for label, url in (
        ("register_url", register_url),
        ("desired_state_url", desired_state_url),
        ("status_url", status_url),
    ):
        if not _URL_RE.match(url):
            raise ValueError(f"유효하지 않은 {label} 형식: {url!r}")
    if not _TOKEN_RE.match(bootstrap_token):
        raise ValueError("유효하지 않은 bootstrap_token 형식")
    if not (1 <= listen_port <= 65535):
        raise ValueError(f"유효하지 않은 listen_port: {listen_port}")
    ipaddress.ip_network(tunnel_cidr, strict=False)


# ---------------------------------------------------------------------------
# 클라이언트 .conf 렌더
# ---------------------------------------------------------------------------


def render_client_conf(
    *,
    private_key: str,
    tunnel_ip: str,
    dns: str | None,
    server_public_key: str,
    endpoint_ip: str,
    listen_port: int,
    allowed_ips: list[str],
    attachment_routes: list[str] | None = None,
    allowed_destinations: list[dict] | None = None,
    tunnel_cidr: str | None = None,
    mtu: int | None = None,
    persistent_keepalive: int = 25,
    preshared_key: str | None = None,
) -> str:
    """클라이언트용 WireGuard `.conf` 파일 텍스트를 렌더한다.

    AllowedIPs = 터널 서브넷(+ 클라이언트 지정 allowed_ips) + ACTIVE network attachment 들의 `allowed_ips` 합집합
    (attachment_routes). Attachment 의 물리 subnet CIDR(NAT 대상)은 더 이상 자동으로 광고하지 않는다.
    순서를 보존하며 중복은 제거한다.
    """
    if allowed_destinations is not None:
        if tunnel_cidr is None:
            raise ValueError("a policy profile requires a tunnel CIDR")
        routes = [*(entry["cidr"] for entry in allowed_destinations), f"{server_tunnel_ip(tunnel_cidr)}/32"]
    else:
        routes = [*allowed_ips, *(attachment_routes or [])]
    merged: list[str] = []
    for cidr in routes:
        if cidr and cidr not in merged:
            merged.append(cidr)

    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {tunnel_ip}/32",
    ]
    if mtu is not None:
        lines.append(f"MTU = {mtu}")
    if dns:
        lines.append(f"DNS = {dns}")
    lines.append("")
    lines.append("[Peer]")
    lines.append(f"PublicKey = {server_public_key}")
    if preshared_key:
        lines.append(f"PresharedKey = {preshared_key}")
    lines.append(f"Endpoint = {endpoint_ip}:{listen_port}")
    lines.append(f"AllowedIPs = {', '.join(merged)}")
    lines.append(f"PersistentKeepalive = {persistent_keepalive}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 에이전트 desired-state 렌더
# ---------------------------------------------------------------------------


def render_agent_desired_state(
    *,
    listen_port: int,
    tunnel_cidr: str,
    clients: list[dict],
    nat_networks: list[str] | None = None,
    next_token: str | None = None,
) -> dict:
    """에이전트가 폴링하는 desired-state dict를 렌더한다.

    clients: [{public_key, preshared_key, tunnel_ip, enabled}]
    enabled=False 클라이언트는 peers 목록에서 제외한다 (soft-disable = wg에서 제거).
    nat_networks: 연결된 테넌트 네트워크 CIDR 목록 — 에이전트가 각 CIDR 로 SNAT masquerade 를 적용한다.
    """
    peers = []
    for c in clients:
        if not c.get("enabled", True):
            continue
        peer = {
                "public_key": c["public_key"],
                "preshared_key": c.get("preshared_key"),
                "allowed_ips": [f"{c['tunnel_ip']}/32"],
                "enabled": True,
        }
        if c.get("allowed_destinations") is not None:
            peer["allowed_destinations"] = c["allowed_destinations"]
        peers.append(peer)
    return {
        "listen_port": listen_port,
        "tunnel_cidr": tunnel_cidr,
        "peers": peers,
        "nat_networks": list(nat_networks or []),
        "next_token": next_token,
    }


# ---------------------------------------------------------------------------
# 에이전트 cloud-init userdata 렌더
# ---------------------------------------------------------------------------


def render_agent_userdata(
    *,
    server_name: str,
    listen_port: int,
    tunnel_cidr: str,
    register_url: str,
    desired_state_url: str,
    status_url: str,
    bootstrap_token: str,
    install_packages: bool,
) -> str:
    """Render Nova's base64 cloud-init payload for stock or prebuilt gateway images.

    Both modes write this release's agent script/units and replace any legacy
    timer/oneshot agent; prebuilt mode only skips package installation.
    """
    _validate_cloudinit_inputs(
        server_name, register_url, desired_state_url, status_url, bootstrap_token, listen_port, tunnel_cidr
    )
    network = ipaddress.ip_network(tunnel_cidr, strict=False)
    agent_config = {
        "register_url": register_url,
        "desired_state_url": desired_state_url,
        "status_url": status_url,
        "bootstrap_token": bootstrap_token,
        "listen_port": listen_port,
        "tunnel_cidr": tunnel_cidr,
        "tunnel_address": f"{server_tunnel_ip(tunnel_cidr)}/{network.prefixlen}",
        "report_interval_seconds": 1,
        "agent_install_mode": "cloud-init" if install_packages else "prebuilt",
    }
    yaml_str = _jinja.get_template("waygate_agent.yaml.j2").render(
        server_name=server_name,
        install_packages=install_packages,
        packages=agent_packages(),
        agent_config_json=json.dumps(agent_config, separators=(",", ":")),
        agent_files=[
            {"target": target, "mode": mode, "content": agent_asset(name)} for name, target, mode in AGENT_FILES
        ],
    )
    return base64.b64encode(yaml_str.encode()).decode()
