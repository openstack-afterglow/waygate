"""VPN 에이전트 대면 API — 베어러 토큰 인증(사용자 JWT 아님), fail-closed.

`app/api/compute/instance_health.py` 의 Bearer 추출 + rate-limit + fail-closed 패턴을
정확히 미러링한다. get_token_info(사용자 JWT)를 사용하지 않으므로
request.state.token_info 가 설정되지 않아 activity_audit_middleware 는 이 경로를
자동으로 건너뛴다(오탐 없음).
"""

import logging
from collections import Counter

from fastapi import APIRouter, HTTPException, Request
from slowapi.util import get_remote_address

from waygate.models.schemas import WaygateAgentDesiredState, WaygateAgentRegisterRequest, WaygateAgentStatusReport
from waygate.rate_limit import limiter
from waygate.services import waygate_agent_auth, waygate_agent_telemetry, waygate_config, waygate_db

router = APIRouter()
_logger = logging.getLogger(__name__)


def _extract_bearer(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer 토큰 필요")
    return auth[len("Bearer ") :]


async def _verify_and_bind(request: Request, server_id: str) -> dict:
    """토큰 검증. server-scoped — 경로의 server_id 에 귀속된 토큰만 통과. fail-closed(무효 시 401).

    검증이 server_id 로 직접 이뤄지므로 다른 서버의 토큰은 이 서버에 대해 그냥 무효(401)다
    (과거의 별도 403 바인딩 분기는 server-scoped 검증에 흡수됨).
    """
    token = _extract_bearer(request)
    token_data = await waygate_agent_auth.verify_report_token(server_id, token)
    if not token_data:
        raise HTTPException(status_code=401, detail="유효하지 않은 토큰")
    return token_data


@router.post("/{server_id}/agent/register", status_code=204)
@limiter.limit("30/minute")
async def register_waygate_agent(
    request: Request,
    server_id: str,
    body: WaygateAgentRegisterRequest,
):
    """에이전트가 부팅 후 서버 public key를 보고. CREATING/PROVISIONING→ACTIVE 전이.

    반복 호출 가능(재부팅 시 재등록) — 매번 public key를 갱신하되, status는 이미
    ACTIVE라면 유지한다. CREATING도 허용 대상에 포함하는 이유: cloud-init의 register
    호출이 provisioner의 PROVISIONING 상태 기록보다 먼저 도착할 수 있는 경합 상황에서
    서버가 영구히 PROVISIONING 대기로 발이 묶이는 것을 방지한다.
    """
    await _verify_and_bind(request, server_id)

    server = await waygate_db.get_server_by_id(server_id)
    if not server:
        raise HTTPException(status_code=404, detail="Waygate 서버를 찾을 수 없습니다")

    if body.listen_port_confirm is not None and body.listen_port_confirm != server.get("listen_port"):
        raise HTTPException(
            status_code=409,
            detail=f"에이전트 listen_port 불일치 (기대: {server.get('listen_port')}, 수신: {body.listen_port_confirm})",
        )
    new_status = "ACTIVE" if server["status"] in ("CREATING", "PROVISIONING", "ACTIVE") else server["status"]
    await waygate_db.update_server_status(
        server_id,
        new_status,
        "" if new_status == "ACTIVE" else server.get("status_reason"),
        server_public_key=body.public_key,
    )
    _logger.info("waygate agent register: server=%s status=%s->%s", server_id, server["status"], new_status)
    waygate_agent_telemetry.observe_register(server_id)


@router.get(
    "/{server_id}/agent/desired-state", response_model=WaygateAgentDesiredState, response_model_exclude_unset=True,
)
@limiter.limit("120/minute")
async def get_desired_state(request: Request, server_id: str):
    """에이전트가 주기적으로 폴링하는 desired-state (peer 목록 + 설정)."""
    await _verify_and_bind(request, server_id)

    server = await waygate_db.get_server_by_id(server_id)
    if not server:
        raise HTTPException(status_code=404, detail="Waygate 서버를 찾을 수 없습니다")

    # Negotiate on every request: a stale DB flag must never send a policy
    # peer to a legacy binary (including after an agent rollback).
    supported = request.headers.get("X-Waygate-Destination-Policy") == "1"
    previous = server.get("supports_destination_policy")
    if (supported and previous is not True) or (not supported and previous is True):
        await waygate_db.set_destination_policy_support(server_id, supported)

    clients = await waygate_db.list_all_active_clients(server_id)
    key_counts = Counter(c["public_key"] for c in clients)
    # Legacy imports could have duplicated keys. Quarantine all rows for an
    # ambiguous identity if any row for that key is subject to policy.
    ambiguous = {
        c["public_key"] for c in clients
        if c.get("allowed_destinations") is not None and key_counts[c["public_key"]] > 1
    }
    from waygate.services import k3s_crypto

    client_payload = []
    for c in clients:
        if c["public_key"] in ambiguous or (not supported and c.get("allowed_destinations") is not None):
            continue
        preshared_key = None
        if c.get("preshared_key_encrypted"):
            try:
                preshared_key = k3s_crypto.decrypt_wg_client_key(c["preshared_key_encrypted"])
            except Exception:
                _logger.warning("waygate agent desired-state: preshared_key 복호화 실패 (client=%s)", c["id"])
                # A damaged encrypted PSK must never turn an authenticated peer into a PSK-less one.
                continue
        client_payload.append(
            {
                "public_key": c["public_key"],
                "preshared_key": preshared_key,
                "tunnel_ip": c["tunnel_ip"],
                "enabled": c["enabled"],
                "allowed_destinations": c.get("allowed_destinations"),
            }
        )

    nat_networks = await waygate_db.list_active_attachment_cidrs(server_id)

    desired = waygate_config.render_agent_desired_state(
        listen_port=server["listen_port"],
        tunnel_cidr=server["tunnel_cidr"],
        clients=client_payload,
        nat_networks=nat_networks,
        next_token=await waygate_agent_auth.get_pending_next_token(server_id),
    )
    waygate_agent_telemetry.observe_desired_state(server_id)
    return desired


def _status_agent_key(request: Request) -> str:
    # Keep separate gateway budgets behind NAT without allowing guessed IDs to
    # bypass the independent IP ceiling. Authentication remains server-bound.
    return f"{get_remote_address(request)}:{request.path_params['server_id']}"


@router.post("/{server_id}/agent/status", status_code=204)
@limiter.shared_limit("1200/minute", scope="waygate-agent-status-ip")
@limiter.limit("120/minute", key_func=_status_agent_key)
async def report_waygate_status(
    request: Request,
    server_id: str,
    body: WaygateAgentStatusReport,
):
    """Acknowledge a five-minute Valkey peer observation, or an agent diagnostic-only report.

    A report whose diagnostics say WireGuard could not be read carries no peer
    observation: it never replaces cached peers and is acknowledged after only
    the best-effort telemetry record.
    """
    await _verify_and_bind(request, server_id)
    if body.peers_observed:
        try:
            await waygate_agent_auth.store_status_result(server_id, body)
        except waygate_agent_auth.StatusStoreUnavailable:
            raise HTTPException(status_code=503, detail="Agent status storage unavailable") from None
    waygate_agent_telemetry.observe_status(
        server_id,
        peers=len(body.peers) if body.peers_observed else None,
        agent_source=body.agent_source,
        report_interval_seconds=body.report_interval_seconds,
        diagnostics=body.diagnostics,
    )
