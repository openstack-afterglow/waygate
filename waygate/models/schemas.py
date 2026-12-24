"""WireGuard VPN 게이트웨이 Pydantic 스키마 + 보안 validator.

cloud-init/쉘로 흐르는 모든 값(client name·CIDR·dns 등)은 화이트리스트 정규식으로
검증한다. 개행·쉘 메타문자를 거부해 YAML 구조 파괴(임의 write_files/runcmd 주입)를
막는다. 참조: app/services/cloudinit.py:_validate_cloudinit_inputs,
app/models/k3s.py:_NAME_RE.
"""

import ipaddress
import re
from typing import Annotated, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

WaygateServerStatus = Literal["CREATING", "PROVISIONING", "ACTIVE", "DELETING", "DELETED", "ERROR"]
WaygateNatMode = Literal["snat"]
WaygateAttachmentStatus = Literal["CREATING", "ACTIVE", "ERROR", "DELETING", "DELETED"]
WaygateFlavorTier = Literal["small", "large"]

# Per-attachment client routes (AllowedIPs) — independent of the attachment's physical NAT CIDR.
MAX_ATTACHMENT_ALLOWED_IPS = 64


def canonical_attachment_routes(values: list[str]) -> list[str]:
    """Canonicalize (host bits cleared), deduplicate in order and reject default routes."""
    canonical: list[str] = []
    for raw in values:
        if not isinstance(raw, str):
            raise ValueError("allowed_ips entries must be CIDR strings")
        try:
            network = ipaddress.ip_network(raw.strip(), strict=False)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"allowed_ips entry {raw!r} is not a valid CIDR") from exc
        if network.prefixlen == 0:
            raise ValueError("allowed_ips must not contain a default route (0.0.0.0/0 or ::/0)")
        if (text := str(network)) not in canonical:
            canonical.append(text)
    return canonical


class HealthResponse(BaseModel):
    """헬스 체크 응답."""

    status: str = "ok"


class VersionLink(BaseModel):
    rel: str
    href: str


class VersionDocument(BaseModel):
    id: str
    status: str
    min_version: str
    version: str
    links: list[VersionLink]


class RootDiscoveryResponse(BaseModel):
    versions: list[VersionDocument]


class VersionDiscoveryResponse(BaseModel):
    version: VersionDocument


class WaygateServerDeleteResponse(BaseModel):
    """Waygate 서버 삭제 요청 응답 (202 Accepted)."""

    ok: bool = True
    status: Literal["DELETING"] = "DELETING"


# 이름: 영문/숫자로 시작, 영문·숫자·하이픈·언더스코어만 허용 (k3s CreateK3sClusterRequest와 동일 관례)
_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$")

# WireGuard X25519 키는 base64 44자(32바이트 + 패딩 '='). 표준 base64 알파벳만 허용.
_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42,43}=\Z")

# DNS: 호스트네임 또는 IPv4/IPv6 (콤마 구분 최대 2개). 쉘/YAML 메타문자 차단.
_DNS_HOST_RE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")

# OpenStack 리소스 ID(network_id/subnet_id): UUID(하이픈 유무 모두). API 호출 전용이지만 방어적 검증.
_OS_ID_RE = re.compile(r"^[a-fA-F0-9]{8}-?[a-fA-F0-9]{4}-?[a-fA-F0-9]{4}-?[a-fA-F0-9]{4}-?[a-fA-F0-9]{12}$")


class WaygateServerCreateRequest(BaseModel):
    """Waygate 서버 생성 요청."""

    name: str = Field(default="")
    dns: str | None = None
    persistent_keepalive: int = Field(default=25, ge=0, le=65535, strict=True)
    # Optional sizing hint: <=50 selects the small tier, more selects waygate.flavor_large when configured.
    expected_clients: int | None = Field(default=None, ge=1, le=1000, strict=True)

    model_config = {"extra": "forbid"}

    @field_validator("dns")
    @classmethod
    def validate_dns(cls, v: str | None) -> str | None:
        return WaygateClientCreateRequest.validate_dns(v)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        import uuid

        if not v.strip():
            return f"waygate-{uuid.uuid4().hex[:8]}"
        if not _NAME_RE.match(v):
            raise ValueError("이름은 영문/숫자로 시작하고, 영문·숫자·하이픈·언더스코어만 허용됩니다 (최대 63자)")
        return v


class WaygateServerUpdateRequest(BaseModel):
    """Patch DNS and keepalive defaults used by inheriting clients."""

    dns: str | None = None
    persistent_keepalive: int | None = Field(default=None, ge=0, le=65535, strict=True)

    model_config = {"extra": "forbid"}

    @field_validator("dns")
    @classmethod
    def validate_dns(cls, v: str | None) -> str | None:
        return WaygateClientCreateRequest.validate_dns(v)

    @field_validator("persistent_keepalive")
    @classmethod
    def reject_null(cls, v: int | None) -> int:
        if v is None:
            raise ValueError("null을 사용할 수 없습니다")
        return v


class WaygateServerInfo(BaseModel):
    """Waygate 서버 상세/목록 응답."""

    id: str
    project_id: str
    name: str
    status: WaygateServerStatus
    status_reason: str | None = None
    server_vm_id: str | None = None
    endpoint_ip: str | None = None
    listen_port: int
    tunnel_cidr: str
    dns: str | None = None
    persistent_keepalive: int = 25
    server_public_key: str | None = None
    agent_install_mode: str = "cloud-init"
    expected_clients: int | None = None
    flavor_tier: WaygateFlavorTier | None = None
    supports_destination_policy: bool | None = None
    agent_source: str | None = None
    agent_token_issued_at: str | None = None
    agent_token_rotation_pending: bool = False
    created_at: str | None = None
    updated_at: str | None = None
    # Redis 최신 상태 병합 (에이전트가 마지막으로 보고한 시각/피어 수)
    last_status_reported_at: str | None = None
    peer_count: int | None = None
    report_interval_seconds: int | None = None


def _validate_inheritance_fields(body: BaseModel) -> None:
    for value_field, flag_field in (
        ("dns", "inherit_dns"),
        ("persistent_keepalive", "inherit_persistent_keepalive"),
    ):
        supplied = value_field in body.model_fields_set
        if flag_field not in body.model_fields_set:
            continue
        inherit = getattr(body, flag_field)
        if inherit is None:
            raise ValueError(f"{flag_field} cannot be null")
        if inherit and supplied:
            raise ValueError(f"{value_field} cannot accompany {flag_field}=true")
        if not inherit and not supplied:
            raise ValueError(f"{value_field} is required with {flag_field}=false")


MAX_DESTINATION_ENTRIES = 50
MAX_DESTINATION_PORTS = 32


class WaygateDestination(BaseModel):
    """A canonical IPv4 destination, optionally restricted to specific TCP/UDP ports."""

    model_config = {"extra": "forbid"}

    cidr: str = Field(max_length=18)
    protocol: Literal["tcp", "udp", "any"]
    ports: list[Annotated[int, Field(strict=True, ge=1, le=65535)]] | None = Field(
        default=None, min_length=1, max_length=MAX_DESTINATION_PORTS,
    )

    @field_validator("cidr")
    @classmethod
    def validate_cidr(cls, value: str) -> str:
        network = ipaddress.IPv4Network(value)
        if value != str(network) or network.prefixlen == 0:
            raise ValueError("destination must be a canonical IPv4 CIDR other than the default route")
        return value

    @model_validator(mode="after")
    def validate_protocol_ports(self):
        if self.protocol == "any" and self.ports is not None:
            raise ValueError("ports require tcp or udp")
        return self


DestinationPolicy = Annotated[list[WaygateDestination], Field(max_length=MAX_DESTINATION_ENTRIES)]


def validate_destination_tunnel(policy: DestinationPolicy | None, tunnel_cidr: str) -> None:
    if policy is not None:
        tunnel = ipaddress.IPv4Network(tunnel_cidr, strict=False)
        if any(tunnel.overlaps(ipaddress.IPv4Network(entry.cidr)) for entry in policy):
            raise ValueError("destination CIDRs must not overlap the tunnel subnet")


class WaygateClientCreateRequest(BaseModel):
    """VPN 클라이언트(peer) 발급 요청."""

    allowed_destinations: DestinationPolicy | None = None
    name: str
    owner_user_id: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    allowed_ips: list[str] | None = Field(default=None, max_length=20)
    dns: str | None = None
    mtu: int | None = Field(default=None, ge=576, le=9000, strict=True)
    persistent_keepalive: int | None = Field(default=None, ge=0, le=65535, strict=True)
    inherit_dns: bool | None = Field(default=None, strict=True)
    inherit_persistent_keepalive: bool | None = Field(default=None, strict=True)

    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def validate_inheritance(self):
        _validate_inheritance_fields(self)
        return self

    @field_validator("persistent_keepalive")
    @classmethod
    def reject_null_keepalive(cls, v: int | None) -> int:
        if v is None:
            raise ValueError("null을 사용할 수 없습니다")
        return v

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not _NAME_RE.match(v):
            raise ValueError("이름은 영문/숫자로 시작하고, 영문·숫자·하이픈·언더스코어만 허용됩니다 (최대 63자)")
        return v

    @field_validator("allowed_ips")
    @classmethod
    def validate_allowed_ips(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        validated: list[str] = []
        for raw in v:
            if not isinstance(raw, str):
                raise ValueError("allowed_ips 의 각 항목은 문자열이어야 합니다")
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except (ValueError, TypeError) as e:
                raise ValueError(f"allowed_ips '{raw}' 가 유효한 CIDR 이 아닙니다: {e}") from e
            validated.append(str(net))
        return validated

    @field_validator("dns")
    @classmethod
    def validate_dns(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        hosts = [host.strip() for host in v.split(",")]
        if len(hosts) > 2 or len(v) > 255:
            raise ValueError("dns 값은 최대 두 개의 주소여야 합니다")
        for host in hosts:
            if not host or not _DNS_HOST_RE.fullmatch(host):
                raise ValueError("dns 값 형식이 유효하지 않습니다")
            if ":" in host:
                try:
                    ipaddress.IPv6Address(host)
                except ValueError as exc:
                    raise ValueError("dns IPv6 주소 형식이 유효하지 않습니다") from exc
        return ", ".join(hosts)


class WaygateClientUpdateRequest(BaseModel):
    """VPN 클라이언트 수정 요청. 생략된 값은 유지하고 명시한 값은 override 한다."""

    allowed_destinations: DestinationPolicy | None = None
    name: str | None = None
    owner_user_id: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    enabled: bool | None = None
    dns: str | None = None
    mtu: int | None = Field(default=None, ge=576, le=9000, strict=True)
    persistent_keepalive: int | None = Field(default=None, ge=0, le=65535, strict=True)
    inherit_dns: bool | None = Field(default=None, strict=True)
    inherit_persistent_keepalive: bool | None = Field(default=None, strict=True)

    @model_validator(mode="after")
    def validate_inheritance(self):
        _validate_inheritance_fields(self)
        return self

    model_config = {"extra": "forbid"}

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str | None) -> str:
        if v is None or not _NAME_RE.fullmatch(v):
            raise ValueError("이름은 영문/숫자로 시작하고 영문·숫자·하이픈·언더스코어만 허용됩니다")
        return v

    @field_validator("enabled", "persistent_keepalive")
    @classmethod
    def reject_null(cls, v: bool | int | None) -> bool | int:
        if v is None:
            raise ValueError("null을 사용할 수 없습니다")
        return v

    @field_validator("dns")
    @classmethod
    def validate_dns(cls, v: str | None) -> str | None:
        return WaygateClientCreateRequest.validate_dns(v)


class WaygateClientInfo(BaseModel):
    """VPN 클라이언트 목록/상세 응답."""

    id: str
    server_id: str
    project_id: str
    allowed_destinations: DestinationPolicy | None = None
    name: str
    owner_user_id: str | None = None
    enabled: bool
    public_key: str
    tunnel_ip: str
    allowed_ips: list[str] = []
    dns: str | None = None
    mtu: int | None = None
    persistent_keepalive: int = 25
    inherit_dns: bool = False
    inherit_persistent_keepalive: bool = False
    psk_enabled: bool = False
    created_at: str | None = None
    updated_at: str | None = None
    # Redis 상태 병합
    online: bool | None = None
    last_handshake_at: str | None = None
    last_reported_at: str | None = None
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    report_interval_seconds: int | None = None


class WaygateClientCreateResponse(WaygateClientInfo):
    """Creation metadata; tunnel_conf requires connect-user on an enabled owned profile, otherwise null."""

    tunnel_conf: str | None = None


# ---------------------------------------------------------------------------
# 네트워크 연결 (Phase 2) — 멀티 NIC + SNAT
# ---------------------------------------------------------------------------


class WaygateNetworkAttachCreateRequest(BaseModel):
    """Waygate 서버에 테넌트 네트워크를 추가 연결하는 요청."""

    network_id: str
    subnet_id: str | None = None
    nat_mode: WaygateNatMode = "snat"
    allowed_ips: list[str] = Field(default_factory=list, max_length=MAX_ATTACHMENT_ALLOWED_IPS)

    @field_validator("allowed_ips")
    @classmethod
    def validate_allowed_ips(cls, v: list[str]) -> list[str]:
        return canonical_attachment_routes(v)

    @field_validator("network_id")
    @classmethod
    def validate_network_id(cls, v: str) -> str:
        if not _OS_ID_RE.match(v):
            raise ValueError("network_id 형식이 유효하지 않습니다 (OpenStack UUID)")
        return v

    @field_validator("subnet_id")
    @classmethod
    def validate_subnet_id(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if not _OS_ID_RE.match(v):
            raise ValueError("subnet_id 형식이 유효하지 않습니다 (OpenStack UUID)")
        return v

    @field_validator("nat_mode")
    @classmethod
    def validate_nat_mode(cls, v: str) -> str:
        if v not in ("snat",):
            raise ValueError("nat_mode 는 현재 'snat' 만 지원합니다")
        return v


class WaygateNetworkAttachmentUpdateRequest(BaseModel):
    """Replace one attachment's client routes; the physical interface and NAT CIDR are unchanged."""

    allowed_ips: list[str] = Field(max_length=MAX_ATTACHMENT_ALLOWED_IPS)

    model_config = {"extra": "forbid"}

    @field_validator("allowed_ips")
    @classmethod
    def validate_allowed_ips(cls, v: list[str]) -> list[str]:
        return canonical_attachment_routes(v)


class WaygateNetworkAttachmentInfo(BaseModel):
    """네트워크 연결 목록/상세 응답."""

    id: int
    server_id: str
    project_id: str
    network_id: str
    subnet_id: str | None = None
    port_id: str | None = None
    cidr: str | None = None
    allowed_ips: list[str] = []
    nat_mode: WaygateNatMode
    status: WaygateAttachmentStatus
    created_at: str | None = None
    updated_at: str | None = None


# ---------------------------------------------------------------------------
# 백업 / 마이그레이션 (Phase 3)
# ---------------------------------------------------------------------------


class WaygateExportRequest(BaseModel):
    """export 요청 — 클라이언트 private key 를 래핑할 패스프레이즈."""

    passphrase: str = Field(min_length=8, max_length=256)


class WaygateImportRequest(BaseModel):
    """import 요청 — 패스프레이즈 + export 번들(dict 또는 JSON 문자열)."""

    passphrase: str = Field(min_length=8, max_length=256)
    bundle: dict | str


class WaygateImportResult(BaseModel):
    """import 결과 요약."""

    imported: int
    skipped: list[dict] = []


# ---------------------------------------------------------------------------
# 에이전트(베어러 토큰) 대면 스키마
# ---------------------------------------------------------------------------


class WaygateAgentRegisterRequest(BaseModel):
    """에이전트가 부팅 후 서버 public key를 보고."""

    public_key: str
    listen_port_confirm: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("public_key")
    @classmethod
    def validate_public_key(cls, v: str) -> str:
        if not _WG_KEY_RE.match(v):
            raise ValueError("public_key 형식이 유효하지 않습니다 (WireGuard base64 키가 아님)")
        return v


class WaygateAgentPeerState(BaseModel):
    """에이전트가 보고하는 개별 peer 상태 (wg show dump 파싱 결과)."""

    public_key: str
    last_handshake_at: str | None = None
    rx_bytes: int = 0
    tx_bytes: int = 0

    @field_validator("public_key")
    @classmethod
    def validate_public_key(cls, v: str) -> str:
        if not _WG_KEY_RE.match(v):
            raise ValueError("public_key 형식이 유효하지 않습니다 (WireGuard base64 키가 아님)")
        return v


class WaygateAgentDiagnostics(BaseModel):
    """Small agent self-check carried by status reports; categories only, never bodies or secrets."""

    model_config = {"extra": "forbid"}

    reconcile_ok: bool | None = Field(default=None, strict=True)
    wg_interface_up: bool | None = Field(default=None, strict=True)
    error: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]{0,47}\z")


class WaygateAgentStatusReport(BaseModel):
    """에이전트가 주기적으로 POST하는 wg show 상태."""

    peers: list[WaygateAgentPeerState] = Field(default_factory=list, max_length=1000)
    reported_at: str | None = None
    agent_source: Literal["cloud-init", "prebuilt"] | None = None
    report_interval_seconds: int | None = Field(default=None, ge=1, le=60, strict=True)
    # wg_interface_up=false means `peers` is unknown, not an empty peer set.
    diagnostics: WaygateAgentDiagnostics | None = None

    @property
    def peers_observed(self) -> bool:
        return self.diagnostics is None or self.diagnostics.wg_interface_up is not False


WaygateDiagnosticsVerdict = Literal[
    "ok", "never_connected", "not_polling", "not_reporting", "peer_mismatch", "peer_unknown"
]
WaygateDiagnosticsHint = Literal[
    "agent_not_polling",
    "agent_never_reported",
    "agent_status_stale",
    "peers_mismatch",
    "peer_observation_unavailable",
    "image_agent_outdated",
]


class WaygateServerDiagnosticsAgent(BaseModel):
    install_mode: Literal["cloud-init", "prebuilt"]
    image_id: str | None = None
    source: str | None = None
    report_interval_seconds: int | None = None


class WaygateServerDiagnosticsStatus(BaseModel):
    peers: int | None
    reported_at: str
    diagnostics: WaygateAgentDiagnostics | None = None


class WaygateServerDiagnosticsExpected(BaseModel):
    enabled_clients: int
    attachments: int


class WaygateServerDiagnostics(BaseModel):
    """Server-observed agent interaction summary; every time is a Waygate receive time."""

    verdict: WaygateDiagnosticsVerdict
    checked_at: str
    agent: WaygateServerDiagnosticsAgent
    last_register_at: str | None = None
    last_desired_state_at: str | None = None
    last_status_at: str | None = None
    last_status: WaygateServerDiagnosticsStatus | None = None
    expected: WaygateServerDiagnosticsExpected
    hints: list[WaygateDiagnosticsHint] = Field(default_factory=list)


class WaygateAgentDesiredStatePeer(BaseModel):
    public_key: str
    preshared_key: str | None = None
    allowed_ips: list[str]
    enabled: bool = True
    # Present only for a policy peer, and only for an agent that announced support.
    allowed_destinations: DestinationPolicy | None = None


class WaygateAgentDesiredState(BaseModel):
    """에이전트가 폴링하는 desired-state 응답."""

    listen_port: int
    tunnel_cidr: str
    peers: list[WaygateAgentDesiredStatePeer] = []
    # Phase 2: 연결된 테넌트 네트워크 CIDR 목록. 에이전트가 각 CIDR 로 향하는 tunnel_cidr
    # 트래픽을 해당 NIC 로 SNAT(MASQUERADE)한다.
    nat_networks: list[str] = []
    next_token: str | None = None
