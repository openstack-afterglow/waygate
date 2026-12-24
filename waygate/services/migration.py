"""Waygate 백업/마이그레이션 (Phase 3) — 클라이언트 export/import.

목적: Waygate 서버 설정(클라이언트 인증정보 + 라우팅 + 네트워크 연결)을 번들로 내보내고, 다른
(이미 프로비저닝된) Waygate 서버로 이전한다. 서버 private key 는 애초에 백엔드에 저장하지 않으므로
번들에서 제외되고, 대상 서버는 자체 키로 동작한다(엔드포인트/서버 pubkey 가 바뀌므로 클라이언트는
`.conf` 를 다시 내려받는다).

**클라이언트 private key / PSK 처리**: DB 에는 마스터키(k3s_kubeconfig_encryption_key) 도메인 분리로
암호화 저장돼 있다. export 는 이를 복호화한 뒤 **사용자 패스프레이즈**로 다시 래핑(scrypt→AES-256-GCM)해
번들에 담는다. 이렇게 하면 마스터키가 다른 배포로도 이전 가능하고, 클라이언트 키와 선택적 PSK 가
보존된다. import 는 패스프레이즈로 언래핑 후 대상 배포의 마스터키로 재암호화한다.
패스프레이즈가 틀리면 GCM 인증 실패로 fail-closed. 기존 PSK 없는 번들은 PSK 없이 이전된다.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from waygate.services import k3s_crypto, waygate_db, waygate_ipam, waygate_keys

_logger = logging.getLogger(__name__)

_WRAP_PREFIX = "wgm1:"
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_LEN = 16
_NONCE_LEN = 12
_KEY_LEN = 32
BUNDLE_VERSION = 1
POLICY_BUNDLE_VERSION = 2


class WaygateMigrationError(Exception):
    """export/import 실패 — status_code + 안전한 공개 detail (라우터가 HTTP 로 매핑)."""

    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail)


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=_KEY_LEN, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(passphrase.encode("utf-8"))


def wrap_with_passphrase(plaintext: str, passphrase: str) -> str:
    """plaintext 를 패스프레이즈로 래핑: prefix + base64(salt||nonce||ciphertext)."""
    salt = os.urandom(_SALT_LEN)
    nonce = os.urandom(_NONCE_LEN)
    key = _derive_key(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return _WRAP_PREFIX + base64.b64encode(salt + nonce + ct).decode()


def unwrap_with_passphrase(blob: str, passphrase: str) -> str:
    """패스프레이즈로 언래핑. 형식 오류/패스프레이즈 불일치 시 WaygateMigrationError(400)."""
    if not blob.startswith(_WRAP_PREFIX):
        raise WaygateMigrationError(422, "래핑 형식이 유효하지 않습니다")
    try:
        raw = base64.b64decode(blob[len(_WRAP_PREFIX) :])
        salt, nonce, ct = raw[:_SALT_LEN], raw[_SALT_LEN : _SALT_LEN + _NONCE_LEN], raw[_SALT_LEN + _NONCE_LEN :]
        key = _derive_key(passphrase, salt)
        return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")
    except WaygateMigrationError:
        raise
    except Exception as e:
        # GCM 인증 실패(패스프레이즈 오류) 포함 — 원인 상세는 노출하지 않는다
        raise WaygateMigrationError(400, "패스프레이즈가 올바르지 않거나 번들이 손상되었습니다") from e


# ---------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------


async def export_bundle(project_id: str, server: dict, passphrase: str, *, caller_user_id: str) -> dict:
    """Export caller-owned and unassigned administrative profiles; never another member's private keys."""
    server_id = server["id"]
    clients = await waygate_db.list_clients(server_id, project_id)
    attachments = await waygate_db.list_attachments(server_id, project_id)

    client_entries = []
    excluded_client_ids = []
    for c in clients:
        # Credential administration does not override a known user's private ownership.
        if c.get("owner_user_id") and c["owner_user_id"] != caller_user_id:
            excluded_client_ids.append(c["id"])
            continue
        try:
            plain_priv = k3s_crypto.decrypt_wg_client_key(c["private_key_encrypted"])
            plain_psk = (
                k3s_crypto.decrypt_wg_client_key(c["preshared_key_encrypted"])
                if c.get("preshared_key_encrypted")
                else None
            )
        except Exception:
            _logger.error("export: 클라이언트 키 복호화 실패 (client=%s) — 건너뜀", c["id"])
            continue
        entry = {
            "name": c["name"],
            "tunnel_ip": c["tunnel_ip"],
            "allowed_ips": c.get("allowed_ips") or [],
            "allowed_destinations": c.get("allowed_destinations"),
            "dns": c.get("dns"),
            "mtu": c.get("mtu"),
            "persistent_keepalive": c.get("persistent_keepalive", 25),
            "enabled": c.get("enabled", True),
            "public_key": c["public_key"],
            "private_key_wrapped": wrap_with_passphrase(plain_priv, passphrase),
        }
        if plain_psk is not None:
            entry["preshared_key_wrapped"] = wrap_with_passphrase(plain_psk, passphrase)
        client_entries.append(entry)

    return {
        # Old importers reject v2 rather than silently ignoring restrictions.
        "version": (
            POLICY_BUNDLE_VERSION if any(c["allowed_destinations"] is not None for c in client_entries)
            else BUNDLE_VERSION
        ),
        "export_scope": "caller_owned_and_unassigned_profiles",
        "excluded_assigned_client_count": len(excluded_client_ids),
        "excluded_assigned_client_ids": excluded_client_ids,
        "server": {
            "name": server.get("name"),
            "listen_port": server.get("listen_port"),
            "tunnel_cidr": server.get("tunnel_cidr"),
            "dns": server.get("dns"),
        },
        "clients": client_entries,
        "network_attachments": [
            {
                "network_id": a["network_id"],
                "subnet_id": a.get("subnet_id"),
                "cidr": a.get("cidr"),
                "allowed_ips": a.get("allowed_ips") or [],
                "nat_mode": a.get("nat_mode", "snat"),
            }
            for a in attachments
        ],
    }


# ---------------------------------------------------------------------------
# import
# ---------------------------------------------------------------------------


async def import_bundle(project_id: str, target_server: dict, bundle: dict, passphrase: str) -> dict:
    """번들의 클라이언트를 대상 서버로 재생성한다(키 보존). 네트워크 재연결은 후속(수동)로 안내.

    반환: {"imported": n, "skipped": [{"name","reason"}]}
    각 클라이언트 이름/allowed_ips/dns/mtu/persistent_keepalive 는 기존 request schema 로 재검증한다.
    Source owner metadata is ignored; imported clients remain unassigned in the target project.
    """
    from waygate.models.schemas import WaygateClientCreateRequest, validate_destination_tunnel
    from waygate.services.store import DestinationPolicyUnsupportedError

    server_id = target_server["id"]
    if not isinstance(bundle, dict) or bundle.get("version") not in (BUNDLE_VERSION, POLICY_BUNDLE_VERSION):
        raise WaygateMigrationError(422, "지원하지 않는 번들 버전입니다")
    entries = bundle.get("clients")
    if not isinstance(entries, list):
        raise WaygateMigrationError(422, "번들에 clients 목록이 없습니다")

    tunnel_cidr = target_server["tunnel_cidr"]
    imported = 0
    skipped: list[dict] = []

    for index, entry in enumerate(entries):
        name = entry.get("name") if isinstance(entry, dict) else None
        try:
            if not isinstance(entry, dict):
                raise WaygateMigrationError(422, "invalid_client_entry")
            if bundle["version"] == POLICY_BUNDLE_VERSION and "allowed_destinations" not in entry:
                raise WaygateMigrationError(422, "destination_policy_missing")
            # 입력 재검증 — 악의적 번들의 name/CIDR/dns/터널 설정이 실행 컨텍스트로 흐르지 않도록.
            validated = WaygateClientCreateRequest(
                name=name or "",
                allowed_ips=entry.get("allowed_ips") or None,
                allowed_destinations=entry.get("allowed_destinations"),
                dns=entry.get("dns"),
                mtu=entry.get("mtu"),
                persistent_keepalive=entry.get("persistent_keepalive", 25),
            )
            if validated.allowed_destinations is not None:
                if bundle["version"] != POLICY_BUNDLE_VERSION:
                    raise WaygateMigrationError(422, "destination_policy_requires_bundle_v2")
                if target_server.get("supports_destination_policy") is not True:
                    raise WaygateMigrationError(409, "destination_policy_unsupported")
                validate_destination_tunnel(validated.allowed_destinations, tunnel_cidr)
            if not isinstance(entry.get("enabled", True), bool):
                raise WaygateMigrationError(422, "클라이언트 enabled 값이 유효하지 않습니다")
            wrapped = entry.get("private_key_wrapped")
            if not wrapped:
                raise WaygateMigrationError(422, "클라이언트에 private_key_wrapped 가 없습니다")
            plain_priv = unwrap_with_passphrase(wrapped, passphrase)
            # 무결성: 언래핑한 private key 로부터 public key 재유도해 번들 값과 대조.
            derived_pub = waygate_keys.public_key_from_private(plain_priv)
            if entry.get("public_key") and entry["public_key"] != derived_pub:
                raise WaygateMigrationError(400, "클라이언트 키 무결성 검증 실패")

            encrypted_psk = None
            if "preshared_key_wrapped" in entry:
                if not isinstance(entry["preshared_key_wrapped"], str):
                    raise WaygateMigrationError(422, "클라이언트 PSK 래핑 형식이 유효하지 않습니다")
                plain_psk = unwrap_with_passphrase(entry["preshared_key_wrapped"], passphrase)
                try:
                    decoded_psk = base64.b64decode(plain_psk, validate=True)
                    if len(decoded_psk) != 32 or base64.b64encode(decoded_psk).decode() != plain_psk:
                        raise ValueError("invalid PSK encoding")
                except (ValueError, binascii.Error) as e:
                    raise WaygateMigrationError(422, "클라이언트 PSK 형식이 유효하지 않습니다") from e
                encrypted_psk = k3s_crypto.encrypt_wg_client_key(plain_psk)

            existing = await waygate_db.list_clients(server_id, project_id)
            used = [c["tunnel_ip"] for c in existing]
            tunnel_ip = waygate_ipam.allocate_next_ip(tunnel_cidr, used)

            import uuid

            await waygate_db.create_client_record(
                server_id,
                project_id,
                str(uuid.uuid4()),
                {
                    "name": validated.name,
                    # Bundle ownership is not authority in the target project.
                    "owner_user_id": None,
                    "enabled": entry.get("enabled", True),
                    "public_key": derived_pub,
                    "private_key_encrypted": k3s_crypto.encrypt_wg_client_key(plain_priv),
                    "preshared_key_encrypted": encrypted_psk,
                    "tunnel_ip": tunnel_ip,
                    "allowed_ips": validated.allowed_ips or [],
                    "allowed_destinations": validated.model_dump()["allowed_destinations"],
                    "dns": validated.dns,
                    "mtu": validated.mtu,
                    "inherit_dns": False,
                    "inherit_persistent_keepalive": False,
                    "persistent_keepalive": validated.persistent_keepalive,
                },
            )
            imported += 1
        except DestinationPolicyUnsupportedError:
            skipped.append({"name": name, "reason": "destination_policy_unsupported"})
        except WaygateMigrationError as e:
            skipped.append({"name": name, "reason": e.detail})
        except Exception as e:
            # 번들의 값과 예외 메시지에는 비밀이나 로그 주입 문자열이 포함될 수 있다.
            _logger.warning("import: 클라이언트 재생성 실패 (index=%s, type=%s)", index, type(e).__name__)
            skipped.append({"name": name, "reason": "생성 실패(이름/IP 충돌 또는 검증 오류)"})

    return {"imported": imported, "skipped": skipped}


def parse_bundle(raw: str | dict) -> dict:
    """문자열이면 JSON 파싱, dict 면 그대로. 파싱 실패 시 422."""
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw)
    except Exception as e:
        raise WaygateMigrationError(422, "번들 JSON 파싱에 실패했습니다") from e
