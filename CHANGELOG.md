# Changelog

## 0.3.11 — security dependency updates (2026-12-30 UTC)

### 한국어

- 보안: Dependabot 경고에 따라 lock 파일의 urllib3 2.8.0, certifi 2026.10.18, msgpack 1.2.3, setuptools 84.1.0 (`uv.lock`, `sdk/uv.lock`)를 패치 버전으로 올렸습니다. 코드·설정·스키마 변경은 없습니다.

### English

- Security: locked urllib3 2.8.0, certifi 2026.10.18, msgpack 1.2.3, setuptools 84.1.0 (`uv.lock`, `sdk/uv.lock`) raised to patched releases for Dependabot alerts. No code, configuration or schema change.

## 0.3.10 — per-client destination policy (2026-12-25 UTC)

### 한국어
- **추가(client별 목적지 정책):** client `POST`/`PATCH`와 응답에 `allowed_destinations`를 추가했다. `null`(기본)은 기존 동작이고, 목록이면 gateway VM의 iptables가 그 client를 해당 IPv4 CIDR/protocol/port로만 전달한다. 빈 목록은 모두 차단한다. 다른 client와 gateway 자체로 가는 traffic도 차단한다. 열린 연결도 매 packet 검사하므로 제거된 목적지는 즉시 끊긴다. 정책 client의 `.conf` `AllowedIPs`는 목적지 CIDR과 gateway tunnel `/32`뿐이다.
- **추가:** server 응답의 `supports_destination_policy`(`true`/`false`/`null`). 실행 중인 agent가 지원을 알린 뒤에만 `true`이며, 아니면 목록 저장을 409 `destination_policy_unsupported`로 거부한다. 구버전 agent에는 정책 peer를 보내지 않는다.
- **변경:** 정책 client가 있는 export bundle은 `version: 2`다. 구버전은 이를 422로 거부한다. 정책 client가 없으면 계속 version 1이다.
- **수정(Kolla):** `reconfigure`도 `deploy`/`upgrade`처럼 container 시작 전에 migration bootstrap을 실행한다.
- **이행:** 추가 migration `009_destination_policy`가 필요하다. 기존 gateway VM의 agent는 자동 갱신되지 않으므로 이 기능을 쓰려면 gateway를 재생성해야 한다. 구버전 API는 migration된 DB에서 동작하지만 정책 client를 비활성으로 보고, 활성화 요청은 DB 제약으로 실패(500)한다.

### English
- **Added (per-client destination policy):** client `POST`/`PATCH` and responses carry `allowed_destinations`. `null` (default) keeps the current behaviour. With a list, iptables on the gateway VM forwards that client only to those IPv4 CIDR/protocol/port entries; an empty list blocks everything. Traffic to other clients and to the gateway itself is blocked too. Every packet of open connections is checked, so a removed destination stops at once. The `.conf` `AllowedIPs` of a policy client is exactly the destination CIDRs plus the gateway tunnel `/32`.
- **Added:** `supports_destination_policy` (`true`/`false`/`null`) in server responses. It is `true` only after the running agent announced support; otherwise a list is refused with 409 `destination_policy_unsupported`. Older agents never receive a policy peer.
- **Changed:** an export bundle that contains a policy client has `version: 2`, which older releases refuse with 422. Bundles without one stay at version 1.
- **Fixed (Kolla):** `reconfigure` now runs the migration bootstrap before starting containers, like `deploy` and `upgrade`.
- **Migration:** additive `009_destination_policy` is required. Agents on existing gateway VMs are not updated automatically; recreate the gateway to use the feature. Older API versions work with the migrated database, but see policy clients as disabled, and an attempt to enable one fails with 500 on a database constraint.

## 0.3.9 — released and deployed 2026-11-13 UTC

### 한국어
- **버전/일자:** 0.3.9; numeric tag, GHCR API/worker images, and GitHub Release wheel published; DMSLAB rollout completed 2026-11-13 UTC.
- Nova 생성 실패 후 기록된 VM과 생성 intent, project, 포트 ID·network가 정확히 일치하면, VM에 연결되지 않은 포트도 삭제 복구에 허용한다. 이후 기존 `force=True` VM 삭제와 durable job 재시도를 사용한다. 소유권 증거가 다르거나 생성 intent가 없으면 계속 거부한다.
- **배포:** API index `sha256:73a39dc3dc0be51f806204dca99e14b5b28df4e5674e0404f211c6d5541aca83`, worker index `sha256:40a465ba68bd9976f20779f69adc2959904b039b9629d556af2bfcac8fde1aad`; migration 변경 없음.

### English

- **Version/date:** 0.3.9; numeric tag, GHCR API/worker images and GitHub Release wheel published; DMSLAB rollout completed 2026-11-13 UTC.
- Permit deletion recovery for a detached provider port only when the recorded VM and create intent, project, port ID, and network match. Reuse Nova `force=True` deletion and durable job retries; reject missing intent or mismatched ownership.
- **Deployment:** pinned OCI indexes recorded above; no migration or dependency changes.


## 0.3.8 — published and deployed 2026-11-09 UTC

### 한국어
- **버전/일자:** 0.3.8; tag `v0.3.8`과 GHCR API/worker images 발행, DMSLAB 운영 배포 2026-11-09 UTC. GitHub Release wheel asset은 업로드하지 않았다.
- **변경/수정:** prebuilt 모드도 cloud-init에서 현재 agent script/unit을 설치하고 legacy timer와 기존 service를 중지한다. 둘 중 하나를 멈추지 못하면 cloud-init이 fail-closed로 중단해 registration이나 새 agent 시작을 하지 않는다. 오래된 image의 oneshot agent가 register 후 멈추는 문제를 막으며 package 설치는 계속 생략한다.
- **추가:** `GET /v1/servers/{server_id}/diagnostics`(`waygate:server:get`)가 Waygate 수신 시각 기반 last register/desired-state/status, 기대 client/attachment 수, verdict(`ok`/`never_connected`/`not_polling`/`not_reporting`/`peer_mismatch`/`peer_unknown`)와 hint code를 반환한다. `wg_interface_up=false`이면 이전 peer count를 재사용하지 않고 `peer_unknown`과 `peer_observation_unavailable`을 반환한다. Telemetry는 Valkey에 14일 TTL로 비차단 best-effort 기록한다.
- **추가(sizing):** `POST /v1/servers`가 선택 `expected_clients`(1–1000 정수)를 받는다. 50 이하는 `waygate.flavor`(small), 초과는 새 선택 resource policy `waygate.flavor_large`(large; admin resource-policy API로 설정)를 사용하며, large policy가 없으면 `waygate.flavor`로 fallback한다. Server 응답에 `expected_clients`와 실제 적용 `flavor_tier`(`small`/`large`/null)가 추가된다.
- **변경(attachment route):** network attach는 물리 interface만 의미한다. Client `.conf`의 `AllowedIPs`는 attachment subnet CIDR 대신 attachment별 `allowed_ips`(기본 `[]`, canonical CIDR 최대64, `/0`·tunnel subnet overlap 금지) 합집합이다. `POST .../networks`가 `allowed_ips`를 받고, 새 `PATCH /v1/servers/{server_id}/networks/{attachment_id}`(`waygate:network:update`, member/manager/admin)가 ACTIVE attachment의 route를 교체한다. Attach/detach cancellation은 provider 작업과 durable outcome까지 기다린다. Neutron create 응답이 사라지면 project/network/subnet/name이 일치하는 단일 unbound port만 복구하며, 확인되지 않은 intent는 `ERROR`로 남기고 중복 attach를 막는다. NAT/interface와 desired-state `nat_networks`는 계속 attachment CIDR을 쓴다.
- **수정:** project 소유가 아니어도 Neutron이 `shared` 또는 `router:external`로 표시한 provider network는 attach할 수 있다(관리 project 소유 provider network가 404였던 문제). 그 외 foreign tenant network는 계속 동일 404다.
- **폐기/제거/이행:** 추가 migration `008_gateway_sizing_and_attachment_routes`(nullable `expected_clients`/`flavor_tier`, `allowed_ips` JSON)를 새 API/worker 전에 적용해야 하며, 기존 attachment를 `[cidr]`로 backfill해 기존 client routing을 유지한다. 전체 action을 고정한 operator policy는 `waygate:network:update`를 추가해야 한다. Dependency 변경 없음. 이미 생성된 VM은 수정되지 않으므로 재생성이 필요하다.

### English
- **Version/date:** 0.3.8; tag `v0.3.8` and GHCR API/worker images published; DMSLAB deployment completed 2026-11-09 UTC. No GitHub Release wheel asset was uploaded.
- **Changes/fixes:** Prebuilt cloud-init writes the current agent script/units and stops the legacy timer and prior service. If either cannot stop, cloud-init fails closed before registration or new agent activation. This prevents stale oneshot agents from remaining the active process; package installation remains skipped.
- **Added:** `GET /v1/servers/{server_id}/diagnostics` (`waygate:server:get`) returns server-observed register/desired-state/status times, expected clients/attachments, verdict and stable hints. A failed `wg show` returns `peer_unknown` with `peer_observation_unavailable`; cached peer counts never make a failed read appear healthy. Telemetry is a non-blocking best-effort Valkey hash with a 14-day TTL.
- **Added (sizing):** `POST /v1/servers` accepts optional `expected_clients` (integer 1–1000). <=50 uses `waygate.flavor` (small); more uses the new optional resource policy `waygate.flavor_large` (large; set through the admin resource-policy API), falling back to `waygate.flavor` when unset. Server responses add `expected_clients` and the applied `flavor_tier` (`small`/`large`/null).
- **Changed (attachment routes):** Attaching a network only adds the physical interface. Client `.conf` `AllowedIPs` uses the union of per-attachment `allowed_ips` (default `[]`, canonical CIDRs, max64, no `/0` or tunnel-subnet overlap) instead of the attachment subnet CIDR. `POST .../networks` accepts `allowed_ips`; new `PATCH /v1/servers/{server_id}/networks/{attachment_id}` (`waygate:network:update`, member/manager/admin) replaces an ACTIVE attachment's routes. Attach/detach cancellation drains provider work and durable state. Lost Neutron create responses recover only one exact project/network/subnet/name-matched unbound port; unresolved intents remain `ERROR` and block duplicate attaches. NAT/interface wiring and desired-state `nat_networks` still use the attachment CIDR.
- **Fixed:** Provider networks Neutron marks `shared` or `router:external` are attachable even when owned by another (admin) project; other foreign tenant networks remain an indistinguishable 404.
- **Deprecated/removed/upgrade:** Apply additive migration `008_gateway_sizing_and_attachment_routes` (nullable `expected_clients`/`flavor_tier`, `allowed_ips` JSON) before new API/worker processes; it backfills existing attachments to `[cidr]`, preserving current client routing. Operator policies pinning every action should add `waygate:network:update`. No dependency change. Existing VMs are not modified and must be recreated.

## 0.3.7 — candidate prepared 2026-11-04 UTC (not published/deployed)

### 한국어
- **버전/일자:** 0.3.7; 준비 2026-11-04 UTC. 발행/운영 배포 일시: 아직 없음.
- **변경/수정:** Keystone password Trust token의 24시간 만료와 독립적인 2시간 operation/Trust 기한을 분리하여 정상 member 실행의 잘못된403을 수정한다. 원본 token을 교환하지 않고 native v3 auth endpoint discovery를 거쳐 Trust를 생성하며, 현재 delegated role의 정확한 ID/name closure와 core ceiling을 cached token에도 매 send 전 적용한다. Versioned/unversioned auth URL, 원본 credential, 철회·만료 및 실제 Uvicorn/worker/installed SDK loopback 회귀를 포함한다.
- **폐기/제거:** 없음. Schema, dependency, native policy/IAM, VM agent 및 gateway image 변경 없음.

### English
- **Version/date:** 0.3.7; prepared 2026-11-04 UTC. Publication/deployment dates: None yet.
- **Changes/fixes:** Separate native password Trust token expiration from the independent two-hour operation/Trust deadline, fixing erroneous403 for valid member execution with24-hour Keystone tokens. Preserve the exact original credential through native v3 authentication-endpoint discovery. Bound exact token role IDs/names by the delegated role's current inference closure and core ceiling, including cached tokens before every send. Add versioned/unversioned installed-SDK regressions and actual Uvicorn/worker loopback smoke.
- **Deprecated/removed:** None. No schema, dependency, native policy/IAM, VM-agent or gateway-image change.

## 0.3.6 — candidate prepared 2026-11-04 UTC (not published/deployed)

### 한국어
- **버전/일자:** 0.3.6, 준비 2026-11-04 UTC. 발행/운영 배포 일시: 아직 없음.
- **변경/수정:** 전용 Waygate 역할 없이 현재 project member/manager/admin의 소유 자원 관리와 reader의 비밀 없는 조회를 허용한다. 원본 credential 교환 없는 인증, native effective role-ID DAG, 제한 credential 교집합, per-action oslo.policy 및 `/v1/policy/capabilities`를 제공한다. Provider Trust는 실제 보유한 core role을 member→manager→admin 순으로 선택하므로 manager 단독도 실제 provider 작업이 가능하다. 개인 VPN key/owner, global system admin, agent bearer와 SQL lease/replay 경계 및0.3.5 Sentinel 수정을 유지한다.
- **폐기/제거:** 전용 `waygate_*`/`waygate-*` role 필수 조건과 project admin/manager 일괄 거절 제거. 기존 Keystone role/assignment는 삭제하지 않으며 native core implication을 존중한다. 그 외 없음.
- **이행:** 운영에 이미 적용된007을 원문/checksum 그대로 포함한다. 001–006만 있는 환경에는007 선적용이 필요하고 기존007 ledger는 변경하지 않는다. 전용 executor는 활성화하지 않으며 caller_trust 외 저장 row는 fail-closed다. DB/config/image 백업 및 old worker drain/정지 후 새 cohort를 시작한다. SDK0.2.0은 별도다.

### English
- **Version/date:** 0.3.6, prepared 2026-11-04 UTC. Publication/deployment dates: None yet.
- **Changes/fixes:** Admit current project member/manager/admin management and reader nonsecret inventory without service roles. Preserve original restricted credentials and native effective role-ID implications; add per-action oslo.policy and authenticated capability discovery. Delegate only an actually held core role, preferring member→manager→admin, so manager alone can perform provider lifecycle. Retain private profiles, independent global/agent authority, SQL lease/replay boundaries and0.3.5 Sentinel fixes.
- **Deprecated/removed:** Dedicated Waygate-role prerequisites and blanket project admin/manager rejection. Existing Keystone assignments are not deleted; native implications remain authoritative. Other: None.
- **Upgrade:** Include the exact already-deployed007 migration/checksum; apply it before new processes only on older001–006 schemas. Never erase/rewrite the existing ledger. Dedicated executor is not enabled; unsupported stored modes fail closed. Back up config/DB/images, drain/stop old workers and do not let old member-only workers consume new manager/admin grants. SDK remains0.2.0.

## 0.3.5 — 2026-10-14 (scoped status-fix artifact)

- Acknowledge status204 only after successful TTL300 storage; safe503 on read-only/connection/timeout/backend failure. Fixed-category logs omit raw exception/traceback, DSN, credentials, bearer and payload; DB token authority remains unchanged.
- Add native async Sentinel primary resolution and Kolla complete Valkey inventory/monitor configuration, preserving existing URL credentials/DB6; no direct-host fallback, cache retry, schema/dependency/IAM/LB/gateway change. Close both primary and Sentinel pools under redis5.
- Add HTTP failure/auth regressions, hermetic RESP primary/outage/rediscovery checks, actual TOML/environment precedence isolation, complete rendered Kolla inventory and empty-enabled failure tests. Canonical dual-architecture image HTTP verification uses disposable MariaDB/Valkey, not production outages.
- Release artifact `0.3.5-statusfix.20261014` is deliberately unique/prerelease to avoid overwriting existing stable artifacts or metadata-action's `latest`. Runtime/wheel0.3.5 and SDK0.2.0 are explicit independent version identities. Prior0.3.4 rollout/defect receipts below are historical; deployment evidence is separate.

## 0.3.4 — 2026-10-14 (CI/tag images published; production rolled out)

- **Residual production defect (pre-existing since 0.3.3):** every Waygate replica's plain `REDIS_URL` targets dms-controller1 Valkey, a **read-only replica**; Sentinel's master is on dms-controller3. `agent_auth.store_status_result` logs handled WARNING `ReadOnlyError`; status POST still returns **204**, but **agent status is not cached**. Code/config are unchanged since 0.3.3. Sentinel-aware or master-routed Redis wiring requires a separate change; healthy replicas and `/v1/health` do not establish cache readiness.
- Integrate upstream 0.3.3 direct-user system-admin/explicit-owner repair with published 0.3.2 native grades/member-only requester Trusts and renewable lifecycle ownership WIP. Keep project DAG safety first, enabled native-member owner requirement, independently verified direct system-admin platform-role exception, assign-once storage and no foreign-profile/admin download bypass. WireGuard server private keys remain VM-only.
- Renew exact provision/delete SQL claims every 30 seconds independently of provider latency, retaining the 900-second stale threshold and per-server `SKIP LOCKED` authority. Fence every subsequent native send and lifecycle transition by fresh job/attempt/project/server; do not revive replaced/stale claims or add a global leader.
- Drain current-job, SDK and connection-factory work before close, release or Trust retirement; SIGTERM/SIGINT stops new polling. Persist protocol admission before initial I/O, intent before create POST and identities immediately on return; exact owned observation recovers or remains unresolved, never retries a committed create intent. Disable operation-bound native POST replay without bypassing current caller/project/Trust authority. Preserve resources after ambiguous accepted create rather than destructive provisioning rollback.
- Prepare coherent service distribution/runtime/root lock/packaged Kolla registry default **0.3.4** from observed upstream dev **0.3.3**. Independent SDK remains **0.2.0**; source-build immutable pin `1c59b5e86d3c3c1b9d3397b38301ee9bc401cf03` is unchanged and must be explicitly overridden for a reviewed release in source mode. Production uses image mode, so this retained pin does not select its runtime. Native `uv lock` used CPython 3.13.12, resolved 84 packages and reported only `Updated waygate v0.3.3 -> v0.3.4`.
- No new migration beyond immutable 001–006. The 2026-10-14 read-only production baseline confirmed all six applied with matching paths/checksums and no pending, unknown or drifted entries; this release needs no new production migration. Back up/audit ledger and grant/intent state; apply missing migrations before new processes only when upgrading an older schema (`deploy` bootstrap or `upgrade`, not `reconfigure`). Quiesce lifecycle admission, reconcile legacy partial/error rows, drain queued/running work and stop every old worker before image/config recreation; never overlap old nonrenewing and new renewing workers or roll back into new in-flight intent-bearing rows. `tasks/start.yml` has no `stop_timeout`: Docker's default Linux grace is 10 seconds unless independently configured, versus 600-second ACTIVE and 120-second delete waits plus SDK/factory time. Explicitly stop drained workers with qualified full-job grace before recreation. Keep member-only Trust, live role/edge assignments, Cinder quota, VM-reachable callbacks and separately approved guest-agent migration prerequisites explicit.
- **Local qualification (2026-10-14):** frozen Python 3.12 service/dev sync; `uv run pytest tests -q -n 4 --dist worksteal` **729 passed / 3 skipped**; independent SDK **44 passed**; root/SDK Ruff passed. With `WAYGATE_DELEGATION_MARIADB_URL` targeting privileged disposable MariaDB 11.4, `tests/test_execution_delegation.py` **61 passed**. Canonical API/worker images built for linux/arm64 and linux/amd64; the native container smoke **2 passed**, executing as aarch64/x86_64 with MariaDB 11.4.13 and preserving 001–004 ledger/records/ciphertext through packaged 005–006, NULL owners/reopen/assign-once and native installed-SDK HTTP authorization/ownership/export/callback boundaries. These remain local/disposable results, distinct from the CI/publication and production receipts below. [Current release notes](RELEASE_NOTES.md#local-qualification--2026-10-14) retain exact commands and qualification limits; earlier repair and WIP receipts remain historical.
- **Publication:** exact-SHA CI succeeded for `1c752692f053b78df963805583c930a7a801241b`; tag `0.3.4` Docker workflow succeeded. Published linux/amd64 images (OCI revision `1c752692`): API `sha256:58bd04bded3eededb069ce0bf99595afc71a836bc315d845815394eb2c268e95`; worker `sha256:72dc742b0058bb056ef60990fc70faa8ebc5718dcb8934fed391565b0de3cb08`.
- **Production rollout (DMS Lab, 2026-10-14):** terminal gate **20 completed / 1 failed** jobs; all **6 writers exited 0**. Cold MariaDB restore matched **7 tables / 54 rows** exactly. **No migration (ledger 6/6)**; **genconfig unchanged**. All six replicas on the pinned digests/revision were healthy with **0 restarts**; `/v1/health` returned **200 on all three listeners and public**. Operator package promoted to **0.3.4**, installed Kolla role **22 files** byte-identical to the tag; canonical Kolla actions used `--skip-tags haproxy`. See the [production receipt](RELEASE_NOTES.md#production-rollout-receipt--2026-10-14) and residual cache defect above.

## 0.3.3 — published 2026-10-09 (service 0.3.3 / SDK 0.2.0)

**Publication receipt:** Immutable [release `v0.3.3`](https://github.com/openstack-afterglow/waygate/releases/tag/v0.3.3) identifies commit `fd2d1b3693b61c1d32cbdc1029662d342835b6a8`, three assets, root 686 passed / 3 skipped, SDK 44 passed, and successful tag image workflow [37903406379](https://github.com/openstack-afterglow/waygate/actions/runs/37903406379). This corrects stale candidate wording in the source preparation. No image digest or wheel checksum is inferred, and publication is not production or merged-0.3.4 acceptance. The following repair details/local results remain historical.

- Use exact direct user system-all assignment lookup for the uniquely resolved global Keystone admin role; omit `effective`, retain exact identity/role/scope filtering and fail-closed errors. Effective project assignments and the role DAG are unchanged. Group-only and implied system grants are not expanded by this verification.
- Permit explicit profile ownership by an enabled current project member with platform roles only when independently verified direct system admin. Membership and role-graph safety ceilings still run first; no automatic ownership, transfer, foreign-profile download or platform-role delegation is added.
- Historical local Python 3.13.12 gates: focused native/owner selectors 266 passed / 2 opt-in MariaDB skips; full four-worker service suite 686 passed / 3 skips; unchanged SDK 44 passed; root/SDK Ruff passed. SDK emits the existing openstacksdk service_type deprecation warning. The separate subsequent publication receipt is above; runtime replacement and production acceptance remain separate gates.
- Separate reported prior runtime hotpatch/one approved owner PATCH HTTP 200 from immutable published `v0.3.2` (`7da6a270`). That release's images/wheel predate this fix and are not overwritten; the narrow live evidence is recorded in release/deployment architecture, not promoted to full rollout or data-plane proof.


## 0.3.2 — 2026-10-08 (service 0.3.2 / SDK 0.2.0; not deployed)

- Root service distribution/runtime, root `uv.lock` and packaged Kolla `waygate_image_tag` move together to `0.3.2`, the next patch after published `v0.3.1`; the independent SDK stays `0.2.0` (its existing `**attrs` forwarding carries `owner_user_id`, and its public API is unchanged). The root `dev` extra adds `aiosqlite>=0.20.0` (lock `0.22.1`) for the persistent SQLite synthetic-auth smoke only; service/runtime image dependencies are unchanged. Kolla `waygate_source_version` remains the stale immutable pin `1c59b5e…`; source-mode operators must select the reviewed release commit.
- **Operator cutover prerequisites:** back up the Waygate database and keep the 0.3.1 image/config references; apply additive migrations 005 and 006 through Kolla `deploy --tags waygate` bootstrap (or `upgrade`) or `waygate-migrate --apply` before the new API/worker start, because `reconfigure` does not migrate. The global Keystone `waygate_*` grade roles, `waygate-*` action leaves and their implication edges must exist (Afterglow's system-admin role preset apply seeds them) and users need effective grade assignments before cutover; otherwise every tenant route fails closed with 403. Drain the job queue first: jobs queued under 0.3.1 have no execution grant and fail terminally. The Waygate service user keeps `admin` on its own `waygate-service` project (directory reads and `ADMIN_OR_TRUSTOR` Trust deletion) and needs no tenant role.

**Tagged publication (2026-10-08):** Immutable [`v0.3.2`](https://github.com/openstack-afterglow/waygate/releases/tag/v0.3.2) targets `7da6a2701d439bee6766b575719638525562cd9c`. Dev image run [37725179893](https://github.com/openstack-afterglow/waygate/actions/runs/37725179893) and tag image run [37725387427](https://github.com/openstack-afterglow/waygate/actions/runs/37725387427) succeeded. The release wheel SHA-256 is `536d241ac9a8e0c6f33cf2bbf259db66db2ebbef0db4e2e9b8472064b9173b4e`. Published API/worker digests are `sha256:d4173c4e7c70695a31aa45f80ff7fb1d97593e4ab62f58716216ef4da16d993b` and `sha256:93853bac8ab2dba0e16ec1e8872f206f56f14e566d906337a4816b5068aa2efc`, revision `7da6a270`, with equal `latest` aliases. These registry images are amd64-only; both actual image probes reported x86_64, 0.3.2 and uid 1000. Earlier local dual-architecture HTTP/MariaDB proof is a separate receipt.

**Production hold recorded at publication:** DMS Lab then remained on 0.3.1 (`37a57fa0`). The user approved role-preset creation but reserved project/user grade assignments for separate review. Presets alone did not grant Waygate access, so 0.3.2 cutover was held. No operator package/pin update, drain, migration 005/006 or Kolla rollout was performed for that release. This historical receipt does not describe an inspected current deployment or absorb the later reported hotpatch/owner PATCH. Legacy client-owner assignment and Trust/cloud/Cinder qualification remain explicit cutover prerequisites.

### Isolated tenant execution credentials

- **BREAKING:** Tenant Nova/Neutron/Glance execution no longer authenticates the service password in the caller's project. Gateway create, delete and network attach/detach admit an operation Trust created by the caller's original project token: two-hour, impersonating, only the caller's current global `member` role, trustee resolved from the service identity's own project. Every SDK request rechecks the enabled actor/project, exact action capability, `member` and the live Trust; denial fails closed (API 403, terminal job) and authority outages return 503 or retry. The tenant-password connection factory and its `keystone` service alias are removed.
- Add additive checksum-ledger migration `006_execution_grants` (grant table plus unique `waygate_jobs.execution_grant_id`); run `uv run waygate-migrate --database-url "$WAYGATE_DATABASE_URL" --apply` before the updated API/worker. Jobs queued before the upgrade have no grant and fail authorization; drain or resubmit them. A newer authorized delete replaces a queued delete; completed, failed, abandoned and expired grants are deleted by the worker and a cleanup outage never repeats the cloud mutation.
- Zero-disk flavors boot volume-backed (image→volume, `max(10 GiB, image min_disk)`, delete-on-termination) and consume tenant Cinder quota; positive-disk flavors stay image-backed. No Nova policy relaxation or tenant `admin` is required. The service user needs no tenant role; existing DMSLAB `member`/`admin` grants are unused but are removed only in a separately approved cutover.
- Verification (2026-10-07, local, synthetic): real keystoneauth1/keystoneclient/openstacksdk over a loopback Keystone/Nova/Glance/Neutron, 12 delegation cases on SQLite and on MariaDB 11.4 built from migrations 001–006; 006 re-ran idempotently and enforced its unique/foreign-key constraints; `uv run pytest tests -n 4 --dist worksteal` 628 passed, 3 skipped; `ruff check .` passed. No live Keystone policy, Cinder quota, image build or deployment was exercised.

### Native service grades

- Enforce native Waygate action capabilities from the current Keystone global role catalog, implication DAG and effective assignments, with native member/reader baseline. Static parent labels cannot resurrect removed edges. Unknown/ambiguous/domain/unsafe graphs and provider failures fail closed; plain project roles and unverified admin/manager cannot substitute for service authority. Project isolation remains mandatory.
- Restrict config downloads to the assigned owner with connect-user on an enabled profile, with no admin bypass. The create response applies that same current connect-user, ownership and enabled gate to `tunnel_conf`, otherwise `null`; clients-editor alone cannot acquire VPN use authority. Owners are assign-once while unknown (transfer 409, clear 422), assignments require enabled effective native membership, and any enabled change requires clients-admin. Add nullable `owner_user_id`, no-store credential responses and additive checksum-ledger migration `005_client_owner`; unknown legacy and imported owners remain unassigned. Run `uv run waygate-migrate --database-url "$WAYGATE_DATABASE_URL" --apply` before updated API/worker startup. Authority-provider outages return 503 instead of 401.
- Separate client/gateway create/update from deletion/revocation/token rotation, routing and credential import/export. Export includes caller-owned and unassigned profiles only, skipping foreign-assigned private keys/PSKs before decryption; bundles expose the subset scope and excluded client count/IDs, not a complete project backup. Global resource policies retain strictly verified system-admin authority; machine callback authority is unchanged.
- Retain persistent SQLite/synthetic Keystone native HTTP regressions and add an opt-in real-image smoke using the installed Keystone directory client and public Waygate SDK over HTTP. On 2026-10-07, canonical API/worker images ran on arm64 and amd64 with MariaDB 11.4.12/Redis 7: 2 smoke cases passed, covering grades/owners, downgrade, export subset, machine callbacks/token handoff, worker SQL polling and exit-0 shutdown. Real additive 005 preserved 001–004 ledger/records/encrypted keys and bearer, left legacy owners NULL, and passed reconnect plus competing assign-once claims. The parent separately reported 313 selected regressions passed; no production migration/deployment or full release gate is claimed. Existing SDK `**attrs` forwards owner assignment without a new SDK API; exact reproduction and image IDs are in the native OpenSpec design.

## 0.3.1 — published 2026-10-05 (service 0.3.1 / SDK 0.2.0)

Published as annotated tag `v0.3.1` on `37a57fa0691a7aa28513c39d93752077699d7679` with a successful tag-triggered Docker Build & Push and a GitHub Release carrying `waygate-0.3.1-py3-none-any.whl` (SHA-256 `600542c3c6ead26d7a422dfb7e732eabb6c0e9e2b9cd86162ea324d55cde1d21`) and `waygate_sdk-0.2.0-py3-none-any.whl` (SHA-256 `16783c60b774fd853d327e736a82d89b9192ae00003a4d6cd2e08255f0e22332`). The preparation text below is retained as written before publication.

### Changed

- Metadata-only root service patch atop `a6e7dfd3f5f4745fcf6c9e059a0e4e9b66531e55`; no new features, dependency changes or SDK bump. All 0.3.0 functionality, framework/signal fixes, migration 004, source-build pin, old prebuilt references and operator prerequisites remain retained.
- Main `cf72df3` already integrates the same baseline tree. At preparation time, any future integrated 0.3.1 release commit, tag/image publication, manual wheel/GitHub Release and production rollout required owner authorization and remote `v0.3.1` was absent; it was later published as recorded above.

### Fixed

- Isolate the installed-agent test's one-cycle shutdown clock stub to the agent namespace. Mutating the shared `time.sleep` also interrupted Python's timed `wg show` subprocess wait, causing an intermittent missing status POST; HTTP, installed assets and all payload assertions remain unchanged. Runtime agent code is unchanged.

### Verification status

No new checks are claimed by this documentation preparation. The October 2 receipts below apply to historical service 0.3.0 / SDK 0.2.0 source, not fresh 0.3.1 verification. Current exact runtime/gate receipts are recorded separately by the parent after execution.

## Historical service 0.3.0 / SDK 0.2.0 candidate — 2026-10-02

### Changed

- Dependency-only framework remediation after candidate `29f28cdcb572660fc3f693457b007435c0da81ef`: service extra FastAPI `==0.136.3` and explicit Starlette `>=1.3.1`, with root uv lock FastAPI 0.136.3 / Starlette 1.3.1. Published metadata allows the pair; unrelated package versions and the separate SDK lock remain unchanged. No route registration, middleware, SDK public contract, auth, rate-limit budgets, logging source, Host-domain policy, schema or deployment structure is changed.
- Starlette 1.3.1 is outside the five inherited advisory affected ranges; [version boundaries and sources](openspec/changes/archive/2026-10-02-remediate-framework-advisories/design.md#known-advisory-version-boundaries) are recorded without claiming verified runtime fixes or closed alerts. FastAPI 0.137+ included-router changes and compatibility shims are not introduced.

### Fixed

- CLI worker SIGTERM/SIGINT now cancels and awaits the existing serve cleanup. Real Docker worker termination changed from the reproduced137 after30s to exit0 on arm64/amd64 in under1s. Durable job lease/retry policy is unchanged; cloud job draining is not promised.
- Remove obsolete tests copying the old FastAPI0.125.0 pin instead of re-pinning implementation strings. Preserve wheel install/uninstall and optional-service dependency isolation checks.

### Verification status

Historical October 2 framework and signal changes were exercised through canonical isolated API/worker images on aarch64/x86_64 with real MariaDB/Redis and an HTTP Keystone fixture. Real public SDK Connection, ownership/auth, JSON/+json/null/zero, malformed Host/path normalization, safe INFO/DEBUG logs, status budgets120/1200 and process SIGTERM exit0 passed. Missing/wrong Content-Type returns422; the then-current shared agent, immutable-v0.1.4 cloud-init template and Afterglow JSON transports provide/preserve application/json. The running production prebuilt agent was not inspected. Final serial and four-worker suites each passed471 with1 opt-in live skip, SDK44 and root/SDK Ruff passed; architecture guards passed. No genuine cloud lifecycle, provider, publication, production rollout or default-branch alert closure is claimed.

See [RELEASE_NOTES.md](RELEASE_NOTES.md) for current release changes, publication/production receipts, maintainer gates and immutable historical release records.
