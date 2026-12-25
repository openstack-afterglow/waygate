#!/usr/bin/env python3
"""Waygate agent: `register` bootstraps and `run` reconciles and reports.

A single long-lived process serializes 15-second desired-state reconciliation with
configurable 1–60-second status reports (one second by default). It reloads the
root-only config for every operation so reporting follows durable bearer rotation.
Failed WireGuard reads never replace the last report with an empty peer list: the
report then carries only `diagnostics` (wg_interface_up=false) so Waygate can still
explain the gateway. Diagnostics hold booleans and error categories, never bodies.
Stdlib-only and Python 3.10 compatible.
"""

import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

CONFIG_PATH = "/etc/waygate/agent.json"
IMAGE_INFO_PATH = "/etc/waygate/image-info.json"
WG_IFACE = "wg0"
WG_CONF = "/etc/wireguard/wg0.conf"
PRIVATE_KEY_PATH = "/etc/wireguard/privatekey"
PUBLIC_KEY_PATH = "/etc/wireguard/publickey"
NAT_CHAIN = "WAYGATE-NAT"
POLICY_CHAIN = "WAYGATE-POLICY"
LOCAL_POLICY_CHAIN = "WAYGATE-POLICY-INPUT"
CLIENT_CHAIN_PREFIX = "WAYGATE-P-"  # + tunnel IPv4 as 8 hex digits
POLICY_JOURNAL = "/etc/waygate/destination-policy.json"
POLICY_HEADER = "X-Waygate-Destination-Policy"
LOG = "/var/log/waygate-agent.log"
_UTC = timezone.utc  # noqa: UP017 - gateway images may run Python 3.10.
# Outcome of the latest reconcile in this process; reported as diagnostics.
_RECONCILE = {"ok": None, "error": None}
# Set when wg0 itself had to be taken down because policy peers could not be removed.
_LINK = {"down": False}


def _sync_config_directory(path) -> None:
    directory_fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def load_config(path=None) -> dict:
    path = os.fspath(CONFIG_PATH if path is None else path)
    with open(path) as f:
        cfg = json.load(f)
    # A previous reconcile may have failed after rename but before directory
    # fsync. Do not use that bearer on a later run until the rename is durable.
    _sync_config_directory(path)
    return cfg


def save_config(cfg: dict, path=None) -> None:
    path = os.fspath(CONFIG_PATH if path is None else path)
    temporary = path + ".tmp"
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(json.dumps(cfg, indent=2))
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
        _sync_config_directory(path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def agent_source() -> str:
    return "prebuilt" if os.path.exists(IMAGE_INFO_PATH) else "cloud-init"


def ensure_keypair() -> tuple[str, str]:
    if not os.path.exists(PRIVATE_KEY_PATH):
        previous_umask = os.umask(0o077)
        try:
            private = subprocess.run(["wg", "genkey"], capture_output=True, text=True, check=True).stdout.strip()
            public = subprocess.run(
                ["wg", "pubkey"], input=private + "\n", capture_output=True, text=True, check=True
            ).stdout.strip()
            with open(PRIVATE_KEY_PATH, "w") as f:
                f.write(private + "\n")
            with open(PUBLIC_KEY_PATH, "w") as f:
                f.write(public + "\n")
            os.chmod(PRIVATE_KEY_PATH, 0o600)
            os.chmod(PUBLIC_KEY_PATH, 0o644)
        finally:
            os.umask(previous_umask)
    with open(PRIVATE_KEY_PATH) as f:
        private = f.read().strip()
    with open(PUBLIC_KEY_PATH) as f:
        public = f.read().strip()
    return private, public


def interface_section(cfg: dict, private_key: str) -> list[str]:
    return [
        "[Interface]",
        f"Address = {cfg['tunnel_address']}",
        f"ListenPort = {cfg['listen_port']}",
        "SaveConfig = false",
        f"PrivateKey = {private_key}",
        "",
    ]


def log(msg: str) -> None:
    line = f"[{datetime.now(_UTC).isoformat()}] {msg}"
    print(line)
    try:
        with open(LOG, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def http_request(cfg, url: str, method: str = "GET", body: dict | None = None) -> tuple[int | None, dict | None]:
    headers = {"Authorization": f"Bearer {cfg['bootstrap_token']}"}
    if method == "GET" and url == cfg.get("desired_state_url"):
        headers[POLICY_HEADER] = "1"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.URLError as e:
        # Never log response bodies or credentials from the request.
        log(f"HTTP {method} failed ({getattr(e, 'code', None)})")
        return getattr(e, "code", None), None


def adopt_next_token(cfg: dict, desired: dict) -> bool:
    next_token = desired.get("next_token")
    if not next_token or next_token == cfg["bootstrap_token"]:
        return False
    new = dict(cfg, bootstrap_token=next_token)
    try:
        save_config(new)
    except OSError:
        log("next token persist failed; keeping current token")
        return False
    cfg.update(new)
    log("agent token rotated")
    return True


def peer_sections(peers: list[dict]) -> list[str]:
    lines = []
    for peer in peers:
        if not peer.get("enabled", True):
            continue
        lines.append("[Peer]")
        lines.append(f"PublicKey = {peer['public_key']}")
        if peer.get("preshared_key"):
            lines.append(f"PresharedKey = {peer['preshared_key']}")
        allowed = ", ".join(peer.get("allowed_ips", []))
        lines.append(f"AllowedIPs = {allowed}")
        lines.append("")

    return lines


def write_wg_conf(cfg: dict, private_key: str, desired: dict) -> None:
    # wg-quick runs before the agent. No peer with a policy can exist at boot
    # (or on an independent wg-quick restart) until this agent installs rules.
    unrestricted = [peer for peer in desired.get("peers", []) if peer.get("allowed_destinations") is None]
    lines = interface_section(cfg, private_key) + peer_sections(unrestricted)
    with tempfile.NamedTemporaryFile(mode="w", dir=os.path.dirname(WG_CONF), delete=False) as f:
        temporary = f.name
        try:
            f.write("\n".join(lines))
            f.flush()
            os.fsync(f.fileno())
            os.replace(temporary, WG_CONF)
            _sync_config_directory(WG_CONF)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def syncconf(policy_peers: list[dict] | None = None) -> bool:
    strip = subprocess.run(["wg-quick", "strip", WG_IFACE], capture_output=True, text=True, check=False)
    if strip.returncode != 0:
        log("wg-quick strip failed")
        return False
    sync = subprocess.run(
        ["wg", "syncconf", WG_IFACE, "/dev/stdin"],
        input=strip.stdout + "\n" + "\n".join(peer_sections(policy_peers or [])),
        capture_output=True,
        text=True,
        check=False,
    )
    if sync.returncode != 0:
        log("wg syncconf failed")
        return False
    return True


def collect_status() -> list[dict] | None:
    try:
        dump = subprocess.run(["wg", "show", WG_IFACE, "dump"], capture_output=True, text=True, check=False, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        log("wg show failed; reporting diagnostics only")
        return None
    if dump.returncode != 0:
        log("wg show failed; reporting diagnostics only")
        return None
    peers = []
    for i, line in enumerate(dump.stdout.strip().splitlines()):
        if i == 0:
            continue  # 첫 줄은 인터페이스 자체 정보
        parts = line.split("\t")
        if len(parts) < 8:
            continue
        pubkey, _psk, _endpoint, _allowed, latest_handshake, rx, tx, _keepalive = parts[:8]
        peers.append(
            {
                "public_key": pubkey,
                "last_handshake_at": (
                    datetime.fromtimestamp(int(latest_handshake), tz=_UTC).isoformat()
                    if latest_handshake and latest_handshake != "0"
                    else None
                ),
                "rx_bytes": int(rx or 0),
                "tx_bytes": int(tx or 0),
            }
        )
    return peers


def _interfaces_without_ipv4() -> list:
    """IPv4 주소가 없는 인터페이스(핫플러그 직후 NIC) 목록. lo/wg0 제외."""
    have_ip = set()
    addr = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, check=False)
    for line in addr.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            have_ip.add(parts[1])
    missing = []
    link = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True, check=False)
    for line in link.stdout.splitlines():
        seg = line.split(":")
        if len(seg) >= 2:
            name = seg[1].strip().split("@")[0]
            if name in ("lo", WG_IFACE):
                continue
            if name and name not in have_ip:
                missing.append(name)
    return missing


def bring_up_hotplug_nics() -> None:
    """핫플러그된 NIC 를 up + DHCP 로 구성한다(cloud image 는 부팅 NIC 만 자동 구성).

    nova.attach_interface 는 Neutron 포트만 붙일 뿐 게스트 내부 IP 를 구성하지 않으므로,
    이 단계 없이는 아래 masquerade 가 IP 없는 죽은 NIC 에 바인딩된다.
    """
    for nic in _interfaces_without_ipv4():
        subprocess.run(["ip", "link", "set", nic, "up"], check=False)
        try:
            subprocess.run(["dhclient", "-1", nic], capture_output=True, check=False, timeout=30)
        except subprocess.TimeoutExpired:
            log(f"dhclient {nic} 타임아웃 — 다음 주기 재시도")
        log(f"핫플러그 NIC {nic} DHCP 구성 시도")


def _outbound_nic(cidr: str):
    try:
        host = str(next(ipaddress.ip_network(cidr, strict=False).hosts()))
    except (ValueError, StopIteration):
        host = cidr.split("/")[0]
    route = subprocess.run(["ip", "-o", "route", "get", host], capture_output=True, text=True, check=False)
    parts = route.stdout.split()
    if "dev" in parts:
        return parts[parts.index("dev") + 1]
    return None


def apply_masquerade(tunnel_cidr: str, nat_networks: list) -> None:
    """tunnel_cidr → 각 nat CIDR 트래픽을 해당 NIC 로 SNAT masquerade. idempotent.

    전용 체인 WAYGATE-NAT 를 flush 후 재적용하므로, 연결 해제된 네트워크의 규칙도 자동 반영된다
    (nat_networks 가 비면 체인이 비워져 모든 SNAT 규칙이 제거됨). 모든 인자는 subprocess 리스트
    인자(shell=False)로만 전달되고 CIDR 은 백엔드에서 ip_network 검증된 값이라 주입 위험이 없다.
    """
    subprocess.run(["iptables", "-t", "nat", "-N", NAT_CHAIN], capture_output=True, check=False)
    hooked = subprocess.run(
        ["iptables", "-t", "nat", "-C", "POSTROUTING", "-j", NAT_CHAIN], capture_output=True, check=False
    )
    if hooked.returncode != 0:
        subprocess.run(["iptables", "-t", "nat", "-A", "POSTROUTING", "-j", NAT_CHAIN], check=False)
    subprocess.run(["iptables", "-t", "nat", "-F", NAT_CHAIN], check=False)
    for cidr in nat_networks:
        nic = _outbound_nic(cidr)
        if not nic:
            log(f"masquerade: {cidr} 로의 NIC 미발견 — 스킵(다음 주기 재시도)")
            continue
        subprocess.run(
            ["iptables", "-t", "nat", "-A", NAT_CHAIN, "-s", tunnel_cidr, "-o", nic, "-j", "MASQUERADE"],
            check=False,
        )


def validate_policy_peers(desired: dict, tunnel_cidr: str) -> tuple[dict, dict]:
    """Validate the wire policy again before using it in wg or iptables-restore."""
    peers = [p for p in desired.get("peers", []) if p.get("enabled", True)]
    policies = [p for p in peers if p.get("allowed_destinations") is not None]
    if not policies:
        return {}, {}
    tunnel = ipaddress.IPv4Network(tunnel_cidr, strict=False)
    keys = [p["public_key"] for p in peers]
    addresses = [address for p in peers for address in p["allowed_ips"]]
    if len(set(addresses)) != len(addresses) or len(set(keys)) != len(keys):
        raise ValueError("ambiguous WireGuard peers")
    rules, selected = {}, {}
    for peer in peers:
        (raw_address,) = peer["allowed_ips"]
        address = ipaddress.IPv4Network(raw_address)
        if str(address) != raw_address or address.prefixlen != 32 or not address.subnet_of(tunnel):
            raise ValueError("peer needs a single IPv4 tunnel /32")
        if peer.get("allowed_destinations") is None:
            continue
        entries = peer["allowed_destinations"]
        if not isinstance(entries, list) or len(entries) > 50:
            raise ValueError("invalid destination policy size")
        for entry in entries:
            cidr = ipaddress.IPv4Network(entry["cidr"])
            if str(cidr) != entry["cidr"] or not cidr.prefixlen or cidr.overlaps(tunnel):
                raise ValueError("invalid policy destination")
            protocol, ports = entry["protocol"], entry.get("ports")
            if protocol not in ("any", "tcp", "udp"):
                raise ValueError("invalid policy protocol")
            if ports is not None and (
                protocol == "any" or not isinstance(ports, list) or not 1 <= len(ports) <= 32
                or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
            ):
                raise ValueError("invalid policy ports")
        rules[raw_address] = entries
        selected[peer["public_key"]] = peer
    return rules, selected


def _client_chain(address: str) -> str:
    return f"{CLIENT_CHAIN_PREFIX}{int(ipaddress.IPv4Network(address).network_address):08X}"


def _policy_rules(policies: dict) -> list[str]:
    """iptables-restore lines: one chain per policy client, entered for both directions.

    There is deliberately no blanket ESTABLISHED accept. Every packet has to match
    today's policy, so removing a destination also stops its open connections.
    """
    rules = []
    for address, entries in sorted(policies.items()):
        chain = f"-A {_client_chain(address)}"
        rules += [
            f"-A {LOCAL_POLICY_CHAIN} -s {address} -j DROP",
            f"-A {POLICY_CHAIN} -i {WG_IFACE} -s {address} -j {_client_chain(address)}",
            f"-A {POLICY_CHAIN} -o {WG_IFACE} -d {address} -j {_client_chain(address)}",
            f"{chain} -i {WG_IFACE} -o {WG_IFACE} -j DROP",
        ]
        for entry in entries:
            cidr, protocol = entry["cidr"], entry["protocol"]
            proto = "" if protocol == "any" else f" -p {protocol}"
            ctproto = "" if protocol == "any" else f" --ctproto {protocol}"
            orig = f"--ctorigsrc {address} --ctorigdst {cidr}{ctproto}"
            ports = sorted(set(entry.get("ports") or []))
            # multiport accepts at most 15 ports in one rule.
            for group in [ports[n : n + 15] for n in range(0, len(ports), 15)] or [[]]:
                listed = ",".join(map(str, group))
                dport = f" -m multiport --dports {listed}" if group else ""
                sport = f" -m multiport --sports {listed}" if group else ""
                rules += [
                    f"{chain} -i {WG_IFACE} -d {cidr}{proto}{dport} -m conntrack --ctdir ORIGINAL "
                    f"--ctstate NEW,ESTABLISHED {orig} -j ACCEPT",
                    f"{chain} -o {WG_IFACE} -s {cidr}{proto}{sport} -m conntrack --ctdir REPLY "
                    f"--ctstate ESTABLISHED {orig} -j ACCEPT",
                ]
            # ICMP errors about the client's own flows (path MTU, port unreachable).
            rules.append(f"{chain} -o {WG_IFACE} -p icmp -m conntrack --ctstate RELATED {orig} -j ACCEPT")
        rules.append(f"{chain} -j DROP")
    return rules


def install_destination_policy(policies: dict) -> None:
    """Replace only Waygate's filter rules and put its jumps first, in one commit."""
    snapshot = subprocess.run(["iptables", "-w", "5", "-S"], capture_output=True, text=True, check=True)
    existing = snapshot.stdout.splitlines()
    chains = {_client_chain(address) for address in policies}
    stale = {line[3:] for line in existing if line.startswith(f"-N {CLIENT_CHAIN_PREFIX}")} - chains
    # With --noflush a ":chain" line creates or empties only that chain.
    transaction = ["*filter"]
    transaction += [f":{chain} - [0:0]" for chain in (POLICY_CHAIN, LOCAL_POLICY_CHAIN, *sorted(chains | stale))]
    for parent, direction, chain in (
        ("FORWARD", "-i", POLICY_CHAIN),
        ("FORWARD", "-o", POLICY_CHAIN),
        ("INPUT", "-i", LOCAL_POLICY_CHAIN),
    ):
        match = f"{direction} {WG_IFACE} -j {chain}"
        transaction += [f"-D {parent} {match}" for line in existing if line == f"-A {parent} {match}"]
        transaction.append(f"-I {parent} 1 {match}")
    transaction += _policy_rules(policies)
    transaction += [f"-X {chain}" for chain in sorted(stale)]
    transaction += ["COMMIT", ""]
    subprocess.run(
        ["iptables-restore", "--wait", "5", "--noflush"],
        input="\n".join(transaction),
        capture_output=True,
        text=True,
        check=True,
    )


def _remove_policy_peers(keys) -> None:
    if keys:
        command = ["wg", "set", WG_IFACE]
        for key in sorted(keys):
            command.extend(("peer", key, "remove"))
        subprocess.run(command, capture_output=True, check=True)


def _quarantine_policy_peers(keys) -> None:
    try:
        _remove_policy_peers(keys)
    except (OSError, subprocess.SubprocessError):
        # If selective removal itself failed, prefer downtime to a bypass.
        _LINK["down"] = True
        subprocess.run(["ip", "link", "set", "dev", WG_IFACE, "down"], capture_output=True, check=True)


def _load_policy_journal() -> dict | None:
    """Policy peers this gateway may have active; None when the record is unreadable."""
    try:
        journal = load_config(POLICY_JOURNAL)
    except FileNotFoundError:
        return {}
    except ValueError:
        return None
    return journal if isinstance(journal, dict) else None


def reconcile_peers(cfg: dict, private: str, desired: dict) -> bool:
    """Apply peers so that a policy peer is never active without its filter rules.

    Order: saved boot config without policy peers -> remove new, changed and obsolete
    policy peers -> replace all rules atomically -> journal -> admit policy peers.
    Unchanged policy peers stay connected; they move from old to new rules in one commit.
    """
    upcoming = {p["public_key"] for p in desired.get("peers", []) if p.get("allowed_destinations") is not None}
    previous = _load_policy_journal()
    if not (upcoming or previous or previous is None or _LINK["down"]):
        write_wg_conf(cfg, private, desired)
        return syncconf()
    try:
        write_wg_conf(cfg, private, desired)
        if previous is None:
            # Unknown history: drop every policy peer before touching the rules.
            log("destination policy record unreadable; reconnecting policy peers")
            if not syncconf():
                raise OSError("wg syncconf failed")
            previous = {}
        rules, admitted = validate_policy_peers(desired, cfg["tunnel_cidr"])
        current = {key: peer["allowed_ips"][0] for key, peer in admitted.items()}
        _remove_policy_peers({k for k in previous.keys() | current.keys() if previous.get(k) != current.get(k)})
        install_destination_policy(rules)
        if current != previous:
            save_config(current, POLICY_JOURNAL)
        if not syncconf(list(admitted.values())):
            raise OSError("wg syncconf failed")
        if _LINK["down"]:
            subprocess.run(["ip", "link", "set", "dev", WG_IFACE, "up"], capture_output=True, check=True)
            _LINK["down"] = False
        return True
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        log(f"destination policy not applied ({type(exc).__name__}); policy peers stay disconnected")
        _quarantine_policy_peers((previous or {}).keys() | upcoming)
        # Clients without a policy still follow the desired state.
        write_wg_conf(cfg, private, desired)
        syncconf()
        return False


def cmd_register(cfg: dict) -> int:
    private, public = ensure_keypair()
    write_wg_conf(cfg, private, {"peers": []})
    subprocess.run(["systemctl", "enable", "wg-quick@wg0"], check=True)
    start = subprocess.run(["systemctl", "start", "wg-quick@wg0"], check=False)
    if start.returncode != 0:
        subprocess.run(["systemctl", "restart", "wg-quick@wg0"], check=True)
    status, _ = http_request(
        cfg,
        cfg["register_url"],
        "POST",
        {"public_key": public, "listen_port_confirm": cfg["listen_port"]},
    )
    if status in (200, 204):
        log(f"register succeeded (HTTP {status})")
    else:
        log(f"register failed (HTTP {status})")
    return 0


def _record_reconcile(ok: bool, error=None) -> None:
    _RECONCILE.update(ok=ok, error=error)


def cmd_reconcile(cfg: dict) -> int:
    status, desired = http_request(cfg, cfg["desired_state_url"])
    if desired is not None:
        adopt_next_token(cfg, desired)
        with open(PRIVATE_KEY_PATH) as f:
            private = f.read().strip()
        synced = reconcile_peers(cfg, private, desired)
        nat_networks = desired.get("nat_networks", []) or []
        if nat_networks:
            bring_up_hotplug_nics()
        # Flush the chain even when empty, removing detached network rules.
        apply_masquerade(desired.get("tunnel_cidr", cfg["tunnel_cidr"]), nat_networks)
        _record_reconcile(bool(synced), None if synced else "wg_sync_failed")
    else:
        log("desired-state 조회 실패 — 이번 주기 스킵")
        unauthorized = status in (401, 403)
        _record_reconcile(False, "desired_state_unauthorized" if unauthorized else "desired_state_unavailable")
    return 0


def report_interval(cfg: dict) -> int:
    interval = cfg.get("report_interval_seconds", 1)
    if type(interval) is not int or not 1 <= interval <= 60:
        raise ValueError("report_interval_seconds must be an integer from 1 to 60")
    return interval


def diagnostics(wg_interface_up: bool) -> dict:
    """Category-only self-check; never includes response bodies, keys or tokens."""
    result = {"wg_interface_up": wg_interface_up}
    if _RECONCILE["ok"] is not None:
        result["reconcile_ok"] = _RECONCILE["ok"]
    error = _RECONCILE["error"] if wg_interface_up else "wg_show_failed"
    if error:
        result["error"] = error
    return result


def cmd_report(cfg: dict) -> int:
    interval = report_interval(cfg)
    peers = collect_status()
    status, _ = http_request(
        cfg,
        cfg["status_url"],
        "POST",
        {
            # wg_interface_up=false tells Waygate this is not an empty peer set.
            "peers": peers or [],
            "reported_at": datetime.now(_UTC).isoformat(),
            "agent_source": agent_source(),
            "report_interval_seconds": interval,
            "diagnostics": diagnostics(peers is not None),
        },
    )
    return 0 if peers is not None and status in (200, 204) else 1


def cmd_run() -> int:
    """Run serialized deadlines; slow network calls never create concurrent writers."""
    next_reconcile = next_report = time.monotonic()
    interval = 1
    try:
        while True:
            if time.monotonic() >= next_reconcile:
                try:
                    cmd_reconcile(load_config())
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                    log(f"reconcile failed ({type(exc).__name__})")
                    _record_reconcile(False, "reconcile_failed")
                next_reconcile = time.monotonic() + 15

            if time.monotonic() >= next_report:
                try:
                    cfg = load_config()
                    interval = report_interval(cfg)
                    cmd_report(cfg)
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                    log(f"report failed ({type(exc).__name__})")
                next_report = time.monotonic() + interval

            time.sleep(max(0, min(next_reconcile, next_report) - time.monotonic()))
    except KeyboardInterrupt:
        return 0


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in ("register", "run"):
        print("Usage: waygate_agent.py register | run", file=sys.stderr)
        return 2
    if args[0] == "register":
        return cmd_register(load_config())
    return cmd_run()


if __name__ == "__main__":
    sys.exit(main())
