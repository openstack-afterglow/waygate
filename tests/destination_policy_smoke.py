"""Real packet test of the gateway agent: network namespaces, kernel WireGuard, real iptables.

Run inside a disposable privileged Linux container (never on a real host):

    docker run --rm --privileged -v "$PWD:/src:ro" ubuntu:24.04 sh -ec '
      apt-get update -qq
      apt-get install -yqq wireguard-tools iptables iproute2 python3 iputils-ping >/dev/null
      python3 /src/tests/destination_policy_smoke.py'

Add IPTABLES=legacy (-e) to repeat with the legacy backend. Topology:
clients a (policy), b (policy), p (plain) -- wg0 on gw -- lan: srv 10.20.0.5 and 10.20.0.6.
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

GW = "10.8.0.1"
SRV, OTHER = "10.20.0.5", "10.20.0.6"
GONE = object()
results = []


def sh(command, check=True):
    done = subprocess.run(command, shell=True, capture_output=True, text=True, check=False)
    if check and done.returncode:
        raise RuntimeError(f"{command}: {done.stderr}")
    return done


def expect(label, actual, wanted):
    results.append(actual == wanted)
    print(f"{'PASS' if actual == wanted else 'FAIL'}  {label}", flush=True)


SERVER = """
import socket, sys, threading
def tcp(port):
    s = socket.create_server(("", port))
    def echo(c):
        while (d := c.recv(100)): c.sendall(d)
    while True:
        threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
def udp(host, port):
    s = socket.socket(type=socket.SOCK_DGRAM); s.bind((host, port))
    while True:
        d, a = s.recvfrom(100); s.sendto(d, a)
for p in (22, 80): threading.Thread(target=tcp, args=(p,)).start()
for h in sys.argv[1:]:
    for p in (22, 53): threading.Thread(target=udp, args=(h, p)).start()
"""

PROBE = """
import socket, sys
kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(type=socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
s.settimeout(1.2)
s.connect((host, port)); s.send(b"x")
sys.exit(0 if s.recv(10) == b"x" else 1)
"""

# Echoes once per line of stdin and answers ok/lost, on one connection for its whole life.
SESSION = """
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3); s.settimeout(1.5)
for line in sys.stdin:
    try:
        s.sendall(b"x"); print("ok" if s.recv(100) else "lost", flush=True)
    except OSError: print("lost", flush=True)
"""


def reach(ns, kind, host, port):
    command = ["ip", "netns", "exec", ns, "python3", "-c", PROBE, kind, host, str(port)]
    return subprocess.run(command, capture_output=True, check=False).returncode == 0


def ping(ns, host, extra=""):
    return sh(f"ip netns exec {ns} ping -c1 -W1 {extra} {host}", check=False).returncode == 0


class Session:
    def __init__(self, ns, host, port):
        command = ["ip", "netns", "exec", ns, "python3", "-c", SESSION, host, str(port)]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def alive(self):
        self.process.stdin.write("x\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().strip() == "ok"


def load_agent(root, state):
    spec = importlib.util.spec_from_file_location("agent", root / "waygate/agent/waygate_agent.py")
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    agent.WG_CONF, agent.POLICY_JOURNAL = "/etc/wireguard/wg0.conf", str(state / "journal.json")
    agent.LOG = str(state / "agent.log")
    real = subprocess.run

    def in_gateway(args, **kwargs):
        return real(["ip", "netns", "exec", "gw", *args], **kwargs)

    # The agent runs in the gateway namespace; only the namespace prefix is added.
    agent.subprocess = type("Namespaced", (), {**vars(subprocess), "run": staticmethod(in_gateway)})
    return agent


def main():
    if os.environ.get("IPTABLES") == "legacy":
        sh("update-alternatives --set iptables /usr/sbin/iptables-legacy")
    print(sh("iptables --version").stdout.strip(), "kernel", os.uname().release)
    state = Path(tempfile.mkdtemp())
    agent = load_agent(Path(__file__).resolve().parents[1], state)

    # Underlay 192.0.2.0/24 through a bridge, tenant LAN 10.20.0.0/24.
    for ns in ("gw", "a", "b", "p", "srv"):
        sh(f"ip netns add {ns}; ip -n {ns} link set lo up")
    sh("ip link add br0 type bridge; ip link set br0 up")
    for n, ns in enumerate(("gw", "a", "b", "p"), start=1):
        sh(f"ip link add u-{ns} type veth peer name eth0 netns {ns}; ip link set u-{ns} master br0 up")
        sh(f"ip -n {ns} addr add 192.0.2.{n}/24 dev eth0; ip -n {ns} link set eth0 up")
    sh("ip -n gw link add lan type veth peer name eth0 netns srv")
    sh("ip -n gw addr add 10.20.0.1/24 dev lan; ip -n gw link set lan up")
    sh(f"ip -n srv addr add {SRV}/24 dev eth0; ip -n srv addr add {OTHER}/24 dev eth0; ip -n srv link set eth0 up")
    sh("ip -n srv route add 10.8.0.0/24 via 10.20.0.1")
    sh("ip netns exec gw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
    # Services on the server, the gateway and every client (for client-to-client probes).
    # UDP binds each server address, so that replies come from the address that was asked.
    services = [
        subprocess.Popen(["ip", "netns", "exec", ns, "python3", "-c", SERVER, *hosts])
        for ns, hosts in {"srv": (SRV, OTHER), "gw": ("",), "b": ("",), "p": ("",)}.items()
    ]

    keys = {}
    for ns in ("gw", "a", "b", "p"):
        private = sh("wg genkey").stdout.strip()
        keys[ns] = (private, sh(f"echo {private} | wg pubkey").stdout.strip())
    address = {"a": "10.8.0.2", "b": "10.8.0.3", "p": "10.8.0.4"}
    for ns, ip in address.items():
        # Edited client file: every route, IPv4 and IPv6.
        conf = state / f"{ns}.conf"
        conf.write_text(
            f"[Interface]\nPrivateKey = {keys[ns][0]}\n[Peer]\nPublicKey = {keys['gw'][1]}\n"
            "Endpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 1\n"
        )
        sh(f"ip -n {ns} link add wg0 type wireguard; ip netns exec {ns} wg setconf wg0 {conf}")
        sh(f"ip -n {ns} addr add {ip}/24 dev wg0; ip -n {ns} addr add fd00:8::{ip[-1]}/64 dev wg0 nodad")
        sh(f"ip -n {ns} link set wg0 up; ip -n {ns} route add 10.20.0.0/24 dev wg0")
        sh(f"ip -n {ns} -6 route add fd00:20::/64 dev wg0")
    sh("ip -n gw addr add fd00:20::1/64 dev lan nodad; ip -n srv addr add fd00:20::5/64 dev eth0 nodad")
    sh("ip -n srv -6 route add default via fd00:20::1")

    cfg = {"tunnel_cidr": "10.8.0.0/24", "tunnel_address": f"{GW}/24", "listen_port": 51820}
    desired = {}

    def peers(**changes):
        for ns, policy in changes.items():
            if policy is GONE:
                desired.pop(ns)
                continue
            peer = {"public_key": keys[ns][1], "allowed_ips": [f"{address[ns]}/32"], "enabled": True}
            desired[ns] = peer if policy is None else {**peer, "allowed_destinations": policy}

    def connected(wait=30, rekey=True):
        """Wait until every active peer has a session, so that a blocked probe means the policy blocked it."""
        started = time.monotonic()
        while time.monotonic() - started < wait:
            lines = sh("ip netns exec gw wg show wg0 latest-handshakes").stdout.splitlines()
            idle = {line.split()[0] for line in lines if line.split()[1] == "0"}
            if not idle:
                return time.monotonic() - started
            for ns in address:
                if rekey and keys[ns][1] in idle:
                    # A removed and re-added peer has no session; a new one starts at once.
                    sh(f"ip netns exec {ns} wg setconf wg0 {state}/{ns}.conf")
            time.sleep(1)
        raise RuntimeError("no WireGuard handshake")

    def poll(settle=True):
        ok = agent.reconcile_peers(cfg, keys["gw"][0], {"peers": list(desired.values())})
        agent.apply_masquerade("10.8.0.0/24", ["10.20.0.0/24"])
        if settle:
            connected()
        return ok

    def boot():
        sh("ip netns exec gw wg-quick up wg0")
        sh("ip -n gw addr add fd00:8::1/64 dev wg0 nodad", check=False)

    def active(ns):
        return keys[ns][1] in sh("ip netns exec gw wg show wg0 peers").stdout

    Path("/etc/wireguard").mkdir(exist_ok=True)
    ssh = {"cidr": f"{SRV}/32", "protocol": "tcp", "ports": [22]}
    dns = {"cidr": f"{SRV}/32", "protocol": "udp", "ports": [53]}

    agent.write_wg_conf(cfg, keys["gw"][0], {"peers": []})
    boot()
    # Unrelated, permissive operator rules that the policy has to precede.
    sh("ip netns exec gw iptables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
    sh("ip netns exec gw iptables -I INPUT 1 -i wg0 -j ACCEPT")

    print("\n# plain client only (baseline)")
    peers(p=None)
    expect("poll succeeds", poll(), True)
    expect("plain client reaches srv:22, srv:80, other:80", [
        reach("p", "tcp", SRV, 22), reach("p", "tcp", SRV, 80), reach("p", "tcp", OTHER, 80)], [True] * 3)
    expect("no policy chains without a policy", "WAYGATE-P" in sh("ip netns exec gw iptables -S").stdout, False)

    print("\n# policy and plain clients together; client files allow everything")
    peers(a=[ssh], b=[dns])
    expect("poll succeeds", poll(), True)
    expect("a reaches srv tcp/22", reach("a", "tcp", SRV, 22), True)
    expect("a blocked: srv tcp/80", reach("a", "tcp", SRV, 80), False)
    expect("a blocked: srv udp/22 and udp/53", [reach("a", "udp", SRV, 22), reach("a", "udp", SRV, 53)], [False] * 2)
    expect("a blocked: other tcp/22", reach("a", "tcp", OTHER, 22), False)
    expect("a blocked: ping srv", ping("a", SRV), False)
    expect("b reaches srv udp/53 only", [reach("b", "udp", SRV, 53), reach("b", "tcp", SRV, 22)], [True, False])
    expect("gateway blocked on tunnel and LAN address", [reach("a", "tcp", GW, 22), reach("a", "tcp", "10.20.0.1", 22),
           ping("a", GW)], [False] * 3)
    expect("client to client blocked: a->b, a->p, p->b", [reach("a", "tcp", address["b"], 22),
           reach("a", "tcp", address["p"], 22), reach("p", "tcp", address["b"], 22)], [False] * 3)
    expect("server cannot open a connection to b", reach("srv", "tcp", address["b"], 22), False)
    expect("plain client unchanged incl. gateway", [reach("p", "tcp", SRV, 22), reach("p", "tcp", SRV, 80),
           reach("p", "tcp", OTHER, 80), reach("p", "tcp", GW, 22), ping("p", SRV)], [True] * 5)
    expect("server can still reach plain client", reach("srv", "tcp", address["p"], 22), True)
    expect("IPv6 path works underneath (gateway to srv)", ping("gw", "fd00:20::5", "-6"), True)
    expect("a blocked: IPv6 to srv and gateway", [ping("a", "fd00:20::5", "-6"), ping("a", "fd00:8::1", "-6")],
           [False] * 2)
    sh(f"ip -n a addr add {address['p']}/32 dev wg0")
    expect("a blocked: spoofing plain client's address", ping("a", SRV, f"-I {address['p']}"), False)
    sh(f"ip -n a addr del {address['p']}/32 dev wg0")
    rules = sh("ip netns exec gw iptables -S").stdout.splitlines()
    first = {c: [r for r in rules if r.startswith(f"-A {c} ")] for c in ("FORWARD", "INPUT")}
    expect("policy jumps come first in FORWARD and INPUT", [r.split()[-1] for r in first["FORWARD"][:2]]
           + [first["INPUT"][0].split()[-1]], ["WAYGATE-POLICY"] * 2 + ["WAYGATE-POLICY-INPUT"])
    poll(settle=False)
    expect("second poll changes no rule", sh("ip netns exec gw iptables -S").stdout.splitlines(), rules)

    print("\n# policy changes and open connections")
    session, plain = Session("a", SRV, 22), Session("p", SRV, 22)
    expect("open connections work", [session.alive(), plain.alive()], [True, True])
    peers(a=[ssh, {"cidr": f"{OTHER}/32", "protocol": "any", "ports": None}])
    poll(settle=False)
    expect("adding a destination keeps the open connection", session.alive(), True)
    expect("a reaches the added destination (tcp and ping)", [reach("a", "tcp", OTHER, 80), ping("a", OTHER)], [True] * 2)
    expect("ICMP port unreachable passes for an own flow",
           "refused" in sh(f"ip netns exec a python3 -c \"import socket as s;u=s.socket(type=s.SOCK_DGRAM);"
                           f"u.settimeout(2);u.connect(('{OTHER}',9));u.send(b'x');u.recv(1)\"", check=False).stderr, True)
    peers(a=[dns])
    poll(settle=False)
    expect("revoked destination stops the open connection", session.alive(), False)
    expect("revoked destination refuses new connections", reach("a", "tcp", SRV, 22), False)
    expect("plain open connection survives", plain.alive(), True)

    print("\n# plain client becomes a policy client with a connection open")
    peers(p=[dns])
    poll(settle=False)
    print(f"      client reconnected by itself after {connected(rekey=False):.0f} s")
    expect("its open connection stops", plain.alive(), False)
    expect("only the policy destination remains", [reach("p", "udp", SRV, 53), reach("p", "tcp", SRV, 80)], [True, False])
    peers(p=None)
    poll()
    expect("policy removed: open again", reach("p", "tcp", SRV, 80), True)
    ports = {**ssh, "ports": [22, *range(1000, 1031)]}
    peers(a=[ports], b=[])
    expect("32 ports in one entry install", poll(), True)
    expect("a reaches srv:22; empty list blocks b", [reach("a", "tcp", SRV, 22), reach("b", "udp", SRV, 53)], [True, False])

    print("\n# continuous probe of an allowed and a forbidden destination while a is disabled and re-enabled")
    policy = [{**dns, "cidr": f"{OTHER}/32"}]
    peers(a=policy)
    poll()
    leaks, stop = [], threading.Event()
    flood = (f"import socket as s,time,collections\nu=s.socket(type=s.SOCK_DGRAM);u.settimeout(.002)\n"
             f"n=collections.Counter();t=time.time()\nwhile time.time()-t<25:\n for h in ('{SRV}','{OTHER}'):\n"
             f"  try: u.sendto(b'x',(h,53));n[u.recvfrom(9)[1][0]]+=1\n  except OSError: pass\n"
             f"print(n['{SRV}'],n['{OTHER}'])")
    watcher = threading.Thread(target=lambda: (leaks.append(sh(f'ip netns exec a python3 -c "{flood}"').stdout), stop.set()))
    watcher.start()
    toggles = 0
    while not stop.is_set():
        # Even: a policy edit or re-enable. Odd: disable.
        peers(a=GONE) if toggles % 2 else peers(a=[*policy, ssh])
        poll()
        toggles += 1
        time.sleep(0.5)
    watcher.join()
    forbidden, allowed = map(int, leaks[0].split())
    expect(f"{toggles} transitions: 0 forbidden replies while {allowed} allowed ones arrived",
           (forbidden, allowed > 100), (0, True))

    print("\n# reboot: wg-quick starts from the saved file before the agent")
    peers(a=[ssh], p=None)
    poll()
    for table in ("filter", "nat"):
        sh(f"ip netns exec gw iptables -t {table} -F; ip netns exec gw iptables -t {table} -X", check=False)
    sh("ip -n gw link del wg0")
    boot()
    connected()
    expect("before the agent: policy peers absent, plain present", [active("a"), active("b"), active("p")],
           [False, False, True])
    expect("before the agent: a reaches nothing, p works", [reach("a", "tcp", SRV, 80), reach("p", "tcp", SRV, 80)],
           [False, True])
    poll()
    expect("after the first poll: a has only its destination", [reach("a", "tcp", SRV, 22), reach("a", "tcp", SRV, 80)],
           [True, False])

    print("\n# rule installation failure")
    working = agent.install_destination_policy

    def broken(_policies):
        raise subprocess.CalledProcessError(1, "iptables-restore")

    agent.install_destination_policy = broken
    expect("poll reports failure", poll(settle=False), False)
    expect("policy peers inactive, plain active", [active("a"), active("b"), active("p")], [False, False, True])
    agent.install_destination_policy = working
    expect("next poll recovers", [poll(), reach("a", "tcp", SRV, 22)], [True, True])

    print("\n# removal of all policy clients")
    peers(a=GONE, b=GONE)
    poll()
    left = [r for r in sh("ip netns exec gw iptables -S").stdout.splitlines() if "WAYGATE-P-" in r]
    expect("peers and client chains are gone", [active("a"), active("b"), left], [False, False, []])
    expect("plain client works", reach("p", "tcp", SRV, 80), True)

    for service in services:
        service.kill()
    print(f"\n{sum(results)} passed, {results.count(False)} failed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    os._exit(code)
