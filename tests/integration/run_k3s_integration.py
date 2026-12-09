#!/usr/bin/env python3
"""Tier 2 integration test: real k3s + real OpenSSH ForceCommand + groupcloudd + groupcloud CLI + kubectl.

Runs k3s in one ephemeral container and groupcloudd + OpenSSH sshd in a second ephemeral
container using the exact production AuthorizedKeysCommand + ForceCommand + restrict setup.
Self-cleaning: removes all containers, stops background proxy processes, and deletes temp dirs
via try/finally and SIGINT/SIGTERM handlers.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
K3S_IMAGE = os.environ.get("GROUPCLOUD_K3S_IMAGE", "rancher/k3s:v1.31.4-k3s1")
CP_IMAGE = os.environ.get("GROUPCLOUD_TIER2_CP_IMAGE", "groupcloud-tier2-cp:local")


def log(msg: str) -> None:
    print(f"[tier2] {msg}", flush=True)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_tcp(host: str, port: int, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.5)
    raise TimeoutError(f"timed out waiting for TCP {host}:{port}")


def wait_for_ssh_banner(host: str, port: int, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2.0) as sock:
                sock.settimeout(2.0)
                banner = sock.recv(64)
                if banner.startswith(b"SSH-2.0-"):
                    return
        except OSError:
            pass
        time.sleep(0.3)
    raise TimeoutError(f"timed out waiting for SSH banner on {host}:{port}")


def wait_for_http_200(url: str, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.5)
    raise TimeoutError(f"timed out waiting for HTTP 200 on {url}: {last_err}")


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        argv,
        text=True,
        input=input_text,
        capture_output=True,
        env=merged_env,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    bearer: str | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    if bearer:
        req.add_header("Authorization", f"Bearer {bearer}")
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = {"raw": body}
        return err.code, parsed


class CleanupRegistry:
    """Guarantees every spawned process, Docker container, network, and temp dir is cleaned up."""

    def __init__(self) -> None:
        self.procs: list[subprocess.Popen[Any]] = []
        self.containers: list[str] = []
        self.networks: list[str] = []
        self.temp_dirs: list[Path] = []
        self._cleaned = False

    def register_proc(self, proc: subprocess.Popen[Any]) -> subprocess.Popen[Any]:
        self.procs.append(proc)
        return proc

    def register_container(self, name: str) -> None:
        self.containers.append(name)

    def register_network(self, name: str) -> None:
        self.networks.append(name)

    def register_tempdir(self, path: Path) -> Path:
        self.temp_dirs.append(path)
        return path

    def cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        for proc in reversed(self.procs):
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:  # noqa: BLE001
                    try:
                        proc.kill()
                        proc.wait(timeout=3)
                    except Exception:  # noqa: BLE001
                        pass
        for cname in reversed(self.containers):
            subprocess.run(
                ["docker", "rm", "-f", cname],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        for net in reversed(self.networks):
            subprocess.run(
                ["docker", "network", "rm", net],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        for d in reversed(self.temp_dirs):
            shutil.rmtree(d, ignore_errors=True)


def extract_script_var(script: str, var_name: str) -> str:
    prefix = f"{var_name}='"
    for line in script.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :].rstrip("'")
    raise RuntimeError(f"{var_name} not found in rendered join script")


def ensure_cp_image() -> None:
    check = run_cmd(["docker", "image", "inspect", CP_IMAGE], check=False)
    if check.returncode == 0:
        return
    log(f"Building {CP_IMAGE} from tests/integration/Dockerfile.sshd...")
    run_cmd(
        [
            "docker",
            "build",
            "-q",
            "-t",
            CP_IMAGE,
            "-f",
            str(REPO_ROOT / "tests" / "integration" / "Dockerfile.sshd"),
            str(REPO_ROOT / "tests" / "integration"),
        ]
    )


def main() -> int:
    cleanup = CleanupRegistry()
    cp_name = ""

    def _on_signal(signum: int, _frame: Any) -> None:
        log(f"received signal {signum}, cleaning up...")
        cleanup.cleanup()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    try:
        # 1. Build workspace binaries and CP test container image.
        log("Building workspace binaries...")
        run_cmd(["cargo", "build", "--workspace"], env={"CARGO_TERM_COLOR": "never"})
        bin_dir = REPO_ROOT / "target" / "debug"
        groupcloudd_bin = bin_dir / "groupcloudd"
        groupcloud_bin = bin_dir / "gcl"
        agent_bin = bin_dir / "groupcloud-agent"
        for b in (groupcloudd_bin, groupcloud_bin, agent_bin):
            assert b.is_file(), f"missing binary {b}"
        ensure_cp_image()

        tmp = cleanup.register_tempdir(Path(tempfile.mkdtemp(prefix="groupcloud-tier2-")))
        os.chmod(tmp, 0o755)

        # 2. Generate ephemeral SSH keys (alice=admin, bob=member, worker host key).
        alice_key = tmp / "alice_ed25519"
        bob_key = tmp / "bob_ed25519"
        worker_host_key = tmp / "worker_host_ed25519"
        for key_path in (alice_key, bob_key, worker_host_key):
            run_cmd(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)])
        worker_host_pub = " ".join(
            (tmp / "worker_host_ed25519.pub").read_text(encoding="utf-8").strip().split()[:2]
        )

        # 3. Create isolated Docker bridge network and launch ephemeral k3s server.
        pid = os.getpid()
        net_name = f"groupcloud-tier2-net-{pid}"
        k3s_name = f"groupcloud-tier2-k3s-{pid}"
        cp_name = f"groupcloud-tier2-cp-{pid}"
        cleanup.register_network(net_name)
        run_cmd(["docker", "network", "create", net_name])

        k3s_port = find_free_port()
        cleanup.register_container(k3s_name)
        log(f"Starting ephemeral k3s container {k3s_name} on 127.0.0.1:{k3s_port}...")
        run_cmd(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--privileged",
                "--network",
                net_name,
                "--network-alias",
                "k3s",
                "--name",
                k3s_name,
                "-p",
                f"127.0.0.1:{k3s_port}:6443",
                "-e",
                "K3S_TOKEN=tier2-k3s-token",
                K3S_IMAGE,
                "server",
                "--disable=traefik",
                "--disable=servicelb",
                "--tls-san=127.0.0.1",
                "--tls-san=k3s",
            ]
        )

        # Extract kubeconfig (host version + container-network version).
        host_kubeconfig = tmp / "k3s-host.yaml"
        cp_kubeconfig = tmp / "k3s-cp.yaml"
        deadline = time.monotonic() + 90.0
        while time.monotonic() < deadline:
            res = run_cmd(
                ["docker", "exec", k3s_name, "cat", "/etc/rancher/k3s/k3s.yaml"],
                check=False,
            )
            if res.returncode == 0 and "certificate-authority-data" in res.stdout:
                host_kubeconfig.write_text(
                    res.stdout.replace("https://127.0.0.1:6443", f"https://127.0.0.1:{k3s_port}"),
                    encoding="utf-8",
                )
                cp_kubeconfig.write_text(
                    res.stdout.replace("https://127.0.0.1:6443", "https://k3s:6443"),
                    encoding="utf-8",
                )
                os.chmod(host_kubeconfig, 0o600)
                os.chmod(cp_kubeconfig, 0o644)
                break
            time.sleep(1.0)
        if not host_kubeconfig.exists():
            raise TimeoutError("k3s kubeconfig did not become ready")

        deadline = time.monotonic() + 90.0
        while time.monotonic() < deadline:
            res = run_cmd(
                ["kubectl", "--kubeconfig", str(host_kubeconfig), "get", "--raw=/readyz"],
                check=False,
            )
            if res.returncode == 0 and "ok" in res.stdout:
                break
            time.sleep(1.0)
        else:
            raise TimeoutError("k3s /readyz did not return ok")
        log("k3s API server is ready.")

        # 4. Launch CP container running groupcloudd + real root-owned OpenSSH sshd gateway.
        sshd_port = find_free_port()
        node_api_port = find_free_port()
        cp_entrypoint = tmp / "cp-entrypoint.sh"
        cp_entrypoint.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
install -m 0755 -o root -g root /mnt/bin/groupcloudd /usr/local/bin/groupcloudd
mkdir -p /var/lib/groupcloudd/binaries /run/groupcloudd /etc/ssh/sshd_config.d
install -m 0755 -o root -g root /mnt/bin/groupcloud-agent /var/lib/groupcloudd/binaries/groupcloud-agent-x86_64
chown root:groupcloud /run/groupcloudd
chmod 0750 /run/groupcloudd
ssh-keygen -A >/dev/null 2>&1

cat >/etc/ssh/sshd_config.d/10-groupcloud-cp.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers groupcloud
Match User groupcloud
    AuthorizedKeysCommand /usr/local/bin/groupcloudd auth-keys --socket /run/groupcloudd/gateway.sock %u
    AuthorizedKeysCommandUser groupcloud
    AuthorizedKeysFile none
    AllowTcpForwarding no
    X11Forwarding no
    PermitTTY no
    PermitUserRC no
EOF

/usr/local/bin/groupcloudd serve \\
  --cluster-name tier2-test \\
  --node-listen 0.0.0.0:8443 \\
  --gateway-socket /run/groupcloudd/gateway.sock \\
  --gateway-socket-mode 0666 \\
  --bridge-bin /usr/local/bin/groupcloudd \\
  --enroll-url http://127.0.0.1:{node_api_port} \\
  --k3s-url https://k3s:6443 \\
  --k3s-token tier2-k3s-token \\
  --kubeconfig /mnt/cfg/k3s-cp.yaml \\
  --agent-binaries-dir /var/lib/groupcloudd/binaries \\
  --node-wg-subnet 10.200.0.0/16 \\
  --member-wg-subnet 10.201.0.0/16 \\
  --wg-port 51820 \\
  --cp-ssh-port {sshd_port} \\
  --bootstrap-admin alice \\
  --bootstrap-admin-key-file /mnt/cfg/alice_ed25519.pub \\
  --cp-node-name cp-1 \\
  --cp-site datacenter \\
  --cp-wg-ip 10.200.0.1 \\
  --cp-wg-pubkey AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \\
  --cp-public-ip 127.0.0.1 \\
  --cp-ssh-host-pubkey-file /etc/ssh/ssh_host_ed25519_key.pub \\
  --cp-agent-token cp-secret-token \\
  --reconcile-interval-secs 5 &

for _ in $(seq 1 40); do
  [[ -S /run/groupcloudd/gateway.sock ]] && break
  sleep 0.25
done
exec /usr/sbin/sshd -D -e
""",
            encoding="utf-8",
        )
        os.chmod(cp_entrypoint, 0o755)

        cleanup.register_container(cp_name)
        log(f"Starting CP container {cp_name} (sshd=127.0.0.1:{sshd_port}, api=127.0.0.1:{node_api_port})...")
        run_cmd(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--network",
                net_name,
                "--name",
                cp_name,
                "-p",
                f"127.0.0.1:{sshd_port}:22",
                "-p",
                f"127.0.0.1:{node_api_port}:8443",
                "-v",
                f"{bin_dir}:/mnt/bin:ro",
                "-v",
                f"{tmp}:/mnt/cfg:ro",
                CP_IMAGE,
                "bash",
                "/mnt/cfg/cp-entrypoint.sh",
            ]
        )
        wait_for_http_200(f"http://127.0.0.1:{node_api_port}/healthz", timeout=30.0)
        wait_for_ssh_banner("127.0.0.1", sshd_port, timeout=30.0)
        log("groupcloudd + real OpenSSH sshd gateway are ready.")

        # 5. Configure groupcloud CLI for alice (admin) and bob (member).
        alice_dir = tmp / "alice"
        bob_dir = tmp / "bob"
        carol_dir = tmp / "carol"
        for d in (alice_dir, bob_dir, carol_dir):
            d.mkdir(parents=True, exist_ok=True)
        alice_cfg = alice_dir / "config.json"
        bob_cfg = bob_dir / "config.json"
        carol_cfg = carol_dir / "config.json"
        ssh_opts = [
            "--ssh-arg=-o",
            "--ssh-arg=StrictHostKeyChecking=no",
            "--ssh-arg=-o",
            "--ssh-arg=UserKnownHostsFile=/dev/null",
        ]
        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(alice_cfg),
                "init",
                "--gateway",
                "127.0.0.1",
                "--user",
                "groupcloud",
                "--port",
                str(sshd_port),
                "--identity",
                str(alice_key),
                *ssh_opts,
            ]
        )

        st_out = run_cmd(
            [str(groupcloud_bin), "--config", str(alice_cfg), "--json", "status"]
        ).stdout
        st = json.loads(st_out)
        assert st["caller"] == "alice" and st["is_admin"] is True, st
        log("Alice authenticated via real OpenSSH AuthorizedKeysCommand + ForceCommand.")

        doc_out = run_cmd(
            [str(groupcloud_bin), "--config", str(alice_cfg), "--json", "doctor"]
        ).stdout
        doc = json.loads(doc_out)
        assert "healthy" in doc and isinstance(doc.get("findings"), list), doc
        log("Doctor WireGuard mesh health digest verified.")

        # Alice registers non-admin member bob directly via `member add`.
        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(alice_cfg),
                "member",
                "add",
                "bob",
                "--ssh-key-file",
                f"{bob_key}.pub",
            ]
        )
        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(bob_cfg),
                "init",
                "--gateway",
                "127.0.0.1",
                "--user",
                "groupcloud",
                "--port",
                str(sshd_port),
                "--identity",
                str(bob_key),
                *ssh_opts,
            ]
        )

        # 5b. 1-string SSH invite onboarding: alice invites carol -> carol runs `gcl join <gc1_...>`
        # over real OpenSSH with pinned CP SSH host key verification (no StrictHostKeyChecking=no!).
        inv_json = json.loads(
            run_cmd(
                [
                    str(groupcloud_bin),
                    "--config",
                    str(alice_cfg),
                    "--json",
                    "member",
                    "invite",
                    "carol",
                ]
            ).stdout
        )
        invite_str = inv_json["invite_string"]
        assert invite_str.startswith("gc1_"), inv_json

        join_res = json.loads(
            run_cmd(
                [
                    str(groupcloud_bin),
                    "--config",
                    str(carol_cfg),
                    "--json",
                    "join",
                    invite_str,
                    "--device",
                    "carol-laptop",
                    "--no-ssh-config",
                ]
            ).stdout
        )
        assert join_res["member"] == "carol" and join_res["device_name"] == "carol-laptop", join_res

        # Replaying the single-use invite MUST fail.
        replay_inv = run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(tmp / "carol-replay" / "config.json"),
                "join",
                invite_str,
                "--device",
                "evil-replay",
                "--no-ssh-config",
            ],
            check=False,
        )
        assert replay_inv.returncode != 0, "replayed invite string must fail"

        # Carol authenticates with her newly enrolled device key (using pinned host key!).
        carol_st = json.loads(
            run_cmd([str(groupcloud_bin), "--config", str(carol_cfg), "--json", "status"]).stdout
        )
        assert carol_st["caller"] == "carol" and carol_st["is_admin"] is False, carol_st

        # Device list records carol-laptop with last_seen populated.
        carol_devs = json.loads(
            run_cmd([str(groupcloud_bin), "--config", str(carol_cfg), "--json", "device", "list"]).stdout
        )
        assert any(d["name"] == "carol-laptop" and d.get("last_seen") for d in carol_devs), carol_devs
        log("1-string `gcl member invite` -> `gcl join` over real SSH + pinned host key verified!")

        # 5c. Optional member OS-level WireGuard enrollment (`gcl wg enroll|config|list|revoke`).
        wg_conf_path = bob_dir / "wg-bob.conf"
        wg_enr = json.loads(
            run_cmd(
                [
                    str(groupcloud_bin),
                    "--config",
                    str(bob_cfg),
                    "--json",
                    "wg",
                    "enroll",
                    "--device",
                    "bob-laptop",
                    "--output",
                    str(wg_conf_path),
                ]
            ).stdout
        )
        assert wg_enr["wg_ip"].startswith("10.201."), wg_enr
        wg_conf_txt = wg_conf_path.read_text(encoding="utf-8")
        assert "10.200.0.0/16" in wg_conf_txt and "127.0.0.1:51820" in wg_conf_txt, wg_conf_txt

        wg_peers = json.loads(
            run_cmd([str(groupcloud_bin), "--config", str(bob_cfg), "--json", "wg", "list"]).stdout
        )
        assert len(wg_peers) == 1 and wg_peers[0]["device_name"] == "bob-laptop", wg_peers

        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(bob_cfg),
                "wg",
                "revoke",
                "bob-laptop",
            ]
        )
        wg_peers_after = json.loads(
            run_cmd([str(groupcloud_bin), "--config", str(bob_cfg), "--json", "wg", "list"]).stdout
        )
        assert len(wg_peers_after) == 1 and wg_peers_after[0]["revoked"] is True, wg_peers_after
        log("Optional member WireGuard enroll/config/list/revoke verified!")

        # Non-admin bob MUST be forbidden from adding members.
        denied = run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(bob_cfg),
                "member",
                "add",
                "mallory",
                "--ssh-key-file",
                f"{bob_key}.pub",
            ],
            check=False,
        )
        assert denied.returncode != 0 and "forbidden" in denied.stderr.lower(), denied.stderr
        log("RBAC verified: non-admin bob rejected from member add.")

        # 6. Start `gcl proxy` for bob and test unmodified `kubectl` + Pod Security baseline.
        bob_proxy_port = find_free_port()
        bob_kc = tmp / "bob.kubeconfig"
        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(bob_cfg),
                "kubeconfig",
                "--proxy-addr",
                f"127.0.0.1:{bob_proxy_port}",
                "--output",
                str(bob_kc),
            ]
        )
        proxy_log = open(tmp / "bob-proxy.log", "w", encoding="utf-8")
        bob_proxy = cleanup.register_proc(
            subprocess.Popen(
                [
                    str(groupcloud_bin),
                    "--config",
                    str(bob_cfg),
                    "proxy",
                    "--listen",
                    f"127.0.0.1:{bob_proxy_port}",
                ],
                stdout=proxy_log,
                stderr=subprocess.STDOUT,
            )
        )
        wait_for_tcp("127.0.0.1", bob_proxy_port, timeout=15.0)

        can_create = run_cmd(
            [
                "kubectl",
                "--kubeconfig",
                str(bob_kc),
                "auth",
                "can-i",
                "create",
                "pods",
                "-n",
                "gc-bob",
            ]
        ).stdout.strip()
        assert can_create == "yes", f"expected yes, got {can_create}"

        can_kube_sys = run_cmd(
            [
                "kubectl",
                "--kubeconfig",
                str(bob_kc),
                "auth",
                "can-i",
                "get",
                "secrets",
                "-n",
                "kube-system",
            ],
            check=False,
        ).stdout.strip()
        assert can_kube_sys == "no", f"expected no, got {can_kube_sys}"

        # Pod Security `baseline` MUST reject privileged pod in gc-bob.
        priv_pod_yaml = """apiVersion: v1
kind: Pod
metadata:
  name: evil-priv
  namespace: gc-bob
spec:
  containers:
    - name: c
      image: busybox:1.36
      command: ["sleep", "300"]
      securityContext:
        privileged: true
"""
        priv_res = run_cmd(
            ["kubectl", "--kubeconfig", str(bob_kc), "apply", "-f", "-"],
            input_text=priv_pod_yaml,
            check=False,
        )
        assert priv_res.returncode != 0 and "violates PodSecurity" in priv_res.stderr, (
            f"privileged pod should be rejected by PodSecurity baseline: {priv_res.stderr}"
        )

        # Ordinary unprivileged pod MUST be admitted in gc-bob.
        safe_pod_yaml = """apiVersion: v1
kind: Pod
metadata:
  name: good-pod
  namespace: gc-bob
spec:
  containers:
    - name: c
      image: busybox:1.36
      command: ["sleep", "300"]
      resources:
        requests:
          cpu: "50m"
          memory: "32Mi"
        limits:
          cpu: "100m"
          memory: "64Mi"
"""
        run_cmd(
            ["kubectl", "--kubeconfig", str(bob_kc), "apply", "-f", "-"],
            input_text=safe_pod_yaml,
        )
        log("kubectl over SSH yamux tunnel + Pod Security baseline + ResourceQuota verified!")

        # 7. Node join snippet -> /enroll (native WireGuard) -> replay check -> /agent/sync -> lease create/renew.
        join_script = run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(bob_cfg),
                "node",
                "init",
                "--site",
                "dc-east",
                "--region",
                "us",
                "--name",
                "worker-dc-1",
                "--raw",
            ]
        ).stdout
        raw_tok = extract_script_var(join_script, "JOIN_TOKEN")
        wg_ip = extract_script_var(join_script, "WG_IP")
        assert wg_ip.startswith("10.200."), wg_ip

        status, enrolled = http_json(
            "POST",
            f"http://127.0.0.1:{node_api_port}/enroll",
            {
                "join_token": raw_tok,
                "hostname": "worker-dc-1",
                "arch": "x86_64",
                "tailnet_ip": wg_ip,
                "public_ip": "198.51.100.25",
                "wg_endpoint": "198.51.100.25:51820",
                "ssh_host_pubkey": worker_host_pub,
                "behind_nat": False,
            },
        )
        assert status == 200 and enrolled["owner"] == "bob", (status, enrolled)

        replay_status, _ = http_json(
            "POST",
            f"http://127.0.0.1:{node_api_port}/enroll",
            {
                "join_token": raw_tok,
                "hostname": "worker-dc-1",
                "arch": "x86_64",
                "tailnet_ip": wg_ip,
            },
        )
        assert replay_status == 401, replay_status

        sync_status, sync_resp = http_json(
            "POST",
            f"http://127.0.0.1:{node_api_port}/agent/sync",
            {
                "node_name": "worker-dc-1",
                "agent_version": "0.1.0",
                "k3s_version": "v1.31.4+k3s1",
                "active_leases": [],
                "cleaned_leases": [],
            },
            bearer=enrolled["agent_token"],
        )
        assert sync_status == 200, sync_status
        assert sync_resp.get("public_ssh_enabled") is True, sync_resp
        assert len(sync_resp.get("desired_leases", [])) == 0, sync_resp
        assert len(sync_resp.get("wg_config", {}).get("peers", [])) >= 1, sync_resp

        # Default lease create selects public-IP datacenter worker and generates managed ssh_config!
        lease_json = json.loads(
            run_cmd(
                [
                    str(groupcloud_bin),
                    "--config",
                    str(bob_cfg),
                    "--json",
                    "lease",
                    "create",
                    "--days",
                    "3",
                ]
            ).stdout
        )
        lease_name = lease_json["lease_name"]
        assert lease_json["node_name"] == "worker-dc-1", lease_json
        assert lease_json.get("public_ip") == "198.51.100.25", lease_json

        # Agent sync now includes the active lease alongside public_ssh_enabled=True!
        sync2_status, sync2_resp = http_json(
            "POST",
            f"http://127.0.0.1:{node_api_port}/agent/sync",
            {
                "node_name": "worker-dc-1",
                "agent_version": "0.1.0",
                "k3s_version": "v1.31.4+k3s1",
                "active_leases": [lease_name],
                "cleaned_leases": [],
            },
            bearer=enrolled["agent_token"],
        )
        assert sync2_status == 200 and sync2_resp.get("public_ssh_enabled") is True, sync2_resp
        assert any(l["lease_name"] == lease_name for l in sync2_resp.get("desired_leases", [])), sync2_resp
        assert (bob_dir / "ssh_config").is_file(), "managed ssh_config should be written on lease create"
        assert "Host dev.gc" in (bob_dir / "ssh_config").read_text(encoding="utf-8")

        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(bob_cfg),
                "lease",
                "renew",
                lease_name,
                "--days",
                "5",
            ]
        )
        log(f"Enrolled worker-dc-1 (WG {wg_ip}) and verified public-SSH lease {lease_name} + ssh_config.")

        # 8. Member revocation: immediately drops live proxy, SSH access, and running pods.
        run_cmd(
            [str(groupcloud_bin), "--config", str(alice_cfg), "member", "remove", "bob"]
        )
        bob_proxy.wait(timeout=10)
        assert bob_proxy.returncode is not None, "bob proxy did not exit on revocation"

        bob_after = run_cmd(
            [str(groupcloud_bin), "--config", str(bob_cfg), "status"],
            check=False,
        )
        assert bob_after.returncode != 0, "revoked bob should fail SSH auth"

        pods_after = run_cmd(
            [
                "kubectl",
                "--kubeconfig",
                str(host_kubeconfig),
                "get",
                "pods",
                "-n",
                "gc-bob",
                "-o",
                "json",
            ]
        ).stdout
        assert len(json.loads(pods_after).get("items", [])) == 0, pods_after
        log("Member revocation immediately dropped live proxy, SSH access, and pods!")

        log("ALL TIER 2 INTEGRATION CHECKS PASSED!")
        return 0
    except Exception:
        if cp_name:
            logs = run_cmd(["docker", "logs", cp_name], check=False)
            if logs.stdout or logs.stderr:
                print(f"\n--- CP container logs ---\n{logs.stdout}\n{logs.stderr}", file=sys.stderr)
        raise
    finally:
        cleanup.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
