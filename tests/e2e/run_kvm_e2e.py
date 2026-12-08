#!/usr/bin/env python3
"""Tier 3 E2E test: Rootless QEMU/KVM multi-VM cluster + ephemeral Headscale.

Boots two real Ubuntu 24.04 LTS KVM VMs (cp-1 and worker-1) with NoCloud seed ISOs
over a rootless QEMU SLIRP + multicast L2 LAN, backed by an ephemeral Headscale
container acting as the Tailscale control server.

End-to-end assertions:
1. Zero-Ansible `gcl clu init` generates a secret-free Stage-1 cloud-init zipfile
   which runs on `cp-1`, followed by `gcl clu finish ubuntu@127.0.0.1` over plain
   SSH (Tailscale/Headscale, floating k3s server, groupcloudd, live gateway
   verification gate prior to lockdown, hardened sshd, gc-admin recovery user,
   nftables, unattended-upgrades, groupcloud-agent, and automatic local CLI config).
2. Real `gcl` CLI authenticates as admin `alice` using auto-saved config and adds
   non-admin `bob`.
3. `bob` mints a single-use worker bundle (`gcl node init --site home`), extracts
   `cloud-init.sh`, and runs it verbatim on fresh `worker-1` (hardening, SSH
   disabled, nftables, Tailscale join, `/enroll`, SHA-256 verified `groupcloud-agent`,
   `k3s-agent`).
4. `worker-1` joins k3s Ready with `groupcloud.io/owner=bob` and `groupcloud.io/site=home`.
5. Security invariant: `worker-1` refuses TCP port 22 by default (no SSH listening).
6. Dev lease (`gcl lease create --own --days 1`): `bob` connects via plain `ssh`
   and `scp` over WireGuard to `bob@<worker-tailnet-ip>`, verifies consistent UID and
   that `sudo -n true` fails (non-root).
7. Lease release (`gcl lease release`): `worker-1` closes SSH again (port 22
   refused) and wipes `bob`'s account and home directory.
8. Admin privileged lease (`--admin`): `alice` checks out a privileged lease on `worker-1`,
   runs `sudo id` successfully, verifies `bob` and `/home/bob` are gone, and verifies
   offline lease expiry wipes an expired lease even when `groupcloudd` is stopped.
9. Standing `gc-admin` recovery SSH on `cp-1` still succeeds while `groupcloudd` is stopped.
10. Self-cleaning: tears down QEMU VMs, Headscale container, proxy, and temp dirs on exit
    or SIGINT/SIGTERM.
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
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = Path(os.environ.get("GROUPCLOUD_E2E_CACHE", str(REPO_ROOT / ".e2e-cache")))
VM_IMAGE_URL = os.environ.get(
    "GROUPCLOUD_VM_IMAGE_URL",
    "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
)
VM_IMAGE_NAME = os.environ.get("GROUPCLOUD_VM_IMAGE_NAME", "noble-server-cloudimg-amd64.img")
HEADSCALE_IMAGE = os.environ.get("GROUPCLOUD_HEADSCALE_IMAGE", "headscale/headscale:0.23.0")


def log(msg: str) -> None:
    print(f"[e2e-kvm] {msg}", flush=True)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        text=True,
        input=input_text,
        capture_output=True,
        env=merged,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def wait_for_ssh(
    host: str,
    port: int,
    user: str,
    key_path: Path,
    timeout: float = 180.0,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = run_cmd(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=5",
                "-p",
                str(port),
                "-i",
                str(key_path),
                f"{user}@{host}",
                "true",
            ],
            check=False,
        )
        if res.returncode == 0:
            return
        time.sleep(2.0)
    raise TimeoutError(f"timed out waiting for SSH {user}@{host}:{port}")


def ssh_exec(
    host: str,
    port: int,
    user: str,
    key_path: Path,
    cmd: str,
    *,
    check: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return run_cmd(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=10",
            "-p",
            str(port),
            "-i",
            str(key_path),
            f"{user}@{host}",
            cmd,
        ],
        check=check,
        input_text=input_text,
    )


def ensure_base_image() -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    img_path = CACHE_DIR / VM_IMAGE_NAME
    if img_path.is_file() and img_path.stat().st_size > 50_000_000:
        log(f"Using cached base cloud image {img_path}")
        return img_path
    tmp_dl = img_path.with_suffix(".img.part")
    log(f"Downloading Ubuntu 24.04 LTS cloud image from {VM_IMAGE_URL}...")
    try:
        urllib.request.urlretrieve(VM_IMAGE_URL, tmp_dl)
        tmp_dl.rename(img_path)
    finally:
        if tmp_dl.exists():
            tmp_dl.unlink()
    return img_path


def make_nocloud_iso(
    out_iso: Path,
    *,
    instance_id: str,
    hostname: str,
    lan_ip_cidr: str,
    bootstrap_pubkey: str,
) -> None:
    seed_dir = out_iso.parent / f"seed-{hostname}"
    seed_dir.mkdir(parents=True, exist_ok=True)

    (seed_dir / "meta-data").write_text(
        f"instance-id: {instance_id}\nlocal-hostname: {hostname}\n",
        encoding="utf-8",
    )
    slirp_mac = "52:54:00:66:00:10" if hostname == "cp-1" else "52:54:00:66:00:11"
    lan_mac = "52:54:00:77:00:10" if hostname == "cp-1" else "52:54:00:77:00:11"
    (seed_dir / "network-config").write_text(
        f"""version: 2
ethernets:
  slirp0:
    match:
      macaddress: "{slirp_mac}"
    dhcp4: true
  lan0:
    match:
      macaddress: "{lan_mac}"
    addresses:
      - {lan_ip_cidr}
""",
        encoding="utf-8",
    )
    (seed_dir / "user-data").write_text(
        f"""#cloud-config
hostname: {hostname}
manage_etc_hosts: true
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - {bootstrap_pubkey}
  - name: ubuntu
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - {bootstrap_pubkey}
""",
        encoding="utf-8",
    )

    run_cmd(
        [
            "xorriso",
            "-as",
            "mkisofs",
            "-output",
            str(out_iso),
            "-volid",
            "cidata",
            "-joliet",
            "-rock",
            str(seed_dir),
        ]
    )


class CleanupRegistry:
    """Guarantees every QEMU VM, Headscale container, background process, and temp dir is removed."""

    def __init__(self) -> None:
        self.procs: list[subprocess.Popen[Any]] = []
        self.containers: list[str] = []
        self.temp_dirs: list[Path] = []
        self._cleaned = False

    def register_proc(self, proc: subprocess.Popen[Any]) -> subprocess.Popen[Any]:
        self.procs.append(proc)
        return proc

    def register_container(self, name: str) -> None:
        self.containers.append(name)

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
                    proc.wait(timeout=8)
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
        for d in reversed(self.temp_dirs):
            shutil.rmtree(d, ignore_errors=True)


def spawn_vm(
    cleanup: CleanupRegistry,
    *,
    name: str,
    base_image: Path,
    work_dir: Path,
    seed_iso: Path,
    ssh_fwd_port: int,
    mcast_port: int,
    slirp_mac: str,
    lan_mac: str,
    mem_mb: int,
    cpus: int,
) -> Path:
    disk = work_dir / f"{name}.qcow2"
    run_cmd(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(base_image), str(disk), "15G"])

    serial_log = work_dir / f"{name}-serial.log"
    use_kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    argv = [
        "qemu-system-x86_64",
        "-name",
        f"groupcloud-e2e-{name}",
        "-m",
        str(mem_mb),
        "-smp",
        str(cpus),
        "-display",
        "none",
        "-serial",
        f"file:{serial_log}",
        "-drive",
        f"file={disk},if=virtio,format=qcow2",
        "-drive",
        f"file={seed_iso},media=cdrom,readonly=on",
        "-netdev",
        f"user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_fwd_port}-:22",
        "-device",
        f"virtio-net-pci,netdev=net0,mac={slirp_mac}",
        "-netdev",
        f"socket,id=lan0,mcast=230.0.0.1:{mcast_port},localaddr=127.0.0.1",
        "-device",
        f"virtio-net-pci,netdev=lan0,mac={lan_mac}",
    ]
    if use_kvm:
        argv.extend(["-enable-kvm", "-cpu", "host"])
    else:
        log(f"WARNING: /dev/kvm not accessible; running {name} with TCG emulation (slow)")

    cleanup.register_proc(
        subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    )
    return serial_log


def start_headscale(
    cleanup: CleanupRegistry, work_dir: Path
) -> tuple[str, int, str, str]:
    hs_port = find_free_port()
    hs_dir = work_dir / "headscale"
    hs_cfg_dir = hs_dir / "config"
    hs_data_dir = hs_dir / "data"
    hs_cfg_dir.mkdir(parents=True, exist_ok=True)
    hs_data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(hs_data_dir, 0o777)

    # Minimal local DERPMap required by Headscale 0.23; VMs communicate directly peer-to-peer
    # over the shared QEMU multicast L2 LAN (192.168.77.0/24).
    (hs_cfg_dir / "derp.yaml").write_text(
        """regions:
  900:
    regionid: 900
    regioncode: local
    regionname: LocalE2E
    nodes:
      - name: 900a
        regionid: 900
        hostname: 10.0.2.2
        ipv4: 10.0.2.2
        stunport: 3478
        stunonly: true
""",
        encoding="utf-8",
    )

    # Initial permissive policy (groupcloudd reconciler takes over ACLs once started).
    (hs_cfg_dir / "config.yaml").write_text(
        f"""server_url: http://10.0.2.2:{hs_port}
listen_addr: 0.0.0.0:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: false
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: false
  urls: []
  paths:
    - /etc/headscale/derp.yaml
  auto_update_enabled: false
disable_check_updates: true
ephemeral_node_inactivity_timeout: 30m
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: false
  base_domain: groupcloud.local
policy:
  mode: database
log:
  level: info
""",
        encoding="utf-8",
    )

    hs_name = f"groupcloud-e2e-headscale-{os.getpid()}"
    cleanup.register_container(hs_name)
    log(f"Starting ephemeral Headscale container {hs_name} on 127.0.0.1:{hs_port}...")
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            hs_name,
            "-p",
            f"0.0.0.0:{hs_port}:8080",
            "-v",
            f"{hs_cfg_dir}:/etc/headscale:ro",
            "-v",
            f"{hs_data_dir}:/var/lib/headscale",
            HEADSCALE_IMAGE,
            "serve",
        ]
    )

    # Wait for Headscale CLI readiness.
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        res = run_cmd(["docker", "exec", hs_name, "headscale", "users", "list"], check=False)
        if res.returncode == 0:
            break
        time.sleep(1.0)
    else:
        raise TimeoutError("Headscale did not become ready")

    run_cmd(["docker", "exec", hs_name, "headscale", "users", "create", "groupcloud"])
    api_key = run_cmd(
        ["docker", "exec", hs_name, "headscale", "apikeys", "create", "--expiration", "2h"]
    ).stdout.strip().splitlines()[-1].strip()

    # Apply initial policy declaring tagOwners so preauth keys with tag:groupcloud-cp/node succeed.
    initial_policy = json.dumps(
        {
            "groups": {"group:members": ["groupcloud"], "group:admins": ["groupcloud"]},
            "tagOwners": {
                "tag:groupcloud-cp": ["groupcloud"],
                "tag:groupcloud-node": ["groupcloud"],
            },
            "acls": [
                {
                    "action": "accept",
                    "src": ["tag:groupcloud-cp", "tag:groupcloud-node"],
                    "dst": ["tag:groupcloud-cp:*", "tag:groupcloud-node:*"],
                }
            ],
        }
    )
    req = urllib.request.Request(
        f"http://127.0.0.1:{hs_port}/api/v1/policy",
        data=json.dumps({"policy": initial_policy}).encode("utf-8"),
        method="PUT",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        assert resp.status == 200

    cp_auth_out = run_cmd(
        [
            "docker",
            "exec",
            hs_name,
            "headscale",
            "preauthkeys",
            "create",
            "--user",
            "groupcloud",
            "--tags",
            "tag:groupcloud-cp",
            "--expiration",
            "1h",
            "-o",
            "json",
        ]
    ).stdout
    cp_auth_key = json.loads(cp_auth_out)["key"]
    return hs_name, hs_port, api_key, cp_auth_key


def main() -> int:
    cleanup = CleanupRegistry()

    def _on_signal(signum: int, _frame: Any) -> None:
        log(f"received signal {signum}, cleaning up VMs and containers...")
        cleanup.cleanup()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    try:
        for tool in ("qemu-system-x86_64", "qemu-img", "xorriso", "docker", "kubectl"):
            if shutil.which(tool) is None:
                raise RuntimeError(f"required tool not found in PATH: {tool}")

        # 1. Build Linux binaries.
        log("Building workspace binaries...")
        run_cmd(["cargo", "build", "--workspace"], env={"CARGO_TERM_COLOR": "never"})
        bin_dir = REPO_ROOT / "target" / "debug"
        groupcloud_bin = bin_dir / "gcl"

        base_img = ensure_base_image()
        tmp = cleanup.register_tempdir(Path(tempfile.mkdtemp(prefix="groupcloud-e2e-")))
        os.chmod(tmp, 0o755)

        # 2. Generate ephemeral SSH keys (bootstrap, alice=admin, bob=member).
        boot_key = tmp / "boot_ed25519"
        alice_key = tmp / "alice_ed25519"
        bob_key = tmp / "bob_ed25519"
        for k in (boot_key, alice_key, bob_key):
            run_cmd(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(k)])
        boot_pub = (tmp / "boot_ed25519.pub").read_text(encoding="utf-8").strip()
        alice_pub = (tmp / "alice_ed25519.pub").read_text(encoding="utf-8").strip()

        # 3. Start ephemeral Headscale.
        _hs_name, hs_port, hs_api_key, cp_auth_key = start_headscale(cleanup, tmp)
        hs_vm_url = f"http://10.0.2.2:{hs_port}"

        # 4. Build NoCloud ISOs and boot cp-1 + worker-1 VMs on rootless QEMU KVM.
        cp_ssh_port = find_free_port()
        worker_ssh_port = find_free_port()
        mcast_port = find_free_port()

        cp_iso = tmp / "cp-1-seed.iso"
        worker_iso = tmp / "worker-1-seed.iso"
        make_nocloud_iso(
            cp_iso,
            instance_id="gc-cp-1",
            hostname="cp-1",
            lan_ip_cidr="192.168.77.10/24",
            bootstrap_pubkey=alice_pub,
        )
        make_nocloud_iso(
            worker_iso,
            instance_id="gc-worker-1",
            hostname="worker-1",
            lan_ip_cidr="192.168.77.11/24",
            bootstrap_pubkey=boot_pub,
        )

        log(f"Booting cp-1 (ssh=127.0.0.1:{cp_ssh_port}) and worker-1 (ssh=127.0.0.1:{worker_ssh_port})...")
        cp_serial = spawn_vm(
            cleanup,
            name="cp-1",
            base_image=base_img,
            work_dir=tmp,
            seed_iso=cp_iso,
            ssh_fwd_port=cp_ssh_port,
            mcast_port=mcast_port,
            slirp_mac="52:54:00:66:00:10",
            lan_mac="52:54:00:77:00:10",
            mem_mb=2048,
            cpus=2,
        )
        worker_serial = spawn_vm(
            cleanup,
            name="worker-1",
            base_image=base_img,
            work_dir=tmp,
            seed_iso=worker_iso,
            ssh_fwd_port=worker_ssh_port,
            mcast_port=mcast_port,
            slirp_mac="52:54:00:66:00:11",
            lan_mac="52:54:00:77:00:11",
            mem_mb=1536,
            cpus=2,
        )

        wait_for_ssh("127.0.0.1", cp_ssh_port, "ubuntu", alice_key, timeout=180.0)
        wait_for_ssh("127.0.0.1", worker_ssh_port, "root", boot_key, timeout=180.0)
        log("Both Ubuntu KVM VMs booted and SSH bootstrap ready.")

        # 5. Bootstrap cp-1 using zero-Ansible `gcl clu init` -> Stage-1 cloud-init -> `gcl clu finish`!
        clu_zip = tmp / "groupcloud-clu-init.zip"
        pending_state = tmp / "pending-cluster.json"
        alice_cfg = tmp / "alice.json"
        bob_cfg = tmp / "bob.json"
        ssh_opts = [
            "--ssh-arg=-o",
            "--ssh-arg=StrictHostKeyChecking=no",
            "--ssh-arg=-o",
            "--ssh-arg=UserKnownHostsFile=/dev/null",
        ]

        log("Running `gcl clu init` to produce secret-free Stage-1 cloud-init zip...")
        run_cmd(
            [
                str(groupcloud_bin),
                "--identity",
                str(alice_key),
                "clu",
                "init",
                "--cluster-name",
                "kvm-e2e",
                "--site",
                "datacenter-e2e",
                "--node-name",
                "cp-1",
                "--admin",
                "alice",
                "--email",
                "groupcloud",
                "--ssh-key-file",
                f"{alice_key}.pub",
                "--tailnet-provider",
                "headscale",
                "--tailnet-login-server",
                hs_vm_url,
                "--headscale-api-base",
                hs_vm_url,
                "--headscale-user",
                "groupcloud",
                "--release-base-url",
                "",
                "--output",
                str(clu_zip),
                "--state-file",
                str(pending_state),
                "--non-interactive",
            ]
        )

        with zipfile.ZipFile(clu_zip) as zf:
            assert zf.testzip() is None, "clu init zip CRC check failed"
            assert zf.namelist() == ["cloud-init.sh", "README.txt"], zf.namelist()
            cp_prep_script = zf.read("cloud-init.sh").decode("utf-8")
        assert cp_auth_key not in cp_prep_script, "Stage-1 cloud-init must be secret-free"
        assert hs_api_key not in cp_prep_script, "Stage-1 cloud-init must be secret-free"

        log("Running Stage-1 secret-free cloud-init.sh on cp-1...")
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "ubuntu",
            alice_key,
            "sudo bash -s",
            input_text=cp_prep_script,
        )

        log("Running `gcl clu finish ubuntu@127.0.0.1` (zero Ansible, live gateway check + lockdown)...")
        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(alice_cfg),
                "--gateway",
                "127.0.0.1",
                "--gateway-port",
                str(cp_ssh_port),
                "--identity",
                str(alice_key),
                "clu",
                "finish",
                "ubuntu@127.0.0.1",
                "--port",
                str(cp_ssh_port),
                "--state-file",
                str(pending_state),
                "--local-bin-dir",
                str(bin_dir),
                # Permit the QEMU SLIRP management channel (10.0.2.15:22) so the host
                # test driver can invoke gcl CLI & gc-admin recovery SSH.
                "--extra-ssh-listen",
                "10.0.2.15",
                "--extra-nft-rule",
                "ip saddr 10.0.2.0/24 tcp dport 22 accept",
                "--extra-nft-rule",
                "ip saddr 192.168.77.0/24 accept",
                *ssh_opts,
                "--non-interactive",
            ],
            env={
                "GROUPCLOUD_TAILSCALE_AUTH_KEY": cp_auth_key,
                "GROUPCLOUD_HEADSCALE_API_KEY": hs_api_key,
            },
        )
        log("`gcl clu finish` bootstrapped and locked down cp-1 successfully!")

        # 6. Verify auto-saved alice CLI config works immediately without a separate `gcl init`.
        st_out = run_cmd([str(groupcloud_bin), "--config", str(alice_cfg), "--json", "status"]).stdout
        st_json = json.loads(st_out)
        assert st_json["cluster_name"] == "kvm-e2e", st_json
        assert st_json["caller"] == "alice", st_json

        # Alice adds non-admin member bob.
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
                "--email",
                "groupcloud",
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
                "--port",
                str(cp_ssh_port),
                "--identity",
                str(bob_key),
                *ssh_opts,
            ]
        )

        # 7. Bob runs `gcl node init` to mint a worker zipfile and executes cloud-init.sh on worker-1!
        worker_zip = tmp / "worker-1.zip"
        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(bob_cfg),
                "node",
                "init",
                "--site",
                "home",
                "--region",
                "us",
                "--name",
                "worker-1",
                "--output",
                str(worker_zip),
            ]
        )
        with zipfile.ZipFile(worker_zip) as zf:
            assert zf.testzip() is None, "node init zip CRC check failed"
            assert zf.namelist() == ["cloud-init.sh", "README.txt"], zf.namelist()
            join_script = zf.read("cloud-init.sh").decode("utf-8")
        log("Running rendered join script verbatim on worker-1 (hardening, Tailscale, enroll, k3s-agent)...")
        # Run join script in its own systemd unit so stopping ssh.service in Step 2 never kills it,
        # and tee output to /dev/ttyS0 (worker-1-serial.log) for diagnostics.
        ssh_exec(
            "127.0.0.1",
            worker_ssh_port,
            "root",
            boot_key,
            "cat >/root/join.sh && chmod 0700 /root/join.sh && systemd-run --unit=groupcloud-join --no-block bash -c 'bash /root/join.sh 2>&1 | tee /var/log/groupcloud-join.log /dev/ttyS0'",
            input_text=join_script,
        )

        # Wait for worker-1 to enroll and report Active via groupcloud-agent heartbeat!
        worker_ip = ""
        deadline = time.monotonic() + 240.0
        last_poll_err = ""
        while time.monotonic() < deadline:
            res = run_cmd(
                [str(groupcloud_bin), "--config", str(alice_cfg), "--json", "node", "list"],
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                nodes = json.loads(res.stdout)
                w = next((n for n in nodes if n["node_name"] == "worker-1"), None)
                if w and w["phase"] == "Active" and w["ready"]:
                    worker_ip = w["tailnet_ip"]
                    break
            else:
                err_msg = (res.stderr or res.stdout).strip()
                if err_msg != last_poll_err:
                    log(f"node list poll rc={res.returncode}: {err_msg}")
                    last_poll_err = err_msg
            time.sleep(4.0)
        if not worker_ip:
            raise TimeoutError("worker-1 did not reach Active state within timeout")
        log(f"worker-1 joined tailnet ({worker_ip}) and reached Active state!")

        # Wait for k3s node worker-1 to be Ready and carry owner/site labels!
        deadline = time.monotonic() + 120.0
        while time.monotonic() < deadline:
            k8s_node_out = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                "sudo k3s kubectl get node worker-1 -o json",
                check=False,
            )
            if k8s_node_out.returncode == 0:
                nobj = json.loads(k8s_node_out.stdout)
                labels = nobj.get("metadata", {}).get("labels", {})
                conds = nobj.get("status", {}).get("conditions", [])
                ready = any(c["type"] == "Ready" and c["status"] == "True" for c in conds)
                if ready and labels.get("groupcloud.io/owner") == "bob" and labels.get("groupcloud.io/site") == "home":
                    break
            time.sleep(3.0)
        else:
            raise TimeoutError("worker-1 did not become Ready with owner/site labels in k3s")
        log("k3s confirmed worker-1 is Ready with groupcloud.io/owner=bob and groupcloud.io/site=home!")

        # 8. Invariant check: worker-1 listens on NO SSH port by default!
        probe_closed = ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            f"python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(3); sys.exit(0 if s.connect_ex((\"{worker_ip}\",22))!=0 else 1)'",
        )
        assert probe_closed.returncode == 0
        log("Security invariant verified: worker-1 port 22 is CLOSED by default!")

        # 9. Dev lease: bob checks out a non-root lease on worker-1, connects via plain ssh/scp over WireGuard!
        lease = json.loads(
            run_cmd(
                [
                    str(groupcloud_bin),
                    "--config",
                    str(bob_cfg),
                    "--json",
                    "lease",
                    "create",
                    "--own",
                    "--days",
                    "1",
                ]
            ).stdout
        )
        lease_name = lease["lease_name"]
        bob_uid = lease["uid"]
        log(f"Created dev lease {lease_name} (uid={bob_uid}); waiting for worker-1 sshd activation...")

        # Copy bob's private key temporarily to gc-admin's /tmp on cp-1 so we can test direct WireGuard ssh/scp
        # from cp-1 -> worker-1 over the real tailscale0 WireGuard tunnel.
        bob_priv = bob_key.read_text(encoding="utf-8")
        alice_priv = alice_key.read_text(encoding="utf-8")
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            "umask 077 && cat >/tmp/e2e_bob_key",
            input_text=bob_priv,
        )
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            "umask 077 && cat >/tmp/e2e_alice_key",
            input_text=alice_priv,
        )

        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            res = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i /tmp/e2e_bob_key bob@{worker_ip} 'id -u'",
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip() == str(bob_uid):
                break
            time.sleep(2.0)
        else:
            raise TimeoutError("bob could not SSH into leased worker-1 over WireGuard")

        # Verify bob is NON-ROOT (sudo fails) and scp works!
        sudo_check = ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_bob_key bob@{worker_ip} 'sudo -n true'",
            check=False,
        )
        assert sudo_check.returncode != 0, "non-root dev lease must NOT have sudo!"
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            f"echo hello-groupcloud >/tmp/e2e_test.txt && scp -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_bob_key /tmp/e2e_test.txt bob@{worker_ip}:~/hello.txt",
        )
        log("Direct WireGuard ssh + scp verified for bob (consistent UID, non-root enforced)!")

        # 10. Release bob's lease -> worker-1 closes SSH again and wipes bob's account + files!
        run_cmd([str(groupcloud_bin), "--config", str(bob_cfg), "lease", "release", lease_name])
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            res = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                f"python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(2); sys.exit(0 if s.connect_ex((\"{worker_ip}\",22))!=0 else 1)'",
                check=False,
            )
            if res.returncode == 0:
                break
            time.sleep(2.0)
        else:
            raise TimeoutError("worker-1 did not close SSH after last lease ended")
        log("Last lease ended: worker-1 returned to default SSH-closed state!")

        # 11. Admin privileged lease on worker-1 -> verify sudo works AND bob + /home/bob are completely wiped!
        admin_lease = json.loads(
            run_cmd(
                [
                    str(groupcloud_bin),
                    "--config",
                    str(alice_cfg),
                    "--json",
                    "lease",
                    "create",
                    "--node",
                    "worker-1",
                    "--days",
                    "1",
                    "--admin",
                ]
            ).stdout
        )
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            res = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i /tmp/e2e_alice_key alice@{worker_ip} 'sudo id -u'",
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip() == "0":
                break
            time.sleep(2.0)
        else:
            raise TimeoutError("admin privileged lease did not activate with sudo on worker-1")

        # Confirm bob's account and home directory were wiped on worker-1.
        wipe_check = ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_alice_key alice@{worker_ip} '(! id bob 2>/dev/null) && [ ! -e /home/bob ]'",
        )
        assert wipe_check.returncode == 0
        log("Privileged admin lease verified (sudo=root) and confirmed bob + /home/bob completely wiped!")

        # 12. Offline lease expiry + standing gc-admin recovery SSH while groupcloudd is stopped!
        # Rewrite alice's lease expiry in worker-1's local leases.json to the past, stop groupcloudd on cp-1,
        # and verify worker-1's offline watchdog wipes alice and closes port 22 WITHOUT the control plane!
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            "sudo systemctl stop groupcloudd",
        )
        # Standing gc-admin SSH on cp-1 MUST still work while groupcloudd is down!
        recovery = ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            "whoami",
        )
        assert recovery.stdout.strip() == "gc-admin"
        log("Standing gc-admin recovery SSH verified while groupcloudd is stopped!")

        # Fast-forward lease expiration in worker-1's local cache and restart groupcloud-agent while CP is offline.
        expire_cmd = (
            "sudo jq '.active |= with_entries(.value.expires_at = \"2020-01-01T00:00:00Z\")' "
            "/var/lib/groupcloud/leases.json >/tmp/expired-leases.json && "
            "sudo mv /tmp/expired-leases.json /var/lib/groupcloud/leases.json && "
            "sudo chmod 0600 /var/lib/groupcloud/leases.json && "
            "sudo systemctl restart --no-block groupcloud-agent"
        )
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_alice_key alice@{worker_ip} bash -s",
            input_text=expire_cmd + "\n",
        )
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            res = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                f"python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(2); sys.exit(0 if s.connect_ex((\"{worker_ip}\",22))!=0 else 1)'",
                check=False,
            )
            if res.returncode == 0:
                break
            time.sleep(2.0)
        else:
            raise TimeoutError("worker-1 offline watchdog did not expire lease & close SSH while CP was down")
        log("Offline lease expiry verified: worker-1 wiped expired lease and closed SSH while CP was stopped!")

        # Clean up temporary keys on cp-1.
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            "rm -f /tmp/e2e_bob_key /tmp/e2e_alice_key /tmp/e2e_test.txt",
            check=False,
        )
        log(f"ALL TIER 3 KVM + HEADSCALE E2E CHECKS PASSED! (admin_lease={admin_lease['lease_name']})")
        return 0
    except Exception:
        # Best-effort diagnostic dump before cleanup tears down the VMs.
        try:
            for label, p in (("worker-1 serial tail", worker_serial), ("cp-1 serial tail", cp_serial)):
                if p.exists():
                    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[-60:]
                    print(f"\n--- {label} ---\n" + "\n".join(lines), file=sys.stderr)
            for user, key in (("gc-admin", alice_key), ("root", boot_key)):
                diag = ssh_exec(
                    "127.0.0.1",
                    cp_ssh_port,
                    user,
                    key,
                    "sudo journalctl -u ssh -u groupcloudd -u groupcloud-agent -n 40 --no-pager 2>&1 || true",
                    check=False,
                )
                if diag.returncode == 0 and diag.stdout.strip():
                    print(f"\n--- cp-1 journalctl ({user}) ---\n{diag.stdout}", file=sys.stderr)
                    break
            hs_nodes = run_cmd(["docker", "exec", _hs_name, "headscale", "nodes", "list"], check=False)
            if hs_nodes.stdout:
                print(f"\n--- headscale nodes ---\n{hs_nodes.stdout}", file=sys.stderr)
        except Exception:  # noqa: BLE001
            pass
        raise
    finally:
        cleanup.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
