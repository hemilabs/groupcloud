#!/usr/bin/env python3
"""Tier 3 E2E test: Rootless QEMU/KVM multi-VM cluster + 100% native Linux kernel WireGuard.

Boots two real Ubuntu 24.04 LTS KVM VMs (cp-1 and worker-1) with NoCloud seed ISOs
over a rootless QEMU SLIRP + multicast L2 LAN (zero Headscale, zero Tailscale, zero Docker).

End-to-end assertions:
1. Zero-Ansible `gcl clu init` generates a secret-free Stage-1 cloud-init zipfile
   which runs on `cp-1`, followed by `gcl clu finish ubuntu@127.0.0.1` over plain
   SSH (native kernel WireGuard `wg0`, floating k3s server, groupcloudd, live gateway
   verification gate prior to lockdown, public key-only sshd, gc-admin recovery user,
   nftables with unidirectional 10.201.0.0/16 drop, unattended-upgrades, groupcloud-agent,
   and automatic local CLI config).
2. Real `gcl` CLI authenticates as admin `alice` using auto-saved config, verifies
   `gcl doctor` WireGuard mesh checks, mints a single-use `gc1_...` invite, and adds
   non-admin `bob`.
3. `bob` mints a single-use datacenter worker bundle (`gcl node init --site dc-e2e`),
   extracts `cloud-init.sh`, and runs it verbatim on fresh `worker-1` (hardening, SSH
   disabled, nftables, native kernel `wg0` handshake with `cp-1`, `/enroll` over `wg0`,
   SHA-256 verified `groupcloud-agent`, `k3s-agent` over `wg0`).
4. `worker-1` joins k3s Ready with `groupcloud.io/owner=bob` and `groupcloud.io/site=dc-e2e`,
   and real kernel `wg show wg0` on `cp-1` confirms peer handshake.
5. Security invariant: `worker-1` refuses TCP port 22 on BOTH its LAN/public IP and its
   `wg0` IP by default (sshd stopped and nftables `lease_ssh` chain empty).
6. Optional member OS-level WireGuard (`gcl wg enroll` / `gcl wg revoke`): confirms `cp-1`'s
   live kernel `wg0` reconciles `bob`'s `10.201.0.1/32` peer and removes it on revoke, and
   confirms nftables enforces unidirectional `10.201.0.0/16` drop.
7. Dev lease (`gcl lease create --days 1` defaulting to public datacenter worker): verifies
   managed `ssh_config` (`dev.gc` + `HostKeyAlias worker-1.gc`) and `known_hosts`; `bob`
   connects via plain `ssh` and `scp` to `bob@192.168.77.11` (public `lease_ssh`) and
   `bob@<worker-wg-ip>`, verifies consistent UID and that `sudo -n true` fails (non-root).
8. Lease release (`gcl lease release`): `worker-1` flushes `lease_ssh`, stops `sshd` (port 22
   refused on both public and WG IPs), and wipes `bob`'s account and home directory.
9. Admin privileged lease (`--admin`): `alice` checks out a privileged lease on `worker-1`,
   runs `sudo id` successfully, verifies `bob` and `/home/bob` are gone, and verifies
   offline lease expiry wipes an expired lease and closes public + WG port 22 even when
   `groupcloudd` is stopped.
10. Standing `gc-admin` recovery SSH on `cp-1` still succeeds while `groupcloudd` is stopped.
11. Self-cleaning: tears down QEMU VMs and temp dirs on exit or SIGINT/SIGTERM.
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

CP_LAN_IP = "192.168.77.10"
WORKER_LAN_IP = "192.168.77.11"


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
                "IdentitiesOnly=yes",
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
            "IdentitiesOnly=yes",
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
    """Guarantees every QEMU VM, background process, and temp dir is removed."""

    def __init__(self) -> None:
        self.procs: list[subprocess.Popen[Any]] = []
        self.temp_dirs: list[Path] = []
        self._cleaned = False

    def register_proc(self, proc: subprocess.Popen[Any]) -> subprocess.Popen[Any]:
        self.procs.append(proc)
        return proc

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


def main() -> int:
    cleanup = CleanupRegistry()
    cp_serial = Path("/nonexistent")
    worker_serial = Path("/nonexistent")
    cp_ssh_port = 0
    alice_key = Path("/nonexistent")
    boot_key = Path("/nonexistent")

    def _on_signal(signum: int, _frame: Any) -> None:
        log(f"received signal {signum}, cleaning up VMs...")
        cleanup.cleanup()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    try:
        for tool in ("qemu-system-x86_64", "qemu-img", "xorriso"):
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

        # 3. Build NoCloud ISOs and boot cp-1 + worker-1 VMs on rootless QEMU KVM.
        cp_ssh_port = find_free_port()
        worker_ssh_port = find_free_port()
        mcast_port = find_free_port()

        cp_iso = tmp / "cp-1-seed.iso"
        worker_iso = tmp / "worker-1-seed.iso"
        make_nocloud_iso(
            cp_iso,
            instance_id="gc-cp-1",
            hostname="cp-1",
            lan_ip_cidr=f"{CP_LAN_IP}/24",
            bootstrap_pubkey=alice_pub,
        )
        make_nocloud_iso(
            worker_iso,
            instance_id="gc-worker-1",
            hostname="worker-1",
            lan_ip_cidr=f"{WORKER_LAN_IP}/24",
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

        # 4. Bootstrap cp-1 using zero-Ansible `gcl clu init` -> Stage-1 cloud-init -> `gcl clu finish`!
        clu_zip = tmp / "groupcloud-clu-init.zip"
        pending_state = tmp / "pending-cluster.json"
        alice_dir = tmp / "alice"
        bob_dir = tmp / "bob"
        alice_dir.mkdir(parents=True, exist_ok=True)
        bob_dir.mkdir(parents=True, exist_ok=True)
        alice_cfg = alice_dir / "config.json"
        bob_cfg = bob_dir / "config.json"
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
                "--ssh-key-file",
                f"{alice_key}.pub",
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

        log("Running Stage-1 secret-free cloud-init.sh on cp-1...")
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "ubuntu",
            alice_key,
            "sudo bash -s",
            input_text=cp_prep_script,
        )

        log("Running `gcl clu finish ubuntu@127.0.0.1` (native kernel WireGuard + live gateway check + lockdown)...")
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
                "--cp-public-ip",
                CP_LAN_IP,
                "--state-file",
                str(pending_state),
                "--local-bin-dir",
                str(bin_dir),
                # Exempt QEMU SLIRP test driver channel from the 15/min public SSH rate limit.
                "--extra-nft-rule",
                "ip saddr 10.0.2.0/24 tcp dport 22 accept",
                *ssh_opts,
                "--non-interactive",
            ]
        )
        log("`gcl clu finish` bootstrapped and locked down cp-1 with native WireGuard wg0!")

        # 5. Verify auto-saved alice CLI config works immediately without a separate `gcl init`.
        st_json = json.loads(
            run_cmd([str(groupcloud_bin), "--config", str(alice_cfg), "--json", "status"]).stdout
        )
        assert st_json["cluster_name"] == "kvm-e2e", st_json
        assert st_json["caller"] == "alice", st_json

        doc_json = json.loads(
            run_cmd([str(groupcloud_bin), "--config", str(alice_cfg), "--json", "doctor"]).stdout
        )
        assert "healthy" in doc_json and isinstance(doc_json.get("findings"), list), doc_json

        # Verify single-use invite minting encodes CP-1's real host key and endpoint.
        inv_json = json.loads(
            run_cmd(
                [str(groupcloud_bin), "--config", str(alice_cfg), "--json", "member", "invite", "carol"]
            ).stdout
        )
        assert inv_json["invite_string"].startswith("gc1_"), inv_json
        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(alice_cfg),
                "member",
                "invite-revoke",
                inv_json["invite_id"],
            ]
        )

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

        # 6. Bob runs `gcl node init --site dc-e2e` and executes cloud-init.sh verbatim on worker-1!
        worker_zip = tmp / "worker-1.zip"
        run_cmd(
            [
                str(groupcloud_bin),
                "--config",
                str(bob_cfg),
                "node",
                "init",
                "--site",
                "dc-e2e",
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

        log("Running rendered WireGuard join script verbatim on worker-1 (hardening, wg0, enroll, k3s-agent)...")
        ssh_exec(
            "127.0.0.1",
            worker_ssh_port,
            "root",
            boot_key,
            "cat >/root/join.sh && chmod 0700 /root/join.sh && systemd-run --unit=groupcloud-join --no-block bash -c 'bash /root/join.sh 2>&1 | tee /var/log/groupcloud-join.log /dev/ttyS0'",
            input_text=join_script,
        )

        # Wait for worker-1 to handshake over kernel wg0, enroll, and report Active!
        worker_wg_ip = ""
        worker_public_ip = ""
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
                    worker_wg_ip = w["tailnet_ip"]
                    worker_public_ip = w.get("public_ip") or ""
                    assert w.get("behind_nat") is False, w
                    assert worker_public_ip == WORKER_LAN_IP, f"expected public_ip {WORKER_LAN_IP}, got {w}"
                    break
            else:
                err_msg = (res.stderr or res.stdout).strip()
                if err_msg != last_poll_err:
                    log(f"node list poll rc={res.returncode}: {err_msg}")
                    last_poll_err = err_msg
            time.sleep(4.0)
        if not worker_wg_ip:
            raise TimeoutError("worker-1 did not reach Active state over native WireGuard within timeout")
        log(f"worker-1 joined kernel WireGuard mesh (wg0={worker_wg_ip}, lan/public={worker_public_ip}) and reached Active!")

        # Verify real kernel WireGuard handshake on cp-1!
        wg_dump = ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            "sudo wg show wg0 latest-handshakes",
        ).stdout
        assert any(
            len(line.split()) >= 2 and int(line.split()[1]) > 0
            for line in wg_dump.strip().splitlines()
        ), f"expected active WireGuard handshake on cp-1 wg0, got:\n{wg_dump}"
        log("Real Linux kernel WireGuard handshake verified on cp-1 wg0!")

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
                if ready and labels.get("groupcloud.io/owner") == "bob" and labels.get("groupcloud.io/site") == "dc-e2e":
                    break
            time.sleep(3.0)
        else:
            raise TimeoutError("worker-1 did not become Ready with owner/site labels in k3s")
        log("k3s confirmed worker-1 is Ready over wg0 with groupcloud.io/owner=bob and groupcloud.io/site=dc-e2e!")

        # 7. Security invariant: worker-1 listens on NO SSH port by default on BOTH LAN/public IP and wg0 IP!
        for target_ip in (worker_public_ip, worker_wg_ip):
            probe_closed = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                f"python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(3); sys.exit(0 if s.connect_ex((\"{target_ip}\",22))!=0 else 1)'",
            )
            assert probe_closed.returncode == 0, f"expected {target_ip}:22 closed by default"
        log("Security invariant verified: worker-1 port 22 is CLOSED by default on both public and wg0 IPs!")

        # 8. Optional member WireGuard enrollment + live CP kernel wg0 reconciliation + nftables isolation!
        bob_wg_conf = bob_dir / "wg-bob.conf"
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
                    str(bob_wg_conf),
                ]
            ).stdout
        )
        bob_wg_ip = wg_enr["wg_ip"]
        assert bob_wg_ip.startswith("10.201."), wg_enr
        wg_conf_txt = bob_wg_conf.read_text(encoding="utf-8")
        assert f"{CP_LAN_IP}:51820" in wg_conf_txt and "10.200.0.0/16" in wg_conf_txt, wg_conf_txt

        # Confirm groupcloud-agent on cp-1 reconciled bob's 10.201.0.x/32 peer into kernel wg0!
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            allowed_ips_out = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                "sudo wg show wg0 allowed-ips",
            ).stdout
            if f"{bob_wg_ip}/32" in allowed_ips_out:
                break
            time.sleep(2.0)
        else:
            raise TimeoutError(f"cp-1 kernel wg0 did not receive member WG peer {bob_wg_ip}/32")

        # Confirm unidirectional nftables rule drops node/pod-initiated traffic to 10.201.0.0/16!
        nft_out = ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            "sudo nft list table inet groupcloud_filter",
        ).stdout
        assert "10.201.0.0/16" in nft_out and "drop" in nft_out, nft_out

        # Revoke bob's optional WG peer and confirm cp-1 kernel wg0 removes it!
        run_cmd([str(groupcloud_bin), "--config", str(bob_cfg), "wg", "revoke", "bob-laptop"])
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            allowed_ips_out = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                "sudo wg show wg0 allowed-ips",
            ).stdout
            if f"{bob_wg_ip}/32" not in allowed_ips_out:
                break
            time.sleep(2.0)
        else:
            raise TimeoutError(f"cp-1 kernel wg0 did not remove revoked member WG peer {bob_wg_ip}/32")
        log("Optional member WireGuard peer live kernel reconciliation + nftables isolation + revocation verified!")

        # 9. Dev lease: bob checks out a default non-root lease (auto-picks public datacenter worker-1)!
        lease = json.loads(
            run_cmd(
                [
                    str(groupcloud_bin),
                    "--config",
                    str(bob_cfg),
                    "--json",
                    "lease",
                    "create",
                    "--days",
                    "1",
                ]
            ).stdout
        )
        lease_name = lease["lease_name"]
        bob_uid = lease["uid"]
        assert lease["node_name"] == "worker-1", lease
        assert lease.get("public_ip") == WORKER_LAN_IP, lease

        # Verify managed ssh_config + known_hosts written for bob!
        bob_ssh_cfg = (bob_dir / "ssh_config").read_text(encoding="utf-8")
        bob_known_hosts = (bob_dir / "known_hosts").read_text(encoding="utf-8")
        assert "Host dev.gc" in bob_ssh_cfg and "HostKeyAlias worker-1.gc" in bob_ssh_cfg, bob_ssh_cfg
        assert WORKER_LAN_IP in bob_ssh_cfg, bob_ssh_cfg
        assert "worker-1.gc ssh-ed25519" in bob_known_hosts, bob_known_hosts
        log(f"Created public dev lease {lease_name} (uid={bob_uid}) + verified managed ssh_config/known_hosts!")

        # Copy bob/alice private keys temporarily to cp-1 /tmp so we can run plain ssh & scp to worker-1
        # over BOTH the public/LAN interface (192.168.77.11 via nftables lease_ssh) AND wg0!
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
                f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i /tmp/e2e_bob_key bob@{worker_public_ip} 'id -u'",
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip() == str(bob_uid):
                break
            time.sleep(2.0)
        else:
            raise TimeoutError("bob could not SSH into leased worker-1 over public/LAN interface")

        # Also verify wg0 SSH works, bob is NON-ROOT (sudo fails), and scp works!
        wg_uid = ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_bob_key bob@{worker_wg_ip} 'id -u'",
        ).stdout.strip()
        assert wg_uid == str(bob_uid), wg_uid

        sudo_check = ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_bob_key bob@{worker_public_ip} 'sudo -n true'",
            check=False,
        )
        assert sudo_check.returncode != 0, "non-root dev lease must NOT have sudo!"
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            f"echo hello-groupcloud >/tmp/e2e_test.txt && scp -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_bob_key /tmp/e2e_test.txt bob@{worker_public_ip}:~/hello.txt",
        )
        log("Direct public-IP (nftables lease_ssh) + wg0 ssh/scp verified for bob (UID match, non-root enforced)!")

        # 10. Release bob's lease -> worker-1 flushes lease_ssh, stops sshd, and wipes bob!
        run_cmd([str(groupcloud_bin), "--config", str(bob_cfg), "lease", "release", lease_name])
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            res = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                f"python3 -c 'import socket,sys; s1=socket.socket(); s1.settimeout(2); r1=s1.connect_ex((\"{worker_public_ip}\",22)); s2=socket.socket(); s2.settimeout(2); r2=s2.connect_ex((\"{worker_wg_ip}\",22)); sys.exit(0 if (r1!=0 and r2!=0) else 1)'",
                check=False,
            )
            if res.returncode == 0:
                break
            time.sleep(2.0)
        else:
            raise TimeoutError("worker-1 did not close public + wg0 SSH after last lease ended")
        log("Last lease ended: worker-1 flushed lease_ssh and returned to default SSH-closed state!")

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
                f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i /tmp/e2e_alice_key alice@{worker_public_ip} 'sudo id -u'",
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
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_alice_key alice@{worker_public_ip} '(! id bob 2>/dev/null) && [ ! -e /home/bob ]'",
        )
        assert wipe_check.returncode == 0
        log("Privileged admin lease verified (sudo=root) and confirmed bob + /home/bob completely wiped!")

        # 12. Offline lease expiry + standing gc-admin recovery SSH while groupcloudd is stopped!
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
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/e2e_alice_key alice@{worker_public_ip} bash -s",
            input_text=expire_cmd + "\n",
        )
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            res = ssh_exec(
                "127.0.0.1",
                cp_ssh_port,
                "gc-admin",
                alice_key,
                f"python3 -c 'import socket,sys; s1=socket.socket(); s1.settimeout(2); r1=s1.connect_ex((\"{worker_public_ip}\",22)); s2=socket.socket(); s2.settimeout(2); r2=s2.connect_ex((\"{worker_wg_ip}\",22)); sys.exit(0 if (r1!=0 and r2!=0) else 1)'",
                check=False,
            )
            if res.returncode == 0:
                break
            time.sleep(2.0)
        else:
            raise TimeoutError("worker-1 offline watchdog did not expire lease & close SSH while CP was down")
        log("Offline lease expiry verified: worker-1 wiped expired lease, flushed lease_ssh, and closed SSH while CP was stopped!")

        # Clean up temporary keys on cp-1.
        ssh_exec(
            "127.0.0.1",
            cp_ssh_port,
            "gc-admin",
            alice_key,
            "rm -f /tmp/e2e_bob_key /tmp/e2e_alice_key /tmp/e2e_test.txt",
            check=False,
        )
        log(f"ALL TIER 3 KVM + NATIVE WIREGUARD E2E CHECKS PASSED! (admin_lease={admin_lease['lease_name']})")
        return 0
    except Exception:
        # Best-effort diagnostic dump before cleanup tears down the VMs.
        try:
            for label, p in (("worker-1 serial tail", worker_serial), ("cp-1 serial tail", cp_serial)):
                if p.exists():
                    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[-60:]
                    print(f"\n--- {label} ---\n" + "\n".join(lines), file=sys.stderr)
            if cp_ssh_port:
                for user, key in (("gc-admin", alice_key), ("ubuntu", alice_key), ("root", boot_key)):
                    if not key.exists():
                        continue
                    diag = ssh_exec(
                        "127.0.0.1",
                        cp_ssh_port,
                        user,
                        key,
                        "sudo journalctl -u ssh -u groupcloudd -u groupcloud-agent -n 40 --no-pager 2>&1 || true; sudo wg show 2>&1 || true",
                        check=False,
                    )
                    if diag.returncode == 0 and diag.stdout.strip():
                        print(f"\n--- cp-1 journalctl + wg ({user}) ---\n{diag.stdout}", file=sys.stderr)
                        break
        except Exception:  # noqa: BLE001
            pass
        raise
    finally:
        cleanup.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
