# AGENTS.md — development guide and standard process

This document records the repository's standard development process,
architectural conventions, and operational guardrails for humans and coding
agents working on `groupcloud`.

## Standard development process

Follow this discipline for every non-trivial change:

1. **Scope and design upfront:**
   - Clarify ambiguous requirements and architectural trade-offs before
     writing code.
   - Keep [`DESIGN.md`](DESIGN.md) as the source of truth for high-level
     architecture, invariants, and accepted trade-offs.

2. **Plan across logical phases:**
   - Break work into ordered, verifiable phases where each phase delivers a
     cohesive, testable slice.
   - Defer out-of-scope components behind clean trait or interface boundaries
     rather than hard-coding shortcuts.

3. **Single `updates` branch and bisectable commits:**
   - Commit a single sequential stream of small, logical, bisectable, testable
     commits on the `updates` branch. Do not create ad-hoc feature branches.
   - Never amend commits.
   - Ensure every commit compiles, passes all configured linters, and passes
     tests.
   - Write detailed commit messages: a concise first-line summary, a blank
     line, and a thorough body covering what changed, why, key design details
     or edge cases, and verification performed.

4. **Strict linting and thorough validation:**
   - Enable strict compiler and linter checks across every language in the
     repository:
     - Rust: `cargo fmt --check`,
       `cargo clippy --workspace --all-targets -- -D warnings`,
       `cargo test --workspace`
     - Shell: `shellcheck` on all scripts and templates
     - Ansible: `ansible-lint` and `ansible-playbook --syntax-check`
     - Python 3: `python3 -m py_compile` and strict typing and error handling
   - Validate changes across all applicable test tiers (Tier 1 unit and lint,
     Tier 2 `k3s` + SSH integration, Tier 3 rootless QEMU/KVM + native
     WireGuard E2E).

5. **Clean up after yourself:**
   - Never leave untracked temporary files, stray VMs, dangling containers,
     orphan background processes, or dirty working trees behind.
   - Every script, test harness, and runtime daemon must clean up after itself
     using RAII/`Drop` (Rust), `try`/`finally` plus signal handlers
     (Python 3), or `trap` (bash).
   - Lease teardown must work reliably even when a node is completely offline
     from the control plane.

6. **Pre-push fresh-eyes self-review:**
   - Before pushing `updates` or opening a PR to `main`, review the full
     `main..updates` diff with fresh eyes and fix every fair finding.
   - Push or open PRs only with explicit user approval.
   - Never create `CHANGELOG`, `NEWS`, `HISTORY`, or release-notes files; git
     history is the changelog.

## Language and repository conventions

- **Rust:** Core binaries (`gcl`, `groupcloudd`, `groupcloud-agent`)
  and shared libraries (`groupcloud-types`, `groupcloud-wg`).
- **Python 3:** Developer and CI orchestration and test scripts (for example,
  the KVM + native WireGuard E2E harness).
- **Bash:** Only where required for POSIX or cloud-init node bootstrapping
  (`scripts/`), always `set -euo pipefail` and `shellcheck`-clean.
- **Ansible:** Control-plane bootstrap, host configuration, and HA upgrades
  (`ansible/`).

## Core security invariants

Never regress any of these invariants:

- Only ports 80/443 on designated ingress nodes, UDP `51820` (WireGuard),
  rate-limited key-only TCP `22` on control-plane nodes, and temporary
  rate-limited key-only TCP `22` on leased public datacenter workers face the
  public internet; `k3s` API (`6443`), internal node API (`8443`), and etcd
  (`2379`/`2380`) stay on the cluster `wg0` mesh only.
- Optional member WireGuard peers (`10.201.0.0/16`) may reach only cluster
  nodes (`10.200.0.0/16`), excluding internal cluster ports (`6443`, `8443`,
  `2379`/`2380`, `10250`, `8472/udp`); `nftables` drops non-cluster forwarded
  traffic from `10.201.0.0/16` and drops connections initiated by cluster nodes
  or pods toward `10.201.0.0/16`.
- Workers listen on no SSH port by default (`sshd` stopped and `nftables`
  `lease_ssh` chain empty). Public datacenter workers open rate-limited
  key-only TCP/22 only while active leases exist and only for leased accounts;
  home/NAT workers bind `sshd` strictly to `<wg0-ip>:22` while leased.
- Control-plane nodes accept only the restricted `groupcloud` OpenSSH gateway
  (`AuthorizedKeysCommand` + `ForceCommand` + `restrict`, key-only) plus
  standing `gc-admin` recovery SSH backed by a static synced keys file (and
  any active leases).
- Member pods run under Pod Security `baseline` (no `privileged`,
  `hostNetwork`, `hostPID`, `hostIPC`, or `hostPath`) and per-member
  `ResourceQuota`; only admins may run privileged or host-scoped pods.
- Expired leases leave no running processes, sudoers rules, SSH keys,
  accounts, or local user files on the box, and flush `lease_ssh` / stop
  `sshd`, even if disconnected from the control plane.
- Member revocation terminates proxy sessions, SSH access, WireGuard peers,
  leases, and workloads immediately.
