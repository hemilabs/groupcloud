# AGENTS.md — Development Guide & Standard Process

This document records the repository's **Standard Development Process**, architectural conventions, and operational guardrails for humans and coding agents working on `groupcloud`.

## Standard Development Process

Follow this discipline for every non-trivial change:

1. **Scope & Design Upfront**
   - Clarify ambiguous requirements and architectural trade-offs before writing code.
   - Keep `DESIGN.md` as the source of truth for high-level architecture, invariants, and accepted trade-offs.

2. **Plan Across Logical Phases**
   - Break work into ordered, verifiable phases where each phase delivers a cohesive, testable slice.
   - Defer out-of-scope components behind clean trait/interface boundaries rather than hard-coding shortcuts.

3. **Single `updates` Branch & Bisectable Commits**
   - Commit a single sequential stream of small, logical, bisectable, testable commits on the `updates` branch. Do **not** create ad-hoc feature branches.
   - Never amend commits.
   - Every commit must compile, pass all configured linters, and pass tests.
   - Write detailed commit messages: concise first-line summary, blank line, and a thorough body covering what changed, why, key design details/edge cases, and verification performed.

4. **Strict Linting & Thorough Validation**
   - Enable strict compiler/linter checks across every language in the repo:
     - Rust: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`
     - Shell: `shellcheck` on all scripts/templates
     - Ansible: `ansible-lint` and `ansible-playbook --syntax-check`
     - Python3: `python3 -m py_compile` and strict typing/error handling
   - Validate changes across all applicable test tiers (Tier 1 unit/lint, Tier 2 k3s+SSH integration, Tier 3 rootless QEMU/KVM + Headscale E2E).

5. **Clean Up After Yourself (Code & Scripts Included)**
   - Never leave untracked temp files, stray VMs, dangling containers, orphan background processes, or dirty working trees behind.
   - Every script, test harness, and runtime daemon **must clean up after itself** using RAII/`Drop` (Rust), `try`/`finally` + signal handlers (Python3), or `trap` (bash).
   - Lease teardown must work reliably even when a node is completely offline from the control plane.

6. **Pre-Push Fresh-Eyes Self-Review**
   - Before pushing `updates` or opening a PR to `main`, review the full `main..updates` diff with fresh eyes and fix every fair finding.
   - Only push or open PRs with explicit user approval.
   - Never create `CHANGELOG`, `NEWS`, `HISTORY`, or release-notes files; git history is the changelog.

## Language & Repository Conventions

- **Rust** for all core binaries (`groupcloud`, `groupcloudd`, `groupcloud-agent`) and shared libraries (`groupcloud-types`, `groupcloud-tailnet`).
- **Python 3** for developer/CI orchestration and test scripts (e.g., KVM + Headscale E2E harness).
- **Bash** only where required for POSIX/cloud-init node bootstrapping (`scripts/`), always `set -euo pipefail` and `shellcheck`-clean.
- **Ansible** for control-plane bootstrap, host configuration, and upgrades (`ansible/`).

## Core Security Invariants (Never Regress)

- Only ports 80/443 on designated ingress nodes face the public internet; everything else is tailnet-only.
- Member devices reach nodes/CP over the tailnet; nodes and pods cannot open connections to member devices.
- Workers listen on no SSH port by default; SSH runs on `<tailscale-ip>:22` only while active leases exist and only for leased accounts.
- Control-plane nodes accept only the restricted `groupcloud` OpenSSH gateway (`AuthorizedKeysCommand` + `ForceCommand` + `restrict`) plus standing `gc-admin` recovery SSH backed by a static synced keys file (and any active leases).
- Member pods run under Pod Security `baseline` (no `privileged`, `hostNetwork`, `hostPID`, `hostIPC`, `hostPath`) and per-member `ResourceQuota`; only admins may run privileged/host pods.
- Expired leases leave no running processes, sudoers rules, SSH keys, accounts, or local user files on the box, even if disconnected from the control plane.
- Member revocation terminates access, leases, and workloads immediately.
