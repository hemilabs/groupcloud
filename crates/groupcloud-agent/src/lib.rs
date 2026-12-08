//! `groupcloud-agent` per-node daemon library: lease provisioning, offline expiry watchdog,
//! sshd lifecycle management, control-plane admin key sync, and verified upgrades.

pub mod config;
pub mod os;
pub mod reconciler;
