//! groupcloud control-plane daemon library: state store, reconcilers, node API,
//! OpenSSH gateway, and Kubernetes user-impersonation proxy.

pub mod gateway;
pub mod join_script;
pub mod k8s_proxy;
pub mod node_api;
pub mod service;
pub mod store;
