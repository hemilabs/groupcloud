use base64::Engine;
use groupcloud_types::{NodeRole, ValidationError};

const JOIN_SCRIPT_TEMPLATE: &str = include_str!("../../../scripts/join.sh.tmpl");

/// Parameters substituted into the single-use `WireGuard` cloud-init join script.
#[derive(Debug, Clone)]
pub struct JoinScriptParams<'a> {
    pub owner: &'a str,
    pub role: NodeRole,
    pub site: &'a str,
    pub wg_private_key: &'a str,
    pub wg_ip: &'a str,
    pub wg_port: u16,
    pub node_wg_subnet: &'a str,
    pub member_wg_subnet: &'a str,
    /// Pre-rendered `[Peer]` blocks for all control-plane `WireGuard` endpoints.
    pub cp_peers_conf: &'a str,
    pub join_token: &'a str,
    pub enroll_url: &'a str,
    pub node_name_hint: Option<&'a str>,
    pub k3s_install_url: &'a str,
}

/// Validates that a substituted shell single-quoted parameter contains no single quotes or newlines.
fn check_shell_safe(field: &str, value: &str) -> Result<(), ValidationError> {
    if value.contains('\'') || value.contains('\n') || value.contains('\r') || value.contains('\0')
    {
        return Err(ValidationError::InvalidSshKey(format!(
            "unsafe character in join script field '{field}'"
        )));
    }
    Ok(())
}

/// Renders a single-use, self-cleaning bash/cloud-init `WireGuard` join script.
pub fn render_join_script(params: &JoinScriptParams<'_>) -> Result<String, ValidationError> {
    let hint = params.node_name_hint.unwrap_or("");
    let role_str = params.role.as_label_value();
    let wg_port_str = params.wg_port.to_string();
    let cp_peers_b64 = base64::engine::general_purpose::STANDARD.encode(params.cp_peers_conf);

    for (name, val) in [
        ("owner", params.owner),
        ("role", role_str),
        ("site", params.site),
        ("wg_private_key", params.wg_private_key),
        ("wg_ip", params.wg_ip),
        ("wg_port", &wg_port_str),
        ("node_wg_subnet", params.node_wg_subnet),
        ("member_wg_subnet", params.member_wg_subnet),
        ("cp_peers_b64", &cp_peers_b64),
        ("join_token", params.join_token),
        ("enroll_url", params.enroll_url),
        ("node_name_hint", hint),
        ("k3s_install_url", params.k3s_install_url),
    ] {
        check_shell_safe(name, val)?;
    }

    Ok(JOIN_SCRIPT_TEMPLATE
        .replace("__OWNER__", params.owner)
        .replace("__ROLE__", role_str)
        .replace("__SITE__", params.site)
        .replace("__WG_PRIVATE_KEY__", params.wg_private_key)
        .replace("__WG_IP__", params.wg_ip)
        .replace("__WG_PORT__", &wg_port_str)
        .replace("__NODE_WG_SUBNET__", params.node_wg_subnet)
        .replace("__MEMBER_WG_SUBNET__", params.member_wg_subnet)
        .replace("__CP_PEERS_B64__", &cp_peers_b64)
        .replace("__JOIN_TOKEN__", params.join_token)
        .replace("__ENROLL_URL__", params.enroll_url)
        .replace("__NODE_NAME_HINT__", hint)
        .replace("__K3S_INSTALL_URL__", params.k3s_install_url))
}
