use groupcloud_types::ValidationError;

const JOIN_SCRIPT_TEMPLATE: &str = include_str!("../../../scripts/join.sh.tmpl");

/// Parameters substituted into the single-use cloud-init join script.
#[derive(Debug, Clone)]
pub struct JoinScriptParams<'a> {
    pub owner: &'a str,
    pub site: &'a str,
    pub tailnet_auth_key: &'a str,
    pub tailnet_login_server: Option<&'a str>,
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

/// Renders a single-use, self-cleaning bash/cloud-init join script.
pub fn render_join_script(params: &JoinScriptParams<'_>) -> Result<String, ValidationError> {
    let login_server = params.tailnet_login_server.unwrap_or("");
    let hint = params.node_name_hint.unwrap_or("");
    for (name, val) in [
        ("owner", params.owner),
        ("site", params.site),
        ("tailnet_auth_key", params.tailnet_auth_key),
        ("tailnet_login_server", login_server),
        ("join_token", params.join_token),
        ("enroll_url", params.enroll_url),
        ("node_name_hint", hint),
        ("k3s_install_url", params.k3s_install_url),
    ] {
        check_shell_safe(name, val)?;
    }

    Ok(JOIN_SCRIPT_TEMPLATE
        .replace("__OWNER__", params.owner)
        .replace("__SITE__", params.site)
        .replace("__TAILNET_AUTH_KEY__", params.tailnet_auth_key)
        .replace("__TAILNET_LOGIN_SERVER__", login_server)
        .replace("__JOIN_TOKEN__", params.join_token)
        .replace("__ENROLL_URL__", params.enroll_url)
        .replace("__NODE_NAME_HINT__", hint)
        .replace("__K3S_INSTALL_URL__", params.k3s_install_url))
}
