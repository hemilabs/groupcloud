use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::http::{header, HeaderName, HeaderValue, Request, Response, StatusCode};
use base64::Engine;
use futures::TryStreamExt;
use groupcloud_types::Member;
use kube::config::Kubeconfig;
use secrecy::ExposeSecret;

use crate::service::GroupcloudService;

/// Security-sensitive headers that MUST be stripped from member requests before proxying
/// to the Kubernetes API server so members can never spoof identities or credentials.
const STRIPPED_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "impersonate-user",
    "impersonate-group",
    "impersonate-uid",
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "x-groupcloud-member",
];

const STRIPPED_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
];

/// Upstream Kubernetes API proxy that authenticates with `groupcloudd`'s cluster credentials
/// and impersonates the calling groupcloud member (`Impersonate-User` / `Impersonate-Group`).
#[derive(Clone)]
pub struct K8sImpersonationProxy {
    upstream_base: String,
    bearer_token: Option<String>,
    http: reqwest::Client,
}

impl K8sImpersonationProxy {
    /// Constructs a proxy pointing at a plain/TLS HTTP upstream (useful for tests or token-auth).
    pub fn from_parts(
        upstream_base: impl Into<String>,
        bearer_token: Option<String>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            upstream_base: upstream_base.into().trim_end_matches('/').to_string(),
            bearer_token,
            http,
        }
    }

    /// Builds an authenticated `K8sImpersonationProxy` directly from a standard kubeconfig YAML
    /// file (such as `/etc/rancher/k3s/k3s.yaml`).
    pub fn from_kubeconfig_path(path: &Path) -> Result<Self> {
        let cfg = Kubeconfig::read_from(path)
            .with_context(|| format!("reading kubeconfig {}", path.display()))?;

        let current_context_name = cfg
            .current_context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .with_context(|| format!("kubeconfig {} has no current-context", path.display()))?;

        let ctx = cfg
            .contexts
            .iter()
            .find(|c| c.name == current_context_name)
            .and_then(|c| c.context.as_ref())
            .with_context(|| {
                format!(
                    "kubeconfig {} current-context '{current_context_name}' not found",
                    path.display()
                )
            })?;

        let cluster = cfg
            .clusters
            .iter()
            .find(|c| c.name == ctx.cluster)
            .and_then(|c| c.cluster.as_ref())
            .with_context(|| {
                format!(
                    "kubeconfig {} cluster '{}' referenced by context '{current_context_name}' not found",
                    path.display(),
                    ctx.cluster
                )
            })?;

        let user_name = ctx
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .with_context(|| {
                format!(
                    "kubeconfig {} context '{current_context_name}' does not specify a user",
                    path.display()
                )
            })?;

        let user = cfg
            .auth_infos
            .iter()
            .find(|u| u.name == user_name)
            .and_then(|u| u.auth_info.as_ref())
            .with_context(|| {
                format!(
                    "kubeconfig {} user '{user_name}' referenced by context '{current_context_name}' not found",
                    path.display()
                )
            })?;

        let server = cluster
            .server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .with_context(|| {
                format!(
                    "kubeconfig {} cluster '{}' has no server URL",
                    path.display(),
                    ctx.cluster
                )
            })?;

        if cluster.insecure_skip_tls_verify.unwrap_or(false) {
            anyhow::bail!(
                "kubeconfig {} cluster '{}' sets insecure-skip-tls-verify: true, which is not permitted",
                path.display(),
                ctx.cluster
            );
        }

        let mut builder = reqwest::Client::builder().use_rustls_tls();

        if let Some(ref ca_b64) = cluster.certificate_authority_data {
            let pem = base64::engine::general_purpose::STANDARD
                .decode(ca_b64.trim())
                .context("decoding certificate-authority-data")?;
            let cert = reqwest::Certificate::from_pem(&pem).context("parsing CA cert PEM")?;
            builder = builder.add_root_certificate(cert);
        } else if let Some(ref ca_file) = cluster.certificate_authority {
            let pem = std::fs::read(ca_file).with_context(|| format!("reading CA {ca_file}"))?;
            let cert = reqwest::Certificate::from_pem(&pem).context("parsing CA cert file")?;
            builder = builder.add_root_certificate(cert);
        }

        let cert_pem = if let Some(ref b64) = user.client_certificate_data {
            Some(
                base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .context("decoding client-certificate-data")?,
            )
        } else if let Some(ref p) = user.client_certificate {
            Some(std::fs::read(p).with_context(|| format!("reading client cert {p}"))?)
        } else {
            None
        };

        let key_pem = if let Some(ref b64) = user.client_key_data {
            Some(
                base64::engine::general_purpose::STANDARD
                    .decode(b64.expose_secret().trim())
                    .context("decoding client-key-data")?,
            )
        } else if let Some(ref p) = user.client_key {
            Some(std::fs::read(p).with_context(|| format!("reading client key {p}"))?)
        } else {
            None
        };

        if let (Some(mut cert), Some(key)) = (cert_pem, key_pem) {
            cert.push(b'\n');
            cert.extend_from_slice(&key);
            let identity =
                reqwest::Identity::from_pem(&cert).context("building client TLS identity")?;
            builder = builder.identity(identity);
        }

        let http = builder
            .build()
            .context("building upstream k8s HTTP client")?;
        let bearer_token = user.token.as_ref().map(|t| t.expose_secret().to_string());
        Ok(Self::from_parts(server, bearer_token, http))
    }

    /// Proxies an HTTP request to the upstream Kubernetes API server impersonating `member`.
    pub async fn proxy_request(
        &self,
        service: &Arc<GroupcloudService>,
        member_name: &str,
        k8s_path_and_query: &str,
        req: Request<Body>,
    ) -> Response<Body> {
        // Re-check member status on every request so revocation takes effect immediately.
        let member: Member = match service.get_active_member(member_name).await {
            Ok(Some(m)) => m,
            Ok(None) => {
                return plain_error(
                    StatusCode::UNAUTHORIZED,
                    "member is unknown or has been revoked",
                );
            }
            Err(e) => {
                return plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("failed to verify member: {e}"),
                );
            }
        };

        let path = if k8s_path_and_query.starts_with('/') {
            k8s_path_and_query.to_string()
        } else {
            format!("/{k8s_path_and_query}")
        };
        let target_url = format!("{}{}", self.upstream_base, path);

        let method = req.method().clone();
        let headers = req.headers().clone();
        let body_stream = req
            .into_body()
            .into_data_stream()
            .map_err(std::io::Error::other);

        let mut upstream = self
            .http
            .request(method, &target_url)
            .body(reqwest::Body::wrap_stream(body_stream));

        for (name, value) in &headers {
            let lower = name.as_str().to_ascii_lowercase();
            if STRIPPED_REQUEST_HEADERS.contains(&lower.as_str())
                || lower.starts_with("impersonate-extra-")
            {
                continue;
            }
            upstream = upstream.header(name, value);
        }

        // Attach cluster admin auth (if token-based) + strict impersonation headers.
        if let Some(ref token) = self.bearer_token {
            upstream = upstream.bearer_auth(token);
        }
        upstream = upstream
            .header("Impersonate-User", &member.spec.username)
            .header("Impersonate-Group", "system:authenticated")
            .header("Impersonate-Group", "groupcloud:members");
        if member.spec.admin {
            upstream = upstream.header("Impersonate-Group", "groupcloud:admins");
        }

        let resp = match upstream.send().await {
            Ok(r) => r,
            Err(e) => {
                return plain_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream k8s API error: {e}"),
                );
            }
        };

        let status = resp.status();
        let mut builder = Response::builder().status(status);
        if let Some(hdrs) = builder.headers_mut() {
            for (name, value) in resp.headers() {
                let lower = name.as_str().to_ascii_lowercase();
                if STRIPPED_RESPONSE_HEADERS.contains(&lower.as_str()) {
                    continue;
                }
                if let (Ok(k), Ok(v)) = (
                    HeaderName::from_bytes(name.as_str().as_bytes()),
                    HeaderValue::from_bytes(value.as_bytes()),
                ) {
                    hdrs.append(k, v);
                }
            }
        }

        let stream = resp.bytes_stream().map_err(std::io::Error::other);
        builder
            .body(Body::from_stream(stream))
            .unwrap_or_else(|_| plain_error(StatusCode::INTERNAL_SERVER_ERROR, "response build"))
    }
}

fn plain_error(status: StatusCode, msg: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(msg.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_self_signed_pem(dir: &Path, prefix: &str) -> (String, String) {
        let cert_path = dir.join(format!("{prefix}.crt"));
        let key_path = dir.join(format!("{prefix}.key"));
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
            ])
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .args(["-days", "1", "-subj", "/CN=groupcloud-test"])
            .stderr(std::process::Stdio::null())
            .status()
            .expect("invoke openssl to generate test cert");
        assert!(status.success(), "openssl cert generation failed");
        (
            std::fs::read_to_string(&cert_path).expect("read cert"),
            std::fs::read_to_string(&key_path).expect("read key"),
        )
    }

    #[test]
    fn from_kubeconfig_path_rejects_insecure_skip_tls_verify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kubeconfig.yaml");
        std::fs::write(
            &path,
            r"apiVersion: v1
kind: Config
current-context: default
contexts:
- name: default
  context:
    cluster: default
    user: default
clusters:
- name: default
  cluster:
    server: https://127.0.0.1:6443
    insecure-skip-tls-verify: true
users:
- name: default
  user:
    token: test-token
",
        )
        .expect("write kubeconfig");

        let Err(err) = K8sImpersonationProxy::from_kubeconfig_path(&path) else {
            panic!("expected insecure-skip-tls-verify kubeconfig to be rejected");
        };
        assert!(
            err.to_string().contains("insecure-skip-tls-verify"),
            "unexpected error message: {err:#}"
        );
    }

    #[test]
    fn from_kubeconfig_path_accepts_verified_tls_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kubeconfig.yaml");
        std::fs::write(
            &path,
            r"apiVersion: v1
kind: Config
current-context: default
contexts:
- name: default
  context:
    cluster: default
    user: default
clusters:
- name: default
  cluster:
    server: https://127.0.0.1:6443
users:
- name: default
  user:
    token: test-token
",
        )
        .expect("write kubeconfig");

        let proxy = K8sImpersonationProxy::from_kubeconfig_path(&path)
            .expect("standard kubeconfig should load");
        assert_eq!(proxy.upstream_base, "https://127.0.0.1:6443");
        assert_eq!(proxy.bearer_token.as_deref(), Some("test-token"));
    }

    #[test]
    fn from_kubeconfig_path_rejects_insecure_non_first_current_context() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kubeconfig.yaml");
        std::fs::write(
            &path,
            r"apiVersion: v1
kind: Config
current-context: ctx-b
contexts:
- name: ctx-a
  context:
    cluster: cluster-a
    user: user-a
- name: ctx-b
  context:
    cluster: cluster-b
    user: user-b
clusters:
- name: cluster-a
  cluster:
    server: https://10.0.0.1:6443
- name: cluster-b
  cluster:
    server: https://10.0.0.2:6443
    insecure-skip-tls-verify: true
users:
- name: user-a
  user:
    token: token-a
- name: user-b
  user:
    token: token-b
",
        )
        .expect("write kubeconfig");

        let Err(err) = K8sImpersonationProxy::from_kubeconfig_path(&path) else {
            panic!("expected insecure non-first current-context to be rejected");
        };
        assert!(
            err.to_string().contains("insecure-skip-tls-verify"),
            "unexpected error message: {err:#}"
        );
        assert!(
            err.to_string().contains("cluster-b"),
            "error should name resolved cluster: {err:#}"
        );
    }

    #[test]
    fn from_kubeconfig_path_selects_verified_non_first_current_context() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kubeconfig.yaml");
        std::fs::write(
            &path,
            r"apiVersion: v1
kind: Config
current-context: ctx-b
contexts:
- name: ctx-a
  context:
    cluster: cluster-a
    user: user-a
- name: ctx-b
  context:
    cluster: cluster-b
    user: user-b
clusters:
- name: cluster-a
  cluster:
    server: https://10.0.0.1:6443
    insecure-skip-tls-verify: true
- name: cluster-b
  cluster:
    server: https://10.0.0.2:6443
users:
- name: user-a
  user:
    token: token-a
- name: user-b
  user:
    token: token-b
",
        )
        .expect("write kubeconfig");

        let proxy = K8sImpersonationProxy::from_kubeconfig_path(&path)
            .expect("verified current-context should load even when another cluster is insecure");
        assert_eq!(proxy.upstream_base, "https://10.0.0.2:6443");
        assert_eq!(proxy.bearer_token.as_deref(), Some("token-b"));
    }

    #[test]
    fn from_kubeconfig_path_requires_current_context() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kubeconfig.yaml");
        std::fs::write(
            &path,
            r"apiVersion: v1
kind: Config
clusters:
- name: default
  cluster:
    server: https://127.0.0.1:6443
users:
- name: default
  user:
    token: test-token
",
        )
        .expect("write kubeconfig");

        let Err(err) = K8sImpersonationProxy::from_kubeconfig_path(&path) else {
            panic!("expected kubeconfig without current-context to be rejected");
        };
        assert!(
            err.to_string().contains("current-context"),
            "unexpected error message: {err:#}"
        );
    }

    #[test]
    fn from_kubeconfig_path_resolves_relative_tls_paths_against_kubeconfig_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_dir = dir.path().join("etc").join("groupcloud");
        std::fs::create_dir_all(&cfg_dir).expect("create nested dir");
        let _ = generate_self_signed_pem(&cfg_dir, "ca");
        let _ = generate_self_signed_pem(&cfg_dir, "client");

        let path = cfg_dir.join("kubeconfig.yaml");
        std::fs::write(
            &path,
            r"apiVersion: v1
kind: Config
current-context: default
contexts:
- name: default
  context:
    cluster: default
    user: default
clusters:
- name: default
  cluster:
    server: https://127.0.0.1:6443
    certificate-authority: ca.crt
users:
- name: default
  user:
    client-certificate: client.crt
    client-key: client.key
",
        )
        .expect("write kubeconfig");

        let proxy = K8sImpersonationProxy::from_kubeconfig_path(&path)
            .expect("relative TLS paths should resolve against kubeconfig directory");
        assert_eq!(proxy.upstream_base, "https://127.0.0.1:6443");
        assert!(proxy.bearer_token.is_none());
    }
}
