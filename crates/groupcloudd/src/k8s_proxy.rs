use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::http::{header, HeaderName, HeaderValue, Request, Response, StatusCode};
use base64::Engine;
use futures::TryStreamExt;
use groupcloud_types::Member;
use serde::Deserialize;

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
        #[derive(Deserialize)]
        struct KubeCfg {
            clusters: Vec<NamedCluster>,
            users: Vec<NamedUser>,
        }
        #[derive(Deserialize)]
        struct NamedCluster {
            cluster: ClusterCfg,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct ClusterCfg {
            server: String,
            certificate_authority_data: Option<String>,
            certificate_authority: Option<String>,
            #[serde(default)]
            insecure_skip_tls_verify: bool,
        }
        #[derive(Deserialize)]
        struct NamedUser {
            user: UserCfg,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct UserCfg {
            token: Option<String>,
            client_certificate_data: Option<String>,
            client_key_data: Option<String>,
            client_certificate: Option<String>,
            client_key: Option<String>,
        }

        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading kubeconfig {}", path.display()))?;
        let cfg: KubeCfg = serde_yaml::from_str(&raw).context("parsing kubeconfig YAML")?;
        let cluster = &cfg
            .clusters
            .first()
            .context("kubeconfig contains no clusters")?
            .cluster;
        let user = &cfg
            .users
            .first()
            .context("kubeconfig contains no users")?
            .user;

        if cluster.insecure_skip_tls_verify {
            anyhow::bail!(
                "kubeconfig {} sets insecure-skip-tls-verify: true, which is not permitted",
                path.display()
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
                    .decode(b64.trim())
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
        Ok(Self::from_parts(
            cluster.server.clone(),
            user.token.clone(),
            http,
        ))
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

    #[test]
    fn from_kubeconfig_path_rejects_insecure_skip_tls_verify() {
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
    }
}
