use crate::vault::{AuditEntry, InjectionMode, ServiceEntry, Vault, VaultError};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use url::Url;

#[derive(Error, Debug)]
pub enum ProxyError {
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("service '{0}' is disabled")]
    Disabled(String),
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[error("host '{0}' is not in allowed_hosts for service '{1}'")]
    HostDenied(String, String),
    #[error("method '{0}' is not in allowed_methods for service '{1}'")]
    MethodDenied(String, String),
    #[error("http request failed: {0}")]
    Http(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BlindRequest {
    pub service: String,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BlindResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

pub fn host_allowed(host: &str, allowed_hosts: &[String]) -> bool {
    let host_lc = host.to_ascii_lowercase();
    allowed_hosts.iter().any(|pattern| {
        let p = pattern.trim().to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            host_lc == suffix || host_lc.ends_with(&format!(".{suffix}"))
        } else {
            host_lc == p
        }
    })
}

pub fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_string();
    }
    let mut out = text.replace(secret, "[REDACTED_BY_BLINDKEY]");
    let b64 = B64.encode(secret.as_bytes());
    if b64.len() >= 6 {
        out = out.replace(&b64, "[REDACTED_BY_BLINDKEY]");
    }
    out
}

fn validate_request(service: &ServiceEntry, req: &BlindRequest) -> Result<(Url, Method), ProxyError> {
    if !service.enabled {
        return Err(ProxyError::Disabled(service.name.clone()));
    }
    let parsed = Url::parse(&req.url).map_err(|e| ProxyError::InvalidUrl(e.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ProxyError::InvalidUrl("missing host".into()))?;

    let is_local = host == "127.0.0.1" || host == "localhost";
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_local) {
        return Err(ProxyError::InvalidUrl(
            "only https:// (or http://localhost / http://127.0.0.1) is allowed".into(),
        ));
    }

    if !host_allowed(host, &service.allowed_hosts) {
        return Err(ProxyError::HostDenied(
            host.to_string(),
            service.name.clone(),
        ));
    }

    let method_upper = req.method.trim().to_ascii_uppercase();
    let method_ok = service
        .allowed_methods
        .iter()
        .any(|m| m.trim().eq_ignore_ascii_case(&method_upper));
    if !method_ok {
        return Err(ProxyError::MethodDenied(
            method_upper,
            service.name.clone(),
        ));
    }

    let method = Method::from_bytes(method_upper.as_bytes())
        .map_err(|e| ProxyError::InvalidUrl(e.to_string()))?;
    Ok((parsed, method))
}

pub async fn execute_blind_request(
    vault: &mut Vault,
    req: BlindRequest,
) -> Result<BlindResponse, ProxyError> {
    let service = vault.get_service(&req.service)?.clone();

    let (mut url, method) = match validate_request(&service, &req) {
        Ok(ok) => ok,
        Err(err) => {
            let _ = vault.record_audit(AuditEntry {
                timestamp: Utc::now(),
                service: req.service.clone(),
                method: req.method.clone(),
                url: req.url.clone(),
                status: None,
                allowed: false,
                note: err.to_string(),
            });
            return Err(err);
        }
    };

    let mut header_map = HeaderMap::new();
    for (k, v) in &req.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            header_map.insert(hn, hv);
        }
    }

    match &service.injection {
        InjectionMode::Bearer => {
            let val = format!("Bearer {}", service.api_key);
            if let Ok(hv) = HeaderValue::from_str(&val) {
                header_map.insert(AUTHORIZATION, hv);
            }
        }
        InjectionMode::Basic => {
            let creds = if service.api_key.contains(':') {
                service.api_key.clone()
            } else {
                format!(":{}", service.api_key)
            };
            let val = format!("Basic {}", B64.encode(creds.as_bytes()));
            if let Ok(hv) = HeaderValue::from_str(&val) {
                header_map.insert(AUTHORIZATION, hv);
            }
        }
        InjectionMode::Header { name } => {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(&service.api_key),
            ) {
                header_map.insert(hn, hv);
            }
        }
        InjectionMode::Query { param } => {
            url.query_pairs_mut().append_pair(param, &service.api_key);
        }
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| ProxyError::Http(scrub_secret(&e.to_string(), &service.api_key)))?;

    let mut builder = client.request(method.clone(), url.clone()).headers(header_map);
    if let Some(body) = &req.body {
        builder = builder.body(body.clone());
    }

    let resp = builder
        .send()
        .await
        .map_err(|e| ProxyError::Http(scrub_secret(&e.to_string(), &service.api_key)))?;

    let status = resp.status().as_u16();
    let mut resp_headers = BTreeMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            resp_headers.insert(k.to_string(), scrub_secret(s, &service.api_key));
        }
    }
    let raw_body = resp
        .text()
        .await
        .map_err(|e| ProxyError::Http(scrub_secret(&e.to_string(), &service.api_key)))?;
    let body = scrub_secret(&raw_body, &service.api_key);

    let _ = vault.record_audit(AuditEntry {
        timestamp: Utc::now(),
        service: service.name.clone(),
        method: method.to_string(),
        url: req.url,
        status: Some(status),
        allowed: true,
        note: "ok".into(),
    });

    Ok(BlindResponse {
        status,
        headers: resp_headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn host_matching_and_scrubbing() {
        assert!(host_allowed("api.github.com", &["api.github.com".into()]));
        assert!(!host_allowed("evil.com", &["api.github.com".into()]));
        assert!(host_allowed("v1.api.example.com", &["*.example.com".into()]));
        assert!(!host_allowed("example.org", &["*.example.com".into()]));

        let scrubbed = scrub_secret("leaked key=sk-secret-999 here", "sk-secret-999");
        assert!(!scrubbed.contains("sk-secret-999"));
        assert!(scrubbed.contains("[REDACTED_BY_BLINDKEY]"));
    }

    #[tokio::test]
    async fn end_to_end_blind_request_injects_and_scrubs() {
        // Start a local echo HTTP server that echoes back the Authorization header
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    req_str.len(),
                    req_str
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let mut p = std::env::temp_dir();
        p.push(format!("blindkey_proxy_test_{}.bk", std::process::id()));
        let _ = std::fs::remove_file(&p);

        let mut vault = Vault::new(p.clone());
        vault.init("pw", false).unwrap();
        vault
            .upsert_service(ServiceEntry {
                name: "local_echo".into(),
                description: "Local test server".into(),
                api_key: "super-secret-token-xyz".into(),
                injection: InjectionMode::Bearer,
                allowed_hosts: vec!["127.0.0.1".into()],
                allowed_methods: vec!["GET".into()],
                enabled: true,
                created_at: Utc::now(),
            })
            .unwrap();

        // Denied host should fail
        let denied = execute_blind_request(
            &mut vault,
            BlindRequest {
                service: "local_echo".into(),
                method: "GET".into(),
                url: "https://evil.com/steal".into(),
                headers: BTreeMap::new(),
                body: None,
            },
        )
        .await;
        assert!(matches!(denied, Err(ProxyError::HostDenied(_, _))));

        // Allowed host should inject token AND scrub it from echo response
        let ok = execute_blind_request(
            &mut vault,
            BlindRequest {
                service: "local_echo".into(),
                method: "GET".into(),
                url: format!("http://{}/test", addr),
                headers: BTreeMap::new(),
                body: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(ok.status, 200);
        assert!(ok.body.contains("Bearer [REDACTED_BY_BLINDKEY]"));
        assert!(!ok.body.contains("super-secret-token-xyz"));

        let _ = std::fs::remove_file(&p);
    }
}
