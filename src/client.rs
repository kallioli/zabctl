//! Minimal Zabbix JSON-RPC client. The token is read from the environment and never printed.

use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

#[derive(Debug)]
pub enum Error {
    /// Zabbix answered with a JSON-RPC error.
    Api(String),
    /// Missing variable, bad argument value, rejected token.
    Config(String),
    /// Network, TLS, HTTP status, unreadable response.
    Http(String),
    /// A host, group or item named on the command line does not exist.
    NotFound(String),
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Api(_) => 1,
            Error::Config(_) => 3,
            Error::Http(_) => 4,
            Error::NotFound(_) => 5,
        }
    }
}

impl Error {
    /// The message without its category prefix.
    pub fn detail(&self) -> &str {
        match self {
            Error::Api(m) | Error::Config(m) | Error::Http(m) | Error::NotFound(m) => m,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Api(m) => write!(f, "api error: {m}"),
            Error::Config(m) => write!(f, "config error: {m}"),
            Error::Http(m) => write!(f, "http error: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub struct Client {
    url: String,
    token: Option<String>,
    token_var: String,
    agent: ureq::Agent,
    version: std::cell::OnceCell<(u32, u32)>,
}

/// Names of the environment variables for an optional instance name.
pub fn env_names(instance: Option<&str>) -> (String, String) {
    match instance {
        Some(name) => {
            let p: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_uppercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            (format!("ZABBIX_{p}_URL"), format!("ZABBIX_{p}_API_TOKEN"))
        }
        None => ("ZABBIX_URL".into(), "ZABBIX_API_TOKEN".into()),
    }
}

/// Accepts the frontend URL with or without the trailing `/api_jsonrpc.php`.
pub fn api_url(base: &str) -> String {
    let b = base.trim().trim_end_matches('/');
    if b.ends_with("api_jsonrpc.php") {
        b.to_string()
    } else {
        format!("{b}/api_jsonrpc.php")
    }
}

impl Client {
    pub fn from_env(instance: Option<&str>, timeout: u64) -> Result<Self> {
        let (url_var, token_var) = env_names(instance);
        let base = std::env::var(&url_var)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Error::Config(format!("{url_var} is not set")))?;
        let token = std::env::var(&token_var)
            .ok()
            .filter(|s| !s.trim().is_empty());
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(timeout))
            .user_agent(concat!("zabctl/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Client {
            url: api_url(&base),
            token,
            token_var,
            agent,
            version: std::cell::OnceCell::new(),
        })
    }

    /// Host part of the API URL, safe to print.
    pub fn host(&self) -> &str {
        let rest = self.url.split("://").nth(1).unwrap_or(&self.url);
        rest.split('/').next().unwrap_or(rest)
    }

    /// API (major, minor), asked once per run.
    pub fn api_version(&self) -> Result<(u32, u32)> {
        if let Some(v) = self.version.get() {
            return Ok(*v);
        }
        let r = self.call("apiinfo.version", json!([]))?;
        let mut it = r
            .as_str()
            .unwrap_or("")
            .split('.')
            .map(|n| n.parse::<u32>().unwrap_or(0));
        let v = (it.next().unwrap_or(0), it.next().unwrap_or(0));
        Ok(*self.version.get_or_init(|| v))
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc": "2.0", "method": method, "params": params, "id": 1});
        let mut req = self
            .agent
            .post(&self.url)
            .set("Content-Type", "application/json-rpc");
        // apiinfo.version must be called without authentication.
        if method != "apiinfo.version" {
            let token = self
                .token
                .as_deref()
                .ok_or_else(|| Error::Config(format!("{} is not set", self.token_var)))?;
            req = req.set("Authorization", &format!("Bearer {}", token.trim()));
        }
        let resp = match req.send_string(&body.to_string()) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(Error::Http(format!("HTTP {code} from {}", self.host())))
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(Error::Http(format!("{} ({})", t.kind(), self.host())))
            }
        };
        let text = resp
            .into_string()
            .map_err(|e| Error::Http(format!("unreadable response: {e}")))?;
        let v: Value = serde_json::from_str(&text).map_err(|_| {
            Error::Http(format!(
                "response is not JSON, check the URL ({})",
                self.host()
            ))
        })?;
        if let Some(err) = v.get("error") {
            let msg = err.get("message").and_then(Value::as_str).unwrap_or("");
            let data = err.get("data").and_then(Value::as_str).unwrap_or("");
            let full = format!("{method}: {msg} {data}").trim().to_string();
            let auth = ["Not authorized", "re-login", "authoriz", "API token"]
                .iter()
                .any(|k| data.contains(k) || msg.contains(k));
            return Err(if auth {
                Error::Config(full)
            } else {
                Error::Api(full)
            });
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| Error::Http("JSON-RPC response without result".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_names() {
        assert_eq!(env_names(None).0, "ZABBIX_URL");
        assert_eq!(
            env_names(Some("prod-eu.1")),
            (
                "ZABBIX_PROD_EU_1_URL".into(),
                "ZABBIX_PROD_EU_1_API_TOKEN".into()
            )
        );
    }

    #[test]
    fn url_normalization() {
        assert_eq!(
            api_url("https://z.example/"),
            "https://z.example/api_jsonrpc.php"
        );
        assert_eq!(
            api_url("https://z.example/zabbix/api_jsonrpc.php"),
            "https://z.example/zabbix/api_jsonrpc.php"
        );
    }
}
