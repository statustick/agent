//! First start with `STATUSTICK_ENROLL_CODE`: the agent trades the single-use code for its token and keeps the token
//! in `STATUSTICK_BUFFER_DIR`, so the token never passes through the person or AI that installed the agent.
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::Value;
use statustick_checks::proxy::{proxy_for, read_proxy_settings};

use crate::client::Client;
use crate::settings::{Env, env_value, read_url};

const TOKEN_FILE: &str = "token";

fn trimmed<'a>(env: &'a Env, name: &str) -> &'a str {
    env_value(env, name).map(str::trim).unwrap_or("")
}

fn token_path(env: &Env) -> Option<PathBuf> {
    let dir = trimmed(env, "STATUSTICK_BUFFER_DIR");
    (!dir.is_empty()).then(|| Path::new(dir).join(TOKEN_FILE))
}

/// The token an earlier enrollment kept, if any.
pub fn saved_token(env: &Env) -> Option<String> {
    let token = std::fs::read_to_string(token_path(env)?).ok()?;
    Some(token.trim().to_string()).filter(|token| !token.is_empty())
}

/// [env] with `STATUSTICK_TOKEN` set from the saved token or, on first start, from trading the enrollment code.
/// `STATUSTICK_TOKEN` set by the operator always wins, so a rotated token can replace the saved one.
pub async fn with_token(mut env: Env) -> Result<Env, String> {
    let code = trimmed(&env, "STATUSTICK_ENROLL_CODE").to_string();
    if !trimmed(&env, "STATUSTICK_TOKEN").is_empty() || code.is_empty() {
        return Ok(env);
    }
    let path = token_path(&env).ok_or("STATUSTICK_ENROLL_CODE needs STATUSTICK_BUFFER_DIR, a folder kept across restarts, for the agent's token")?;
    let token = match saved_token(&env) {
        Some(token) => token,
        None => {
            let token = exchange(&env, &code).await?;
            save(&path, &token).map_err(|error| format!("Cannot save the agent's token in {}: {error}", path.display()))?;
            token
        }
    };
    env.retain(|(name, _)| name != "STATUSTICK_TOKEN");
    env.push(("STATUSTICK_TOKEN".to_string(), token));
    Ok(env)
}

async fn exchange(env: &Env, code: &str) -> Result<String, String> {
    let url = read_url(env_value(env, "STATUSTICK_URL"), "STATUSTICK_URL")?;
    let proxy_settings = read_proxy_settings(|name| env_value(env, name).map(str::to_string))?;
    let base = url::Url::parse(&url).map_err(|_| "STATUSTICK_URL is not a valid URL".to_string())?;
    let client = Client::new(&url, "", proxy_for(&base, &proxy_settings).as_ref());
    match client.enroll(code).await {
        Ok(answer) => {
            answer.get("token").and_then(Value::as_str).map(str::to_string).ok_or_else(|| "StatusTick answered enrollment without a token".to_string())
        }
        Err(error) if error.status() == Some(401) => {
            Err("STATUSTICK_ENROLL_CODE was already used or has expired: add the agent again in StatusTick for a new code, or set STATUSTICK_TOKEN".to_string())
        }
        Err(error) => Err(format!("Cannot enroll with StatusTick: {}", error.describe())),
    }
}

/// Writes the token readable by the agent's user only, replacing the file in one step.
fn save(path: &Path, token: &str) -> std::io::Result<()> {
    let temporary = path.with_extension("new");
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
    file.write_all(token.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
    }

    #[tokio::test]
    async fn keeps_an_operator_token_and_needs_a_folder_for_a_code() {
        let given = env(&[("STATUSTICK_TOKEN", "sta_live_x"), ("STATUSTICK_ENROLL_CODE", "sta_enroll_x")]);
        assert_eq!(with_token(given.clone()).await.unwrap(), given);
        let error = with_token(env(&[("STATUSTICK_ENROLL_CODE", "sta_enroll_x")])).await.unwrap_err();
        assert!(error.contains("STATUSTICK_BUFFER_DIR"));
    }

    #[tokio::test]
    async fn uses_the_saved_token_without_calling_statustick() {
        let dir = std::env::temp_dir().join(format!("statustick-enroll-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        save(&dir.join(TOKEN_FILE), "sta_live_saved").unwrap();
        let given =
            env(&[("STATUSTICK_ENROLL_CODE", "sta_enroll_x"), ("STATUSTICK_BUFFER_DIR", dir.to_str().unwrap()), ("STATUSTICK_URL", "http://127.0.0.1:9")]);

        let env = with_token(given).await.unwrap();

        assert_eq!(env_value(&env, "STATUSTICK_TOKEN"), Some("sta_live_saved"));
        let mode = std::fs::metadata(dir.join(TOKEN_FILE)).unwrap().permissions();
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn trades_the_code_once_and_keeps_the_token() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = axum::Router::new().route(
            "/v1/enroll",
            axum::routing::post(|headers: axum::http::HeaderMap, body: String| async move {
                assert!(headers.get("authorization").is_none());
                assert_eq!(body, r#"{"code":"sta_enroll_x"}"#);
                ([("content-type", "application/json")], r#"{"token":"sta_live_new"}"#)
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!("statustick-enroll-new-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("http://127.0.0.1:{port}");
        let given = env(&[("STATUSTICK_ENROLL_CODE", "sta_enroll_x"), ("STATUSTICK_BUFFER_DIR", dir.to_str().unwrap()), ("STATUSTICK_URL", &url)]);

        let env = with_token(given).await.unwrap();

        assert_eq!(env_value(&env, "STATUSTICK_TOKEN"), Some("sta_live_new"));
        assert_eq!(std::fs::read_to_string(dir.join(TOKEN_FILE)).unwrap(), "sta_live_new");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
