use std::env;
use std::fmt::Display;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use mole_plugin::client::MoleClient;
use mole_plugin::server::MoleServer;
use mole_plugin::store::Store;
use reqwest::Url;
use rmcp::ServiceExt;
use rmcp::transport::stdio;

const DEFAULT_ISSUER: &str = "https://auth.world.org";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = match setting("WORLD_IDP_ISSUER")? {
        Some(issuer) => issuer,
        None => Url::parse(DEFAULT_ISSUER)?,
    };
    let store = Store::new(state_file()?);
    let client = MoleClient::new(
        http_client()?,
        issuer,
        setting("MOLE_MODERATOR_CONFIGURATION_URL")?,
        store,
        setting("MOLE_OAUTH_CALLBACK_PORT")?.unwrap_or(0),
    );
    MoleServer::new(client)
        .serve(stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}

/// HTTPS only, with bounded timeouts and no cookie jar, so that cookies can't link requests.
/// Protocol POSTs must not follow redirects (HTTP Transport §6.1).
fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
}

/// MOLE_STATE_FILE, else $XDG_STATE_HOME/mole-plugin/state.json, else ~/.local/state/mole-plugin/state.json.
fn state_file() -> Result<PathBuf, String> {
    if let Some(path) = setting("MOLE_STATE_FILE")? {
        return Ok(path);
    }
    let state_home = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute()) // The XDG spec ignores relative paths.
        .or_else(|| Some(PathBuf::from(env::var_os("HOME")?).join(".local/state")))
        .ok_or("set MOLE_STATE_FILE, XDG_STATE_HOME or HOME")?;
    Ok(state_home.join("mole-plugin/state.json"))
}

/// Parses an environment variable, treating an empty value as unset.
fn setting<T: FromStr<Err: Display>>(name: &str) -> Result<Option<T>, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| value.parse().map_err(|err| format!("{name}: {err}")))
        .transpose()
}
