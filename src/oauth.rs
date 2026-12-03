//! OAuth 2.1 authorization code with PKCE ([OAuth 2.1 §4.1]) for a protected resource, whose
//! authorization server is found through its metadata ([RFC 9728]).
//!
//! [OAuth 2.1 §4.1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-14#section-4.1
//! [RFC 9728]: https://datatracker.ietf.org/doc/html/rfc9728

use reqwest::{StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::store::StoredToken;
use crate::unix_now;
use crate::wire::base64url;

/// mole-plugin's client ID metadata document, served from `docs/client.json`.
pub const CLIENT_ID: &str = "https://aurel-fr.github.io/mole-plugin/client.json";
pub const SCOPE: &str = "world-id:mole";
const CALLBACK_PATH: &str = "/callback";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request to World IdP failed")]
    Request(#[from] reqwest::Error),
    #[error("World IdP's {what} returned HTTP {status}")]
    Unavailable {
        what: &'static str,
        status: StatusCode,
    },
    #[error("World IdP sent a malformed {0}")]
    Malformed(&'static str),
    #[error("World IdP's token endpoint returned HTTP {status} ({})", .error.as_deref().unwrap_or("no error code"))]
    Rejected {
        status: StatusCode,
        error: Option<String>,
    },
    #[error("World ID returned {0}")]
    Denied(String),
    #[error("the system random number generator failed")]
    Random(#[from] getrandom::Error),
}

impl Error {
    /// Whether the grant is gone, so only a new sign-in helps (RFC 6749 §5.2).
    pub(crate) fn needs_sign_in(&self) -> bool {
        matches!(self, Self::Rejected { error: Some(error), .. } if error == "invalid_grant")
    }
}

/// The authorization server that protects a resource.
pub(crate) struct Endpoints {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    /// Whether authorization responses name their issuer (RFC 9207).
    iss_parameter: bool,
}

#[derive(Deserialize)]
struct ResourceMetadata {
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
}

#[derive(Deserialize)]
struct ServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

/// Finds the authorization server of `resource` through its protected resource metadata.
pub(crate) async fn discover(http: &reqwest::Client, resource: &Url) -> Result<Endpoints, Error> {
    let metadata: ResourceMetadata = get_json(
        http,
        well_known(resource, "oauth-protected-resource"),
        "protected resource metadata",
    )
    .await?;
    // The metadata must name the resource it was fetched for (RFC 9728 §3.3).
    if metadata.resource != resource.as_str() {
        return Err(Error::Malformed(
            "protected resource metadata: another resource",
        ));
    }
    let issuer = metadata
        .authorization_servers
        .into_iter()
        .next()
        .ok_or(Error::Malformed(
            "protected resource metadata: no authorization server",
        ))?;
    let issuer_url =
        Url::parse(&issuer).map_err(|_| Error::Malformed("protected resource metadata"))?;
    let server: ServerMetadata = get_json(
        http,
        well_known(&issuer_url, "oauth-authorization-server"),
        "authorization server metadata",
    )
    .await?;
    // The metadata must name the issuer it was fetched for (RFC 8414 §3.3).
    if server.issuer != issuer {
        return Err(Error::Malformed(
            "authorization server metadata: another issuer",
        ));
    }
    if !server
        .code_challenge_methods_supported
        .iter()
        .any(|m| m == "S256")
    {
        return Err(Error::Malformed(
            "authorization server metadata: no S256 PKCE",
        ));
    }
    let endpoint =
        |url: &str| Url::parse(url).map_err(|_| Error::Malformed("authorization server metadata"));
    Ok(Endpoints {
        authorization_endpoint: endpoint(&server.authorization_endpoint)?,
        token_endpoint: endpoint(&server.token_endpoint)?,
        iss_parameter: server.authorization_response_iss_parameter_supported,
        issuer,
    })
}

/// Inserts the well-known suffix between the host and the path (RFC 9728 §3.1, RFC 8414 §3.1).
fn well_known(id: &Url, suffix: &str) -> Url {
    let mut url = id.clone();
    url.set_path(&format!(
        "/.well-known/{suffix}{}",
        id.path().trim_end_matches('/')
    ));
    url.set_query(None);
    url
}

async fn get_json<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: Url,
    what: &'static str,
) -> Result<T, Error> {
    let response = http.get(url).send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(Error::Unavailable { what, status });
    }
    Ok(response.json().await?)
}

/// An authorization request, waiting for its response.
pub(crate) struct Authorization {
    /// The URL the person opens.
    pub url: Url,
    pub resource: Url,
    endpoints: Endpoints,
    redirect_uri: String,
    state: String,
    verifier: String,
}

/// What a callback means for an authorization request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Response {
    /// Not the callback path.
    Other,
    /// Another request's state, or a missing or wrong issuer.
    Stale,
    /// The error code, if it's a short token.
    Denied(String),
    Code(String),
}

impl Authorization {
    /// Builds a request for `resource` whose response returns to `port` on this machine (RFC 8252 §7.3).
    pub fn new(endpoints: Endpoints, resource: &Url, port: u16) -> Result<Self, Error> {
        let verifier = random_token()?;
        let state = random_token()?;
        let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
        let mut url = endpoints.authorization_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", CLIENT_ID)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", SCOPE)
            .append_pair("state", &state)
            .append_pair(
                "code_challenge",
                &base64url::encode(&Sha256::digest(&verifier)),
            )
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", resource.as_str());
        Ok(Self {
            url,
            resource: resource.clone(),
            endpoints,
            redirect_uri,
            state,
            verifier,
        })
    }

    /// Reads the response in a callback's request-target. Its state must be this request's
    /// (RFC 9700 §4.7.1), and so must its issuer when the server names one (RFC 9207 §2.4).
    pub fn response(&self, target: &str) -> Response {
        let Ok(url) = Url::parse(&format!("http://127.0.0.1{target}")) else {
            return Response::Other;
        };
        if url.path() != CALLBACK_PATH {
            return Response::Other;
        }
        let param = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        let issuer_matches = param("iss").map_or(!self.endpoints.iss_parameter, |iss| {
            iss == self.endpoints.issuer
        });
        if param("state").as_deref() != Some(&self.state) || !issuer_matches {
            return Response::Stale;
        }
        match (param("error"), param("code")) {
            (Some(error), _) if is_error_code(&error) => Response::Denied(error),
            (Some(_), _) => Response::Denied("unknown_error".to_owned()),
            (None, Some(code)) => Response::Code(code),
            (None, None) => Response::Denied("no_code".to_owned()),
        }
    }

    pub async fn exchange(&self, http: &reqwest::Client, code: &str) -> Result<StoredToken, Error> {
        let response = token_request(
            http,
            &self.endpoints.token_endpoint,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.redirect_uri),
                ("client_id", CLIENT_ID),
                ("code_verifier", &self.verifier),
                ("resource", self.resource.as_str()),
            ],
        )
        .await?;
        Ok(stored(
            response,
            self.endpoints.token_endpoint.clone(),
            None,
        ))
    }
}

/// Redeems `refresh_token` for new tokens. The server rotates it, so the result must be saved before use.
pub(crate) async fn refresh(
    http: &reqwest::Client,
    token_endpoint: &Url,
    refresh_token: &str,
    resource: &str,
) -> Result<StoredToken, Error> {
    let response = token_request(
        http,
        token_endpoint,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLIENT_ID),
            ("resource", resource),
        ],
    )
    .await?;
    Ok(stored(
        response,
        token_endpoint.clone(),
        Some(refresh_token.to_owned()),
    ))
}

async fn token_request(
    http: &reqwest::Client,
    token_endpoint: &Url,
    form: &[(&str, &str)],
) -> Result<TokenResponse, Error> {
    let response = http.post(token_endpoint.clone()).form(form).send().await?;
    let status = response.status();
    if !status.is_success() {
        let error = response_error(response).await;
        return Err(Error::Rejected { status, error });
    }
    let token: TokenResponse = response.json().await?;
    if !token.token_type.eq_ignore_ascii_case("Bearer") {
        return Err(Error::Malformed("token response: not a Bearer token"));
    }
    Ok(token)
}

/// A response without a refresh token keeps the previous one (RFC 6749 §6).
fn stored(
    response: TokenResponse,
    token_endpoint: Url,
    previous_refresh_token: Option<String>,
) -> StoredToken {
    StoredToken {
        token_endpoint,
        access_token: response.access_token,
        refresh_token: response.refresh_token.or(previous_refresh_token),
        expires_at: response
            .expires_in
            .map(|seconds| unix_now().saturating_add(seconds)),
    }
}

/// The `error` of a JSON error response (RFC 6749 §5.2), which World IdP's other endpoints send too.
pub(crate) async fn response_error(response: reqwest::Response) -> Option<String> {
    let body: serde_json::Value = response.json().await.ok()?;
    let error = body.get("error")?.as_str()?;
    is_error_code(error).then(|| error.to_owned())
}

fn is_error_code(error: &str) -> bool {
    error.len() <= 64
        && error
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn random_token() -> Result<String, Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(base64url::encode(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATE_AND_ISSUER: &str = "&state=s1&iss=https%3A%2F%2Fauth.world.org%2Fmcp";

    fn authorization() -> Authorization {
        Authorization {
            url: Url::parse("https://auth.world.org/authorize").unwrap(),
            resource: Url::parse("https://auth.world.org/api/v1/mole/grant").unwrap(),
            endpoints: Endpoints {
                issuer: "https://auth.world.org/mcp".to_owned(),
                authorization_endpoint: Url::parse("https://auth.world.org/authorize").unwrap(),
                token_endpoint: Url::parse("https://auth.world.org/token").unwrap(),
                iss_parameter: true,
            },
            redirect_uri: "http://127.0.0.1:1/callback".to_owned(),
            state: "s1".to_owned(),
            verifier: "v1".to_owned(),
        }
    }

    #[test]
    fn well_known_urls_go_between_the_host_and_the_path() {
        let grant = Url::parse("https://auth.world.org/api/v1/mole/grant").unwrap();
        assert_eq!(
            well_known(&grant, "oauth-protected-resource").as_str(),
            "https://auth.world.org/.well-known/oauth-protected-resource/api/v1/mole/grant"
        );
        let issuer = Url::parse("https://auth.world.org/mcp").unwrap();
        assert_eq!(
            well_known(&issuer, "oauth-authorization-server").as_str(),
            "https://auth.world.org/.well-known/oauth-authorization-server/mcp"
        );
    }

    #[test]
    fn the_matching_response_yields_its_code() {
        assert_eq!(
            authorization().response(&format!("/callback?code=c1{STATE_AND_ISSUER}")),
            Response::Code("c1".to_owned())
        );
    }

    #[test]
    fn responses_for_another_request_or_issuer_are_stale() {
        for target in [
            "/callback?code=c1&state=s2&iss=https%3A%2F%2Fauth.world.org%2Fmcp",
            "/callback?code=c1&state=s1&iss=https%3A%2F%2Fevil.test",
            "/callback?code=c1&state=s1",
        ] {
            assert_eq!(authorization().response(target), Response::Stale);
        }
        assert_eq!(authorization().response("/favicon.ico"), Response::Other);
    }

    #[test]
    fn error_codes_are_kept_to_short_tokens() {
        assert_eq!(
            authorization().response(&format!("/callback?error=access_denied{STATE_AND_ISSUER}")),
            Response::Denied("access_denied".to_owned())
        );
        assert_eq!(
            authorization().response(&format!("/callback?error=%3Cb%3E{STATE_AND_ISSUER}")),
            Response::Denied("unknown_error".to_owned())
        );
    }
}
