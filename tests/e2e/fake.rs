//! An in-process World IdP, built from ec-ihat's own Anchor functions.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Form, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, RETRY_AFTER};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ec_ihat::AnchorState;
use mole_plugin::oauth::{CLIENT_ID, SCOPE};
use reqwest::Url;
use serde_json::json;
use sha2::{Digest, Sha256};

pub const CTX_ISS: &[u8] = b"2026-12";
/// The most endorsements the fake anchor grants at a time.
const MAX_GRANT: u16 = 5;

pub struct Fake {
    pub base: String,
    anchor: ec_ihat::SecretKey,
    world: Mutex<World>,
}

/// What the fake services remember, and the faults a test sets up.
#[derive(Default)]
pub struct World {
    pub grants: usize,
    pub refreshes: usize,
    pub token_lifetime: u64,
    pub access_tokens: HashSet<String>,
    pub refresh_tokens: HashSet<String>,
    pub deny_next: bool,
    pub budget_spent: bool,
    /// Revokes every access token once the next grant's first exchange succeeds.
    pub revoke_after_commit: bool,
    tokens_issued: usize,
    /// Each code's PKCE challenge and redirect URI.
    codes: HashMap<String, (String, String)>,
    grant_sessions: HashMap<Vec<u8>, Vec<AnchorState>>,
}

impl Fake {
    pub fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub fn grant_uri(&self) -> String {
        self.url("/api/v1/mole/grant")
    }

    fn issuer(&self) -> String {
        self.url("/mcp")
    }
}

/// Serves the fake World IdP on a free port.
pub async fn serve() -> Arc<Fake> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake = Arc::new(Fake {
        base: format!("http://{}", listener.local_addr().unwrap()),
        anchor: ec_ihat::SecretKey::from_seed(&[7; ec_ihat::SEED_LENGTH]).unwrap(),
        world: Mutex::new(World {
            token_lifetime: 3600,
            ..World::default()
        }),
    });
    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource/api/v1/mole/grant",
            get(resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/mcp",
            get(server_metadata),
        )
        .route("/mcp/authorize", get(authorize))
        .route("/mcp/token", post(token))
        .route(
            "/api/v1/mole/anchor-configuration",
            get(anchor_configuration),
        )
        .route("/api/v1/mole/grant", post(grant))
        .with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    fake
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A `<V>` of fewer than 2^14 bytes.
fn vector(content: &[u8]) -> Vec<u8> {
    let mut out = match content.len() {
        n @ 0..0x40 => vec![n as u8],
        n => (n as u16 | 0x4000).to_be_bytes().to_vec(),
    };
    out.extend_from_slice(content);
    out
}

fn read_vector(b: &[u8]) -> (&[u8], &[u8]) {
    let (n, prefix) = match b[0] >> 6 {
        0 => (usize::from(b[0]), 1),
        _ => (usize::from(u16::from_be_bytes([b[0] & 0x3f, b[1]])), 2),
    };
    b[prefix..].split_at(n)
}

fn oauth_error(status: StatusCode, error: &str) -> Response {
    (status, axum::Json(json!({ "error": error }))).into_response()
}

async fn resource_metadata(State(fake): State<Arc<Fake>>) -> Response {
    axum::Json(json!({
        "resource": fake.grant_uri(),
        "authorization_servers": [fake.issuer()],
        "scopes_supported": [SCOPE],
    }))
    .into_response()
}

async fn server_metadata(State(fake): State<Arc<Fake>>) -> Response {
    axum::Json(json!({
        "issuer": fake.issuer(),
        "authorization_endpoint": fake.url("/mcp/authorize"),
        "token_endpoint": fake.url("/mcp/token"),
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

/// The person approves at once, unless the test denies the next request.
async fn authorize(
    State(fake): State<Arc<Fake>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["scope"], SCOPE);
    assert_eq!(query["resource"], fake.grant_uri());
    assert_eq!(query["code_challenge_method"], "S256");
    let mut callback = Url::parse(&query["redirect_uri"]).unwrap();
    callback
        .query_pairs_mut()
        .append_pair("state", &query["state"])
        .append_pair("iss", &fake.issuer());
    let mut world = fake.world();
    if std::mem::take(&mut world.deny_next) {
        callback
            .query_pairs_mut()
            .append_pair("error", "access_denied");
    } else {
        world.tokens_issued += 1;
        let code = format!("code-{}", world.tokens_issued);
        let binding = (
            query["code_challenge"].clone(),
            query["redirect_uri"].clone(),
        );
        world.codes.insert(code.clone(), binding);
        callback.query_pairs_mut().append_pair("code", &code);
    }
    (StatusCode::SEE_OTHER, [(LOCATION, callback.to_string())]).into_response()
}

/// Codes and refresh tokens work once, so refresh tokens rotate.
async fn token(
    State(fake): State<Arc<Fake>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    assert_eq!(form["client_id"], CLIENT_ID);
    assert_eq!(form["resource"], fake.grant_uri());
    let mut world = fake.world();
    let valid = match form["grant_type"].as_str() {
        "authorization_code" => {
            world
                .codes
                .remove(&form["code"])
                .is_some_and(|(challenge, redirect_uri)| {
                    challenge == b64(&Sha256::digest(&form["code_verifier"]))
                        && redirect_uri == form["redirect_uri"]
                })
        }
        "refresh_token" => {
            world.refreshes += 1;
            world.refresh_tokens.remove(&form["refresh_token"])
        }
        _ => false,
    };
    if !valid {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    world.tokens_issued += 1;
    let (access, refresh) = (
        format!("access-{}", world.tokens_issued),
        format!("refresh-{}", world.tokens_issued),
    );
    world.access_tokens.insert(access.clone());
    world.refresh_tokens.insert(refresh.clone());
    axum::Json(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": world.token_lifetime,
        "refresh_token": refresh,
        "scope": SCOPE,
    }))
    .into_response()
}

async fn anchor_configuration(State(fake): State<Arc<Fake>>) -> Response {
    axum::Json(json!({
        "grant-uri": fake.grant_uri(),
        "endorsement-type": 2,
        "ciphersuite": "P256-SHA256",
        "anchor-key": b64(&fake.anchor.public_key().to_bytes()),
        "issuance-epoch": b64(CTX_ISS),
    }))
    .into_response()
}

/// Both exchanges of an EC-IHAT grant, told apart by length: a count is two bytes.
async fn grant(State(fake): State<Arc<Fake>>, headers: HeaderMap, body: Bytes) -> Response {
    let mut world = fake.world();
    let authorized = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| world.access_tokens.contains(token));
    if !authorized {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_token");
    }
    if world.budget_spent {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, "3600")],
            axum::Json(json!({ "error": "budget_exhausted" })),
        )
            .into_response();
    }
    let content_type = [(
        CONTENT_TYPE,
        "application/mole-endorsement-response; type=0002",
    )];
    if let Ok(count) = <[u8; 2]>::try_from(&body[..]) {
        let (states, commitments): (Vec<AnchorState>, Vec<Vec<u8>>) =
            (0..u16::from_be_bytes(count).min(MAX_GRANT))
                .map(|_| ec_ihat::commit(CTX_ISS).unwrap())
                .map(|(state, commitment)| (state, commitment.to_bytes().to_vec()))
                .unzip();
        world.grants += 1;
        let session_id = vec![world.grants as u8; 32];
        world.grant_sessions.insert(session_id.clone(), states);
        if std::mem::take(&mut world.revoke_after_commit) {
            world.access_tokens.clear();
        }
        let body = [&session_id[..], &vector(&commitments.concat())].concat();
        return (StatusCode::OK, content_type, body).into_response();
    }
    let (session_id, challenges) = body.split_at(32);
    let states = world.grant_sessions.remove(session_id).unwrap();
    let responses: Vec<Vec<u8>> = states
        .into_iter()
        .zip(read_vector(challenges).0.chunks(32))
        .map(|(state, challenge)| {
            let challenge = ec_ihat::ChallengeMessage::from_bytes(challenge).unwrap();
            ec_ihat::respond(&fake.anchor, state, &challenge)
                .unwrap()
                .to_bytes()
                .to_vec()
        })
        .collect();
    (StatusCode::OK, content_type, vector(&responses.concat())).into_response()
}
