//! The Client side of an EC-IHAT grant from the World IdP anchor ([Protocols §4.4]) over HTTP ([HTTP Transport §6.1]).
//!
//! [Protocols §4.4]: https://datatracker.ietf.org/doc/html/draft-jms-mole-protocols-01#section-4.4
//! [HTTP Transport §6.1]: https://datatracker.ietf.org/doc/html/draft-jms-mole-http-transport-01#section-6.1

use std::num::NonZeroU16;

use ec_ihat::{ClientState, CommitMessage, Endorsement, PublicKey, ResponseMessage};
use reqwest::{StatusCode, Url, header};
use serde::Deserialize;

use crate::oauth;
use crate::wire::{base64url, parse_vector, put_vector};
use crate::{CIPHERSUITE, ENDORSEMENT_TYPE};

/// ctx_red for every MoLE redemption (Protocols §4.4.1).
pub const CTX_RED: &[u8] = b"MOLE-EC-IHAT-ctx_red-v1";

const SESSION_ID_LENGTH: usize = 32;
const SCALAR_LENGTH: usize = 32;
const RESPONSE_LENGTH: usize = 3 * SCALAR_LENGTH;
const REQUEST_MEDIA_TYPE: &str = "application/mole-endorsement-request; type=0002";
/// Compared with whitespace removed.
const RESPONSE_MEDIA_TYPE: &str = "application/mole-endorsement-response;type=0002";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request to the anchor failed")]
    Request(#[from] reqwest::Error),
    /// The anchor rejected the token before counting a session, so a renewed token may try again.
    #[error("the anchor rejected this tool's World ID token")]
    Unauthorized,
    #[error("the account's endorsement budget is spent; {}", retry_hint(.retry_after.as_deref()))]
    BudgetSpent { retry_after: Option<String> },
    #[error("the anchor returned HTTP {status} ({})", .error.as_deref().unwrap_or("no error code"))]
    Refused {
        status: StatusCode,
        error: Option<String>,
    },
    #[error("the anchor sent a malformed {0}")]
    Malformed(&'static str),
    #[error("EC-IHAT failed")]
    Endorsement(#[from] ec_ihat::Error),
}

/// Retry-After is either seconds or an HTTP date.
fn retry_hint(retry_after: Option<&str>) -> String {
    match retry_after {
        Some(seconds) if seconds.parse::<u64>().is_ok() => format!("retry after {seconds} seconds"),
        Some(date) => format!("retry after {date}"),
        None => "retry later".to_owned(),
    }
}

/// An anchor's configuration, as a grant needs it.
pub(crate) struct Anchor {
    pub grant_uri: Url,
    pub public_key: PublicKey,
    pub ctx_iss: Vec<u8>,
}

/// The anchor's configuration document (Protocols §6).
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct AnchorConfiguration {
    grant_uri: String,
    endorsement_type: u16,
    ciphersuite: String,
    anchor_key: String,
    issuance_epoch: String,
}

/// Fetches the configuration of the issuer's anchor.
pub(crate) async fn fetch_anchor(http: &reqwest::Client, issuer: &Url) -> Result<Anchor, Error> {
    let response = http
        .get(
            issuer
                .join("/api/v1/mole/anchor-configuration")
                .map_err(|_| Error::Malformed("issuer"))?,
        )
        .send()
        .await?;
    let config: AnchorConfiguration = response.error_for_status()?.json().await?;
    if config.endorsement_type != ENDORSEMENT_TYPE || config.ciphersuite != CIPHERSUITE {
        return Err(Error::Malformed(
            "anchor configuration: not EC-IHAT P256-SHA256",
        ));
    }
    let grant_uri = Url::parse(&config.grant_uri)
        .map_err(|_| Error::Malformed("anchor configuration grant-uri"))?;
    let anchor_key = base64url::decode(&config.anchor_key)
        .and_then(|key| key.try_into().ok())
        .ok_or(Error::Malformed("anchor configuration anchor-key"))?;
    Ok(Anchor {
        grant_uri,
        public_key: PublicKey::from_bytes(&anchor_key)?,
        ctx_iss: base64url::decode(&config.issuance_epoch)
            .ok_or(Error::Malformed("anchor configuration issuance-epoch"))?,
    })
}

/// Runs both exchanges of a grant for up to `count` endorsements, authenticated with a World IdP access token.
///
/// Neither POST is retried, since the anchor counts every granted session against the account's budget.
pub(crate) async fn grant(
    http: &reqwest::Client,
    anchor: &Anchor,
    count: NonZeroU16,
    token: &str,
) -> Result<Vec<Endorsement>, Error> {
    let count = count.get();
    let commitments = post_grant(http, anchor, token, count.to_be_bytes().to_vec()).await?;
    let (states, challenges) = challenge(anchor, count, &commitments)?;
    // By now the anchor has counted the session, so a rejected token here must not look retryable.
    let responses = post_grant(http, anchor, token, challenges)
        .await
        .map_err(|err| match err {
            Error::Unauthorized => Error::Refused {
                status: StatusCode::UNAUTHORIZED,
                error: None,
            },
            err => err,
        })?;
    finalize(anchor, states, &responses)
}

async fn post_grant(
    http: &reqwest::Client,
    anchor: &Anchor,
    token: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    let response = http
        .post(anchor.grant_uri.clone())
        .bearer_auth(token)
        .header(header::CONTENT_TYPE, REQUEST_MEDIA_TYPE)
        .body(body)
        .send()
        .await?;
    let response = check(response).await?;
    let media_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if media_type
        .split_whitespace()
        .collect::<String>()
        .to_ascii_lowercase()
        != RESPONSE_MEDIA_TYPE
    {
        return Err(Error::Malformed("grant response media type"));
    }
    Ok(response.bytes().await?.to_vec())
}

/// Turns a grant's error status into an [`Error`], with the error code World IdP sends.
async fn check(response: reqwest::Response) -> Result<reqwest::Response, Error> {
    match response.status() {
        status if status.is_success() => Ok(response),
        StatusCode::UNAUTHORIZED => Err(Error::Unauthorized),
        StatusCode::TOO_MANY_REQUESTS => Err(Error::BudgetSpent {
            retry_after: response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
        }),
        status => Err(Error::Refused {
            status,
            error: oauth::response_error(response).await,
        }),
    }
}

/// Answers GrantCommitments with GrantChallenges, keeping each session's state in order.
fn challenge(
    anchor: &Anchor,
    count: u16,
    body: &[u8],
) -> Result<(Vec<ClientState>, Vec<u8>), Error> {
    let (session_id, commitments) = body
        .split_at_checked(SESSION_ID_LENGTH)
        .ok_or(Error::Malformed("GrantCommitments"))?;
    let commitments = parse_vector(
        commitments,
        CommitMessage::<ec_ihat::DefaultBackend>::LENGTH,
    )
    .ok_or(Error::Malformed("GrantCommitments"))?;
    if commitments.is_empty() || commitments.len() > usize::from(count) {
        return Err(Error::Malformed(
            "GrantCommitments: wrong number of commitments",
        ));
    }
    let mut states = Vec::with_capacity(commitments.len());
    let mut challenges = Vec::with_capacity(commitments.len());
    for commitment in commitments {
        let (state, message) = ec_ihat::challenge(
            &anchor.public_key,
            &anchor.ctx_iss,
            CTX_RED,
            &CommitMessage::from_bytes(commitment)?,
        )?;
        states.push(state);
        challenges.push(message.to_bytes());
    }
    let mut out = session_id.to_vec();
    put_vector(&mut out, &challenges.concat());
    Ok((states, out))
}

/// Finalizes GrantResponses. Any failure discards the whole batch (Protocols §4.4.2).
fn finalize(
    anchor: &Anchor,
    states: Vec<ClientState>,
    body: &[u8],
) -> Result<Vec<Endorsement>, Error> {
    let responses =
        parse_vector(body, RESPONSE_LENGTH).ok_or(Error::Malformed("GrantResponses"))?;
    if responses.len() != states.len() {
        return Err(Error::Malformed(
            "GrantResponses: wrong number of responses",
        ));
    }
    states
        .into_iter()
        .zip(responses)
        .map(|(state, response)| {
            Ok(ec_ihat::finalize(
                &anchor.public_key,
                state,
                &ResponseMessage::from_bytes(response)?,
            )?)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ec_ihat::{AnchorState, ChallengeMessage, DefaultBackend, SecretKey};

    use super::*;

    const CTX_ISS: &[u8] = b"2026-12";
    const SESSION_ID: [u8; SESSION_ID_LENGTH] = [0x11; SESSION_ID_LENGTH];

    fn test_anchor() -> (SecretKey, Anchor) {
        let secret_key = SecretKey::from_seed(&[7; ec_ihat::SEED_LENGTH]).unwrap();
        let anchor = Anchor {
            grant_uri: Url::parse("https://idp.test/api/v1/mole/grant").unwrap(),
            public_key: secret_key.public_key(),
            ctx_iss: CTX_ISS.to_vec(),
        };
        (secret_key, anchor)
    }

    /// The anchor's side of exchange 1: `count` sessions and their GrantCommitments.
    fn grant_commitments(count: usize) -> (Vec<AnchorState>, Vec<u8>) {
        let (states, commitments): (Vec<AnchorState>, Vec<_>) = (0..count)
            .map(|_| ec_ihat::commit::<DefaultBackend>(CTX_ISS).unwrap())
            .map(|(state, commitment)| (state, commitment.to_bytes()))
            .unzip();
        let mut body = SESSION_ID.to_vec();
        put_vector(&mut body, &commitments.concat());
        (states, body)
    }

    #[test]
    fn grant_messages_finalize_into_endorsements() {
        let (secret_key, anchor) = test_anchor();
        let (anchor_states, commitments) = grant_commitments(2);

        let (client_states, challenges) = challenge(&anchor, 2, &commitments).unwrap();
        assert_eq!(challenges[..SESSION_ID_LENGTH], SESSION_ID);
        assert_eq!(
            challenges[SESSION_ID_LENGTH..SESSION_ID_LENGTH + 2],
            [0x40, 0x40]
        ); // Two 32-byte challenges need a two-byte prefix for 64.
        assert_eq!(challenges.len(), SESSION_ID_LENGTH + 2 + 64);

        let responses: Vec<[u8; RESPONSE_LENGTH]> = anchor_states
            .into_iter()
            .zip(parse_vector(&challenges[SESSION_ID_LENGTH..], SCALAR_LENGTH).unwrap())
            .map(|(state, message)| {
                ec_ihat::respond(
                    &secret_key,
                    state,
                    &ChallengeMessage::from_bytes(message).unwrap(),
                )
                .unwrap()
                .to_bytes()
            })
            .collect();
        let mut body = Vec::new();
        put_vector(&mut body, &responses.concat());

        let endorsements = finalize(&anchor, client_states, &body).unwrap();
        assert_eq!(endorsements.len(), 2);
        for endorsement in &endorsements {
            ec_ihat::verify(&anchor.public_key, endorsement, CTX_ISS, CTX_RED).unwrap();
        }
    }

    #[test]
    fn challenge_rejects_more_commitments_than_requested() {
        let (_, anchor) = test_anchor();
        let (_, commitments) = grant_commitments(2);
        assert!(matches!(
            challenge(&anchor, 1, &commitments),
            Err(Error::Malformed(_))
        ));
    }
}
