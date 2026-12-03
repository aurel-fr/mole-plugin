//! The Client side of EC-ACT with a Moderator ([Protocols §5.2]) over HTTP ([HTTP Transport §6]).
//!
//! [Protocols §5.2]: https://datatracker.ietf.org/doc/html/draft-jms-mole-protocols-01#section-5.2
//! [HTTP Transport §6]: https://datatracker.ietf.org/doc/html/draft-jms-mole-http-transport-01#section-6

use ec_act::{
    ClientIssuanceState, ClientSpendState, Credential, IssueResponseMessage, Params, RefundMessage,
};
use ec_ihat::Endorsement;
use reqwest::header::AUTHORIZATION;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::anchor::CTX_RED;
use crate::mole_header::{self, CredentialField};
use crate::store::StoredEndorsement;
use crate::wire::{Reader, base64url, put_vector};
use crate::{CIPHERSUITE, CREDENTIAL_TYPE, ENDORSEMENT_TYPE};

pub(crate) const REDEMPTION_CHALLENGE_LENGTH: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request to the Moderator failed")]
    Request(#[from] reqwest::Error),
    #[error("the Moderator refused the request with HTTP {0}")]
    Refused(StatusCode),
    #[error("the Moderator sent a malformed {0}")]
    Malformed(&'static str),
    #[error(
        "the Moderator doesn't accept the World IdP anchor for issuance epoch {}",
        String::from_utf8_lossy(.0)
    )]
    AnchorNotAccepted(Vec<u8>),
    #[error("EC-IHAT failed")]
    Endorsement(#[from] ec_ihat::Error),
    #[error("EC-ACT failed")]
    Credential(#[from] ec_act::Error),
}

impl Error {
    /// Whether a failed Redeem & Issue request left the endorsement unspent: the Moderator
    /// refused it before accepting it (HTTP Transport §6.5), or the request never reached it.
    pub(crate) fn keeps_endorsement(&self) -> bool {
        match self {
            Self::Refused(status) => matches!(
                *status,
                StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            Self::Request(err) => err.is_connect(),
            _ => false,
        }
    }
}

/// A Moderator's configuration (Protocols §6), keeping the anchor sets and keys this client supports.
pub(crate) struct Configuration {
    pub url: Url,
    pub issuance_uri: Url,
    pub anchor_sets: Vec<AnchorSet>,
    pub credential_keys: Vec<CredentialKey>,
}

pub(crate) struct AnchorSet {
    pub ctx_iss: Vec<u8>,
    /// SerializeElement(pkA) of each anchor, in order.
    pub keys: Vec<Vec<u8>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CredentialKey {
    /// SerializeElement(pkM).
    #[serde(with = "base64url")]
    pub public_key: Vec<u8>,
    #[serde(with = "base64url")]
    pub credential_context: Vec<u8>,
    pub balance_width: u8,
    /// Seconds the Moderator keeps a presentation's result for recovery.
    pub result_retention: u64,
}

/// The EC-ACT Challenge (Protocols §5.2.3).
pub(crate) struct CreditChallenge {
    pub octets: Vec<u8>,
    pub spend_amount: u64,
    pub max_top_up: u64,
    pub credential_context: Vec<u8>,
}

/// A Redeem & Issue request, built before it is sent.
pub(crate) struct IssuanceRequest {
    authorization: String,
    state: ClientIssuanceState,
}

/// A presentation, whose spend state must be saved before it is sent (Protocols §5.2.4).
pub(crate) struct Presentation {
    pub spend_state: Vec<u8>,
    /// PresentationAndUpdate.
    pub octets: Vec<u8>,
    pub recovery_handle: Vec<u8>,
}

impl Configuration {
    /// The anchor set for `ctx_iss` that holds `anchor_key`, and the key's index in it.
    pub fn anchor_set(&self, ctx_iss: &[u8], anchor_key: &[u8]) -> Option<(&AnchorSet, usize)> {
        self.anchor_sets
            .iter()
            .filter(|set| set.ctx_iss == ctx_iss)
            .find_map(|set| Some((set, set.keys.iter().position(|key| key == anchor_key)?)))
    }
}

impl CredentialKey {
    /// ctx_cred = credential_context || I2OSP(L, 1) (Protocols §5.2.1).
    pub fn ctx_cred(&self) -> Vec<u8> {
        [&self.credential_context[..], &[self.balance_width]].concat()
    }

    pub fn key_id(&self) -> [u8; 32] {
        Sha256::digest(&self.public_key).into()
    }

    pub fn params(&self) -> Result<Params, Error> {
        Ok(Params::new(self.balance_width)?)
    }

    fn ec_act_public_key(&self) -> Result<ec_act::PublicKey, Error> {
        let bytes = self
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Malformed("credential-key"))?;
        Ok(ec_act::PublicKey::from_bytes(bytes)?)
    }
}

impl CreditChallenge {
    pub fn parse(octets: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(octets);
        let spend_amount = reader.u64()?;
        let max_top_up = reader.u64()?;
        let credential_context = reader.vector()?.to_vec();
        reader.vector()?; // request_context, bound through the digest of the whole challenge.
        reader.finish()?;
        Some(Self {
            octets: octets.to_vec(),
            spend_amount,
            max_top_up,
            credential_context,
        })
    }

    /// Whether `credential` can pay this challenge: spending needs s <= c and c + a < 2^L.
    pub fn payable_with(&self, params: &Params, credential: &Credential) -> bool {
        let balance = credential.balance();
        balance >= self.spend_amount
            && u128::from(balance) + u128::from(self.max_top_up) <= u128::from(params.max_amount())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct ConfigurationJson {
    issuance_uri: String,
    endorsements: Vec<serde_json::Value>,
    credential_keys: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct AnchorSetJson {
    endorsement_type: u16,
    ciphersuite: String,
    issuance_epoch: String,
    anchor_set: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct CredentialKeyJson {
    credential_type: u16,
    credential_key: String,
    ciphersuite: String,
    balance_width: u8,
    credential_context: String,
    result_retention: u64,
}

/// Fetches the configuration, skipping entries of other types and ciphersuites as clients must.
pub(crate) async fn fetch_configuration(
    http: &reqwest::Client,
    url: &Url,
) -> Result<Configuration, Error> {
    let response = http.get(url.clone()).send().await?;
    if !response.status().is_success() {
        return Err(Error::Refused(response.status()));
    }
    let json: ConfigurationJson = response.json().await?;
    let anchor_sets = json
        .endorsements
        .into_iter()
        .filter_map(|entry| serde_json::from_value::<AnchorSetJson>(entry).ok())
        .filter(|entry| {
            entry.endorsement_type == ENDORSEMENT_TYPE && entry.ciphersuite == CIPHERSUITE
        })
        .map(|entry| {
            Some(AnchorSet {
                ctx_iss: base64url::decode(&entry.issuance_epoch)?,
                keys: entry
                    .anchor_set
                    .iter()
                    .map(|key| base64url::decode(key))
                    .collect::<Option<_>>()?,
            })
        })
        .collect::<Option<_>>()
        .ok_or(Error::Malformed("configuration endorsements"))?;
    let credential_keys = json
        .credential_keys
        .into_iter()
        .filter_map(|entry| serde_json::from_value::<CredentialKeyJson>(entry).ok())
        .filter(|entry| {
            entry.credential_type == CREDENTIAL_TYPE && entry.ciphersuite == CIPHERSUITE
        })
        .map(|entry| {
            Some(CredentialKey {
                public_key: base64url::decode(&entry.credential_key)?,
                credential_context: base64url::decode(&entry.credential_context)?,
                balance_width: entry.balance_width,
                result_retention: entry.result_retention,
            })
        })
        .collect::<Option<_>>()
        .ok_or(Error::Malformed("configuration credential-keys"))?;
    Ok(Configuration {
        url: url.clone(),
        issuance_uri: Url::parse(&json.issuance_uri)
            .map_err(|_| Error::Malformed("configuration issuance-uri"))?,
        anchor_sets,
        credential_keys,
    })
}

/// Redeems the endorsement and requests a credential in one Authorization (HTTP Transport §6.2).
pub(crate) fn issuance_request(
    config: &Configuration,
    key: &CredentialKey,
    redemption_challenge: &[u8],
    endorsement: &StoredEndorsement,
) -> Result<IssuanceRequest, Error> {
    let (set, index) = config
        .anchor_set(&endorsement.ctx_iss, &endorsement.anchor_key)
        .ok_or_else(|| Error::AnchorNotAccepted(endorsement.ctx_iss.clone()))?;
    let anchor_set = set
        .keys
        .iter()
        .map(|key| {
            let bytes = key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("anchor-set"))?;
            Ok(ec_ihat::PublicKey::from_bytes(bytes)?)
        })
        .collect::<Result<Vec<ec_ihat::PublicKey>, Error>>()?;
    let redemption = ec_ihat::redeem(
        &anchor_set,
        index,
        Endorsement::from_bytes(&endorsement.endorsement)?,
        &endorsement.ctx_iss,
        CTX_RED,
        &Sha256::digest(redemption_challenge),
    )?;
    let (state, request) = ec_act::issue_request(&key.params()?)?;
    // IssuanceRequest: the key ID's last byte, the credential context, then the request (Protocols §5.2.2).
    let mut issuance_request = vec![key.key_id()[31]];
    put_vector(&mut issuance_request, &key.credential_context);
    issuance_request.extend_from_slice(&request.to_bytes());
    let authorization = mole_header::authorization(&[
        ("redeem", ENDORSEMENT_TYPE, &redemption.to_bytes()),
        ("credential-request", CREDENTIAL_TYPE, &issuance_request),
    ]);
    Ok(IssuanceRequest {
        authorization,
        state,
    })
}

/// Sends a Redeem & Issue request and finalizes the credential the Moderator issues.
pub(crate) async fn issue(
    http: &reqwest::Client,
    config: &Configuration,
    key: &CredentialKey,
    request: IssuanceRequest,
) -> Result<Credential, Error> {
    let response = http
        .post(config.issuance_uri.clone())
        .header(AUTHORIZATION, request.authorization)
        .send()
        .await?;
    if response.status() != StatusCode::OK {
        return Err(Error::Refused(response.status()));
    }
    let Some(CredentialField::Response(CREDENTIAL_TYPE, payload)) =
        mole_header::credential_field(response.headers())
    else {
        return Err(Error::Malformed("issuance response"));
    };
    let params = key.params()?;
    let response = IssueResponseMessage::from_bytes(&params, &payload)?;
    Ok(ec_act::finalize_issue(
        &params,
        &key.ec_act_public_key()?,
        &key.ctx_cred(),
        request.state,
        &response,
    )?)
}

/// Spends `challenge.spend_amount` from the credential (Protocols §5.2.3).
pub(crate) fn present(
    key: &CredentialKey,
    credential: Credential,
    challenge: &CreditChallenge,
) -> Result<Presentation, Error> {
    let (state, spend) = ec_act::prove_spend(
        &key.params()?,
        credential,
        &key.ctx_cred(),
        challenge.spend_amount,
        challenge.max_top_up,
        &Sha256::digest(&challenge.octets),
    )?;
    let key_id = key.key_id();
    let octets = [&key_id[..], &spend.to_bytes()].concat();
    // The recovery handle: the key ID, the nullifier and the presentation's digest (Protocols §5.2.5).
    let recovery_handle = [
        &key_id[..],
        &spend.nullifier(),
        &Sha256::digest(&octets)[..],
    ]
    .concat();
    Ok(Presentation {
        spend_state: state.to_bytes().to_vec(),
        octets,
        recovery_handle,
    })
}

/// Asks for a presentation's recorded update (HTTP Transport §6.4): `Some`, empty for NoUpdate,
/// or `None` when the Moderator has no record of it.
pub(crate) async fn recover(
    http: &reqwest::Client,
    issuance_uri: &Url,
    recovery_handle: &[u8],
) -> Result<Option<Vec<u8>>, Error> {
    let authorization =
        mole_header::authorization(&[("recovery", CREDENTIAL_TYPE, recovery_handle)]);
    let response = http
        .post(issuance_uri.clone())
        .header(AUTHORIZATION, authorization)
        .send()
        .await?;
    match response.status() {
        StatusCode::OK => match mole_header::credential_field(response.headers()) {
            Some(CredentialField::Update(CREDENTIAL_TYPE, update)) => Ok(Some(update)),
            _ => Err(Error::Malformed("recovery response")),
        },
        StatusCode::NOT_FOUND => Ok(None),
        status => Err(Error::Refused(status)),
    }
}

/// Finalizes an update into the replacement credential.
pub(crate) fn finalize_update(
    key: &CredentialKey,
    spend_state: &[u8],
    update: &[u8],
) -> Result<Credential, Error> {
    let params = key.params()?;
    let state = ClientSpendState::from_bytes(&params, spend_state)?;
    let refund = RefundMessage::from_bytes(&params, update)?;
    Ok(ec_act::finalize_refund(
        &params,
        &key.ec_act_public_key()?,
        &key.ctx_cred(),
        state,
        &refund,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credit_challenges_parse_amounts_and_context() {
        let mut octets = [10u64.to_be_bytes(), 2u64.to_be_bytes()].concat();
        put_vector(&mut octets, b"ctx-v1");
        put_vector(&mut octets, b"");
        let challenge = CreditChallenge::parse(&octets).unwrap();
        assert_eq!((challenge.spend_amount, challenge.max_top_up), (10, 2));
        assert_eq!(challenge.credential_context, b"ctx-v1");
        octets.push(0);
        assert!(CreditChallenge::parse(&octets).is_none());
    }

    #[test]
    fn ctx_cred_appends_the_balance_width() {
        let key = CredentialKey {
            public_key: vec![],
            credential_context: b"ctx".to_vec(),
            balance_width: 8,
            result_retention: 300,
        };
        assert_eq!(key.ctx_cred(), b"ctx\x08");
    }
}
