//! The MoLE client: a GET that answers a Moderator's challenges with credentials redeemed from World IdP endorsements.

use std::fmt;
use std::io;
use std::num::NonZeroU16;
use std::ops::Range;

use ec_act::Credential;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use reqwest::{StatusCode, Url};

use crate::anchor::{self, Anchor};
use crate::moderator::{self, Configuration, CreditChallenge, REDEMPTION_CHALLENGE_LENGTH};
use crate::mole_header::{self, CredentialField, Operation};
use crate::sign_in::{self, SignIn};
use crate::store::{
    CredentialOrigin, Guard, PendingSpend, State, Store, StoredCredential, StoredEndorsement,
};
use crate::{CREDENTIAL_TYPE, ENDORSEMENT_TYPE, report, unix_now};

/// The most of a response body that [`MoleClient::fetch`] reads.
pub const BODY_LIMIT: usize = 100_000;

pub struct MoleClient {
    http: reqwest::Client,
    issuer: Url,
    moderator_configuration: Option<Url>,
    store: Store,
    sign_in: SignIn,
}

#[derive(Debug)]
pub struct Fetched {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub location: Option<String>,
    /// What became of the credential, when one was presented.
    pub mole: Option<Settled>,
    pub body: String,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct Endorsements {
    pub granted: usize,
    /// Endorsements now held for the anchor's key and issuance epoch.
    pub held: usize,
    pub epoch: String,
}

/// What became of a presented credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settled {
    /// The Moderator's update replaced it, holding `balance` credits.
    Replaced { balance: u64, recovered: bool },
    /// The Moderator ended its chain.
    Ended,
    /// Its update is gone, and the credential with it.
    Lost,
    /// Its update hasn't arrived; the next challenge recovers it.
    Pending,
    /// Recovering its update failed; the next challenge tries again.
    RecoveryFailed(String),
    /// The request never reached the site, so the credential was kept.
    Kept,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("url must be an absolute https URL")]
    InvalidUrl,
    #[error("the URL asks for a Mole credential, but no Moderator is configured")]
    NoModerator,
    #[error("the Moderator challenged with a credential context its configuration doesn't list")]
    UnknownCredentialContext,
    #[error("a new credential is needed, but the Moderator sent no redeem-0002 challenge")]
    NoRedeemChallenge,
    #[error("a new credential can't pay the Moderator's challenge")]
    Unaffordable,
    #[error("request failed")]
    Request(#[from] reqwest::Error),
    #[error("the request with the presentation failed")]
    PresentationFailed {
        #[source]
        source: reqwest::Error,
        settled: Settled,
    },
    #[error(transparent)]
    SignIn(#[from] sign_in::Error),
    #[error(transparent)]
    Anchor(#[from] anchor::Error),
    #[error(transparent)]
    Moderator(#[from] moderator::Error),
    #[error("couldn't read or write the state file")]
    Store(#[from] io::Error),
}

impl fmt::Display for Settled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Replaced { balance, recovered: false } => {
                write!(f, "Presented a credential; {balance} credits left.")
            }
            Self::Replaced { balance, recovered: true } => {
                write!(f, "Recovered the Moderator's lost credential update; {balance} credits left.")
            }
            Self::Ended => f.write_str(
                "The Moderator ended this credential; the next challenge redeems a new endorsement.",
            ),
            Self::Lost => f.write_str(
                "The Moderator's credential update was lost, and the credential with it; \
                 the next challenge redeems a new endorsement.",
            ),
            Self::Pending => f.write_str(
                "The Moderator's credential update hasn't arrived; the next challenge recovers it.",
            ),
            Self::RecoveryFailed(reason) => write!(
                f,
                "Recovering the Moderator's credential update failed: {reason}; the next challenge tries again."
            ),
            Self::Kept => f.write_str("The request didn't reach the site, so the credential was kept."),
        }
    }
}

impl MoleClient {
    /// `callback_port` is the sign-in callback's port on 127.0.0.1, or 0 for a free one.
    pub fn new(
        http: reqwest::Client,
        issuer: Url,
        moderator_configuration: Option<Url>,
        store: Store,
        callback_port: u16,
    ) -> Self {
        Self {
            sign_in: SignIn::new(http.clone(), store.clone(), callback_port),
            http,
            issuer,
            moderator_configuration,
            store,
        }
    }

    /// Gets up to `count` endorsements from the anchor and keeps them in the state file.
    /// The anchor may grant fewer (Protocols §4.4.2).
    pub async fn get_endorsements(&self, count: NonZeroU16) -> Result<Endorsements, Error> {
        let mut guard = self.store.lock().await?;
        let anchor = anchor::fetch_anchor(&self.http, &self.issuer).await?;
        let granted = self.grant(&mut guard, &anchor, count).await?;
        let issuer = self.issuer_origin();
        let anchor_key = anchor.public_key.to_bytes();
        let held = guard
            .state
            .endorsements
            .iter()
            .filter(|e| {
                e.issuer == issuer && e.anchor_key == anchor_key[..] && e.ctx_iss == anchor.ctx_iss
            })
            .count();
        Ok(Endorsements {
            granted: granted.len(),
            held,
            epoch: String::from_utf8_lossy(&anchor.ctx_iss).into_owned(),
        })
    }

    /// Finishes the waiting sign-in with the callback URL the person's browser ended on.
    pub async fn finish_sign_in(&self, callback_url: &str) -> Result<(), Error> {
        Ok(self.sign_in.finish(callback_url).await?)
    }

    /// GETs `url`, answering a 401 EC-ACT challenge with a credential and redeeming an endorsement for one when needed.
    pub async fn fetch(&self, url: &str) -> Result<Fetched, Error> {
        let url = Url::parse(url).map_err(|_| Error::InvalidUrl)?;
        let response = self.get(&url, None).await?;
        // A challenge on a success is optional, and answering it would spend credits for nothing.
        let Some(first) = challenged(&response) else {
            return Ok(read(response).await?);
        };
        // Greasing (Protocols §3.2): a Moderator treats a presentation of an unknown type as none and challenges again.
        let (credit, redemption_challenge) = match greased_authorization() {
            None => first,
            Some(authorization) => {
                let response = self.get(&url, Some(authorization)).await?;
                match challenged(&response) {
                    Some(again) => again,
                    None => return Ok(read(response).await?),
                }
            }
        };

        let configuration_url = self
            .moderator_configuration
            .as_ref()
            .ok_or(Error::NoModerator)?;
        let config = moderator::fetch_configuration(&self.http, configuration_url).await?;
        let key = config
            .credential_keys
            .iter()
            .find(|key| key.credential_context == credit.credential_context)
            .ok_or(Error::UnknownCredentialContext)?;
        let origin = CredentialOrigin {
            configuration_url: config.url.clone(),
            issuance_uri: config.issuance_uri.clone(),
            key: key.clone(),
        };

        // A credential allows one presentation in flight (Protocols §5.2.4), so requests queue on the store's lock.
        let mut guard = self.store.lock().await?;
        self.recover_pending(&mut guard, &origin.configuration_url)
            .await?;
        let credential = match take_credential(&mut guard.state, &origin, &credit)? {
            Some(credential) => credential,
            None => {
                let challenge = redemption_challenge.ok_or(Error::NoRedeemChallenge)?;
                self.issue(&mut guard, &config, &origin, &challenge).await?;
                take_credential(&mut guard.state, &origin, &credit)?.ok_or(Error::Unaffordable)?
            }
        };
        let (response, settled) = self
            .present(&mut guard, origin, credential, &credit, url)
            .await?;
        drop(guard);
        match read(response).await {
            Ok(fetched) => Ok(Fetched {
                mole: Some(settled),
                ..fetched
            }),
            Err(source) => Err(Error::PresentationFailed { source, settled }),
        }
    }

    fn issuer_origin(&self) -> String {
        self.issuer.origin().ascii_serialization()
    }

    async fn get(
        &self,
        url: &Url,
        authorization: Option<String>,
    ) -> Result<reqwest::Response, Error> {
        let mut request = self.http.get(url.clone());
        if let Some(authorization) = authorization {
            request = request.header(AUTHORIZATION, authorization);
        }
        // An https_only client fails to build requests for other schemes.
        request.send().await.map_err(|err| {
            if err.is_builder() {
                Error::InvalidUrl
            } else {
                err.into()
            }
        })
    }

    /// Grants up to `count` endorsements and saves them, returning their indices in the state.
    async fn grant(
        &self,
        guard: &mut Guard,
        anchor: &Anchor,
        count: NonZeroU16,
    ) -> Result<Range<usize>, Error> {
        let token = self.sign_in.token(guard, &anchor.grant_uri).await?;
        let endorsements = match anchor::grant(&self.http, anchor, count, &token).await {
            // The token expired early or was revoked: renew it once, or ask for a new sign-in.
            Err(anchor::Error::Unauthorized) => {
                let token = self.sign_in.renew(guard, &anchor.grant_uri).await?;
                anchor::grant(&self.http, anchor, count, &token).await?
            }
            result => result?,
        };
        let issuer = self.issuer_origin();
        let anchor_key = anchor.public_key.to_bytes().to_vec();
        let start = guard.state.endorsements.len();
        guard
            .state
            .endorsements
            .extend(endorsements.iter().map(|endorsement| StoredEndorsement {
                issuer: issuer.clone(),
                anchor_key: anchor_key.clone(),
                ctx_iss: anchor.ctx_iss.clone(),
                endorsement: endorsement.to_bytes().to_vec(),
            }));
        guard.save().await?;
        Ok(start..guard.state.endorsements.len())
    }

    /// Redeems an endorsement that the Moderator accepts for a new credential and saves it,
    /// granting an endorsement first when none is held.
    async fn issue(
        &self,
        guard: &mut Guard,
        config: &Configuration,
        origin: &CredentialOrigin,
        redemption_challenge: &[u8],
    ) -> Result<(), Error> {
        let issuer = self.issuer_origin();
        let held = guard.state.endorsements.iter().position(|e| {
            e.issuer == issuer && config.anchor_set(&e.ctx_iss, &e.anchor_key).is_some()
        });
        let index = match held {
            Some(index) => index,
            None => {
                let anchor = anchor::fetch_anchor(&self.http, &self.issuer).await?;
                // Don't spend budget on an endorsement the Moderator would reject.
                if config
                    .anchor_set(&anchor.ctx_iss, &anchor.public_key.to_bytes())
                    .is_none()
                {
                    return Err(moderator::Error::AnchorNotAccepted(anchor.ctx_iss).into());
                }
                self.grant(guard, &anchor, NonZeroU16::MIN).await?.start
            }
        };
        let request = moderator::issuance_request(
            config,
            &origin.key,
            redemption_challenge,
            &guard.state.endorsements[index],
        )?;
        // Saved before the redemption leaves, so that an endorsement is never redeemed twice.
        let endorsement = guard.state.endorsements.remove(index);
        guard.save().await?;
        match moderator::issue(&self.http, config, &origin.key, request).await {
            Ok(credential) => guard.state.credentials.push(StoredCredential {
                origin: origin.clone(),
                credential: credential.to_bytes().to_vec(),
            }),
            // Last in line, so that an endorsement the Moderator keeps refusing can't block the others.
            Err(err) if err.keeps_endorsement() => {
                guard.state.endorsements.push(endorsement);
                guard.save().await?;
                return Err(err.into());
            }
            Err(err) => return Err(err.into()),
        }
        Ok(guard.save().await?)
    }

    /// Saves the pending spend, repeats the GET with the presentation and settles the credential
    /// with the Moderator's update.
    async fn present(
        &self,
        guard: &mut Guard,
        origin: CredentialOrigin,
        credential: Credential,
        credit: &CreditChallenge,
        url: Url,
    ) -> Result<(reqwest::Response, Settled), Error> {
        let unsent = credential.to_bytes().to_vec();
        let presentation = moderator::present(&origin.key, credential, credit)?;
        let pending = PendingSpend {
            origin,
            spend_state: presentation.spend_state,
            recovery_handle: presentation.recovery_handle,
            sent_at: unix_now(),
        };
        guard.state.pending.push(pending.clone());
        guard.save().await?; // Before the presentation leaves (Protocols §5.2.4).

        let authorization =
            mole_header::authorization(&[("presentation", CREDENTIAL_TYPE, &presentation.octets)]);
        let result = self
            .http
            .get(url)
            .header(AUTHORIZATION, authorization)
            .send()
            .await;
        let settled = match &result {
            Err(err) if err.is_connect() => {
                guard.state.remove_pending(&pending.recovery_handle);
                guard.state.credentials.push(StoredCredential {
                    origin: pending.origin.clone(),
                    credential: unsent,
                });
                Settled::Kept
            }
            // Without a response, the Moderator may not have recorded the result yet.
            Err(_) => Settled::Pending,
            Ok(response) => match mole_header::credential_field(response.headers()) {
                Some(CredentialField::Update(CREDENTIAL_TYPE, update)) => {
                    settle(&mut guard.state, &pending, &update, false)
                }
                // The update was lost on the way, or the presentation rejected (HTTP Transport §6.3).
                _ => self.recover(&mut guard.state, &pending).await,
            },
        };
        guard.save().await?;
        match result {
            Ok(response) => Ok((response, settled)),
            Err(source) => Err(Error::PresentationFailed { source, settled }),
        }
    }

    /// Recovers updates that earlier presentations to this Moderator lost, while it keeps them (Protocols §5.2.5).
    async fn recover_pending(
        &self,
        guard: &mut Guard,
        configuration_url: &Url,
    ) -> Result<(), Error> {
        let pending: Vec<PendingSpend> = guard
            .state
            .pending
            .iter()
            .filter(|spend| spend.origin.configuration_url == *configuration_url)
            .cloned()
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        let now = unix_now();
        for spend in pending {
            if spend
                .sent_at
                .saturating_add(spend.origin.key.result_retention)
                <= now
            {
                guard.state.remove_pending(&spend.recovery_handle);
            } else {
                self.recover(&mut guard.state, &spend).await; // A failure is retried at the next challenge.
            }
        }
        Ok(guard.save().await?)
    }

    /// Asks the Moderator once for a presentation's recorded update (HTTP Transport §6.4).
    async fn recover(&self, state: &mut State, pending: &PendingSpend) -> Settled {
        let recovered = moderator::recover(
            &self.http,
            &pending.origin.issuance_uri,
            &pending.recovery_handle,
        )
        .await;
        match recovered {
            Ok(Some(update)) => settle(state, pending, &update, true),
            Ok(None) => {
                state.remove_pending(&pending.recovery_handle);
                Settled::Lost
            }
            Err(err) => Settled::RecoveryFailed(report(&err)),
        }
    }
}

/// Ends a pending spend with its update: a replacement credential, or empty for NoUpdate.
fn settle(state: &mut State, pending: &PendingSpend, update: &[u8], recovered: bool) -> Settled {
    state.remove_pending(&pending.recovery_handle);
    if update.is_empty() {
        return Settled::Ended;
    }
    // A refund that doesn't verify is discarded (Protocols §5.2.3).
    let Ok(credential) =
        moderator::finalize_update(&pending.origin.key, &pending.spend_state, update)
    else {
        return Settled::Lost;
    };
    let balance = credential.balance();
    state.credentials.push(StoredCredential {
        origin: pending.origin.clone(),
        credential: credential.to_bytes().to_vec(),
    });
    Settled::Replaced { balance, recovered }
}

/// Takes a stored credential that can pay `credit` at `origin`, dropping any that no longer decode.
fn take_credential(
    state: &mut State,
    origin: &CredentialOrigin,
    credit: &CreditChallenge,
) -> Result<Option<Credential>, Error> {
    let params = origin.key.params()?;
    let mut taken = None;
    state.credentials.retain(|stored| {
        if taken.is_some() || !stored.origin.matches(origin) {
            return true;
        }
        match Credential::from_bytes(&params, &stored.credential) {
            Ok(credential) if credit.payable_with(&params, &credential) => {
                taken = Some(credential);
                false
            }
            Ok(_) => true,
            Err(_) => false,
        }
    });
    Ok(taken)
}

/// The EC-ACT challenge of a 401, with the EC-IHAT redemption challenge when the Moderator sent one.
fn challenged(response: &reqwest::Response) -> Option<(CreditChallenge, Option<Vec<u8>>)> {
    if response.status() != StatusCode::UNAUTHORIZED {
        return None;
    }
    let challenges = mole_header::challenges(response.headers());
    let credit = challenges
        .iter()
        .filter(|c| c.operation == Operation::Challenge && c.protocol_type == CREDENTIAL_TYPE)
        .find_map(|c| CreditChallenge::parse(&c.payload))?;
    let redemption_challenge = challenges
        .into_iter()
        .find(|c| {
            c.operation == Operation::Redeem
                && c.protocol_type == ENDORSEMENT_TYPE
                && c.payload.len() == REDEMPTION_CHALLENGE_LENGTH
        })
        .map(|c| c.payload);
    Some((credit, redemption_challenge))
}

/// With probability 1/8, a presentation of a random reserved type carrying 32 random bytes.
fn greased_authorization() -> Option<String> {
    let mut random = [0; 34];
    getrandom::fill(&mut random).ok()?;
    (random[0] % 8 == 0).then(|| {
        mole_header::authorization(&[("presentation", greased_type(random[1]), &random[2..])])
    })
}

/// One of the reserved types 0x0A0A, 0x1A1A, …, 0xFAFA (Protocols §9.2.3), picked by the low four bits of `random`.
fn greased_type(random: u8) -> u16 {
    0x0A0A + 0x1010 * u16::from(random & 0x0F)
}

async fn read(mut response: reqwest::Response) -> reqwest::Result<Fetched> {
    let header = |name| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let (status, content_type, location) =
        (response.status(), header(CONTENT_TYPE), header(LOCATION));
    let mut body = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = response.chunk().await? {
        let room = BODY_LIMIT - body.len();
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Fetched {
        status,
        content_type,
        location,
        mole: None,
        body: String::from_utf8_lossy(&body).into_owned(),
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn greased_types_are_the_reserved_values() {
        let types: HashSet<u16> = (0..=u8::MAX).map(greased_type).collect();
        let reserved = HashSet::from([
            0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA,
            0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
        ]);
        assert_eq!(types, reserved);
    }
}
