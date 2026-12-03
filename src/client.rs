//! The MoLE client: endorsements from the World IdP anchor, kept in the state file.

use std::io;
use std::num::NonZeroU16;
use std::ops::Range;

use reqwest::Url;

use crate::anchor::{self, Anchor};
use crate::sign_in::{self, SignIn};
use crate::store::{Guard, Store, StoredEndorsement};

pub struct MoleClient {
    http: reqwest::Client,
    issuer: Url,
    store: Store,
    sign_in: SignIn,
}

#[derive(Debug)]
pub struct Endorsements {
    pub granted: usize,
    /// Endorsements now held for the anchor's key and issuance epoch.
    pub held: usize,
    pub epoch: String,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    SignIn(#[from] sign_in::Error),
    #[error(transparent)]
    Anchor(#[from] anchor::Error),
    #[error("couldn't read or write the state file")]
    Store(#[from] io::Error),
}

impl MoleClient {
    /// `callback_port` is the sign-in callback's port on 127.0.0.1, or 0 for a free one.
    pub fn new(http: reqwest::Client, issuer: Url, store: Store, callback_port: u16) -> Self {
        Self {
            sign_in: SignIn::new(http.clone(), store.clone(), callback_port),
            http,
            issuer,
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

    fn issuer_origin(&self) -> String {
        self.issuer.origin().ascii_serialization()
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
}
