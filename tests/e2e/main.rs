//! The client against an in-process World IdP and Moderator.

mod endorsements;
mod fake;
mod fetch;

use std::num::NonZeroU16;
use std::path::Path;
use std::sync::Arc;

use fake::Fake;
use mole_plugin::client::{Error, MoleClient};
use mole_plugin::sign_in::{self, Link};
use mole_plugin::store::Store;
use reqwest::Url;
use reqwest::header::LOCATION;

const CONNECTED: &str = "mole-plugin is connected to your World ID account. You can close this tab and go back to your agent.";

/// The fake services, and a client of them with its own state file.
async fn start(name: &str) -> (Arc<Fake>, MoleClient) {
    let fake = fake::serve().await;
    let state_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&state_dir);
    let client = MoleClient::new(
        no_redirects(),
        Url::parse(&fake.base).unwrap(),
        Some(Url::parse(&fake.url("/moderator/configuration")).unwrap()),
        Store::new(state_dir.join("state.json")),
        0,
    );
    (fake, client)
}

async fn signed_in(name: &str) -> (Arc<Fake>, MoleClient) {
    let (fake, client) = start(name).await;
    assert_eq!(open(&sign_in_link(&client).await).await, CONNECTED);
    (fake, client)
}

fn count(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n).unwrap()
}

fn no_redirects() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn sign_in_link(client: &MoleClient) -> Link {
    match client.get_endorsements(count(1)).await {
        Err(Error::SignIn(sign_in::Error::Required(link))) => link,
        Err(err) => panic!("expected a sign-in link, got: {err}"),
        Ok(_) => panic!("expected a sign-in link, got endorsements"),
    }
}

/// The callback URL World ID sends the browser to once the person approves.
async fn approve(link: &Link) -> String {
    let approved = no_redirects().get(link.url.clone()).send().await.unwrap();
    approved.headers()[LOCATION].to_str().unwrap().to_owned()
}

/// Opens the link as the person's browser would, returning the callback's page.
async fn open(link: &Link) -> String {
    let callback = no_redirects()
        .get(approve(link).await)
        .send()
        .await
        .unwrap();
    callback.text().await.unwrap()
}
