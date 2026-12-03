use std::collections::HashMap;

use mole_plugin::client::Error;
use mole_plugin::sign_in;

use crate::{approve, count, open, sign_in_link, signed_in, start};

#[tokio::test]
async fn a_grant_without_a_token_returns_one_sign_in_link() {
    let (fake, client) = start("no-token").await;
    let link = sign_in_link(&client).await;
    let query: HashMap<_, _> = link.url.query_pairs().into_owned().collect();
    assert_eq!(link.url.path(), "/mcp/authorize");
    assert_eq!(
        query["redirect_uri"],
        format!("http://127.0.0.1:{}/callback", link.port)
    );
    assert_eq!(query["resource"], fake.grant_uri());

    assert_eq!(sign_in_link(&client).await.url, link.url); // The waiting sign-in keeps its link.
    assert_eq!(fake.world().grants, 0);
}

#[tokio::test]
async fn a_pasted_callback_url_finishes_the_sign_in() {
    let (fake, client) = start("pasted").await;
    let callback = approve(&sign_in_link(&client).await).await;

    client.finish_sign_in(&callback).await.unwrap();
    assert_eq!(client.get_endorsements(count(1)).await.unwrap().granted, 1);
    assert!(matches!(
        client.finish_sign_in(&callback).await,
        Err(Error::SignIn(sign_in::Error::NotWaiting))
    ));
    assert_eq!(fake.world().grants, 1);
}

#[tokio::test]
async fn a_pasted_url_must_be_the_waiting_callback() {
    let (_, client) = start("pasted-wrong").await;
    let link = sign_in_link(&client).await;
    let callback = reqwest::Url::parse(&approve(&link).await).unwrap();
    let mut stale = callback.clone();
    stale
        .query_pairs_mut()
        .clear()
        .append_pair("code", "c")
        .append_pair("state", "other");

    assert!(matches!(
        client.finish_sign_in("http://127.0.0.1:1/callback?code=c").await,
        Err(Error::SignIn(sign_in::Error::WrongCallback(port))) if port == link.port
    ));
    assert_eq!(
        client
            .finish_sign_in(stale.as_str())
            .await
            .unwrap_err()
            .to_string(),
        "the sign-in failed: that callback URL belongs to another sign-in link"
    );
    client.finish_sign_in(callback.as_str()).await.unwrap();
}

#[tokio::test]
async fn an_expired_token_is_refreshed_before_the_grant() {
    let (fake, client) = start("refresh").await;
    fake.world().token_lifetime = 0;
    open(&sign_in_link(&client).await).await;

    assert_eq!(client.get_endorsements(count(1)).await.unwrap().granted, 1);
    client.get_endorsements(count(1)).await.unwrap(); // With the rotated refresh token.
    assert_eq!(fake.world().refreshes, 2);
    assert_eq!(fake.world().grants, 2);
}

#[tokio::test]
async fn a_rejected_token_is_refreshed_once() {
    let (fake, client) = signed_in("rejected").await;
    fake.world().access_tokens.clear();

    assert_eq!(client.get_endorsements(count(1)).await.unwrap().granted, 1);
    assert_eq!(fake.world().refreshes, 1);
}

#[tokio::test]
async fn a_grant_the_anchor_counted_is_not_retried() {
    let (fake, client) = signed_in("mid-grant").await;
    fake.world().revoke_after_commit = true;

    assert_eq!(
        client
            .get_endorsements(count(1))
            .await
            .unwrap_err()
            .to_string(),
        "the anchor returned HTTP 401 Unauthorized (no error code)"
    );
    assert_eq!(fake.world().grants, 1);
    assert_eq!(fake.world().refreshes, 0);
}

#[tokio::test]
async fn a_revoked_token_asks_for_a_new_sign_in() {
    let (fake, client) = signed_in("revoked").await;
    {
        let mut world = fake.world();
        world.access_tokens.clear();
        world.refresh_tokens.clear();
    }

    let link = sign_in_link(&client).await;
    assert_eq!(link.last_failure, None);
    open(&link).await;
    assert_eq!(client.get_endorsements(count(1)).await.unwrap().granted, 1);
}

#[tokio::test]
async fn a_denied_sign_in_is_reported_with_a_new_link() {
    let (fake, client) = start("denied").await;
    fake.world().deny_next = true;
    let first = sign_in_link(&client).await;
    assert_eq!(
        open(&first).await,
        "mole-plugin couldn't connect to your World ID account: World ID returned access_denied. \
         Go back to your agent for a new link."
    );

    let second = sign_in_link(&client).await;
    assert_ne!(second.url, first.url);
    assert_eq!(
        second.last_failure.as_deref(),
        Some("World ID returned access_denied")
    );
}

#[tokio::test]
async fn a_spent_budget_is_reported_with_its_retry_time() {
    let (fake, client) = signed_in("budget").await;
    fake.world().budget_spent = true;
    assert_eq!(
        client
            .get_endorsements(count(1))
            .await
            .unwrap_err()
            .to_string(),
        "the account's endorsement budget is spent; retry after 3600 seconds"
    );
}
