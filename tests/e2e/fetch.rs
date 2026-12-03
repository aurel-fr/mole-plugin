use mole_plugin::client::Settled;
use reqwest::StatusCode;

use crate::fake::CTX_ISS;
use crate::{count, signed_in, start};

const PRESENTED_90: Option<Settled> = Some(Settled::Replaced {
    balance: 90,
    recovered: false,
});
const PRESENTED_80: Option<Settled> = Some(Settled::Replaced {
    balance: 80,
    recovered: false,
});

#[tokio::test]
async fn fetch_presents_one_credential_across_requests() {
    let (fake, client) = signed_in("one-credential").await;

    let first = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.body, "protected content");
    assert_eq!(first.mole, PRESENTED_90);

    let second = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(second.mole, PRESENTED_80);
    assert_eq!(fake.world().grants, 1);
    assert_eq!(fake.world().issuances, 1);
}

#[tokio::test]
async fn fetch_returns_unprotected_responses_unchanged() {
    let (fake, client) = start("unprotected").await;
    let fetched = client.fetch(&fake.url("/public")).await.unwrap();
    assert_eq!(
        (fetched.status, fetched.body.as_str(), fetched.mole),
        (StatusCode::OK, "hello", None)
    );
    assert_eq!(fake.world().grants, 0);
}

#[tokio::test]
async fn prefetched_endorsements_are_redeemed_without_another_grant() {
    let (fake, client) = signed_in("prefetch").await;

    let endorsements = client.get_endorsements(count(10)).await.unwrap();
    assert_eq!((endorsements.granted, endorsements.held), (5, 5));
    assert_eq!(endorsements.epoch.as_bytes(), CTX_ISS);

    let fetched = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(fake.world().grants, 1);
    assert_eq!(fake.world().issuances, 1);

    let topped_up = client.get_endorsements(count(1)).await.unwrap();
    assert_eq!((topped_up.granted, topped_up.held), (1, 5));
}

#[tokio::test]
async fn concurrent_fetches_queue_on_one_credential() {
    let (fake, client) = signed_in("concurrent").await;
    let url = fake.url("/protected");
    let (first, second) = tokio::join!(client.fetch(&url), client.fetch(&url));
    let mut balances = [first, second].map(|fetched| match fetched.unwrap().mole {
        Some(Settled::Replaced { balance, .. }) => balance,
        settled => panic!("expected a replaced credential, got {settled:?}"),
    });
    balances.sort_unstable();
    assert_eq!(balances, [80, 90]);
    assert_eq!(fake.world().grants, 1);
    assert_eq!(fake.world().issuances, 1);
}

#[tokio::test]
async fn a_refused_redemption_keeps_its_endorsement() {
    let (fake, client) = signed_in("refused").await;
    fake.world().refuse_issuance_next = true;

    assert_eq!(
        client
            .fetch(&fake.url("/protected"))
            .await
            .unwrap_err()
            .to_string(),
        "the Moderator refused the request with HTTP 403 Forbidden"
    );
    let fetched = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(fetched.mole, PRESENTED_90);
    assert_eq!(fake.world().grants, 1);
    assert_eq!(fake.world().issuances, 1);
}

#[tokio::test]
async fn an_ended_credential_is_replaced_with_a_new_endorsement() {
    let (fake, client) = signed_in("ended").await;
    fake.world().end_chain_next = true;

    let first = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.mole, Some(Settled::Ended));

    let second = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(second.mole, PRESENTED_90);
    assert_eq!(fake.world().grants, 2);
    assert_eq!(fake.world().issuances, 2);
}

#[tokio::test]
async fn a_lost_update_is_recovered() {
    let (fake, client) = signed_in("recovered").await;
    fake.world().drop_update_next = true;

    let first = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(first.status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        first.mole,
        Some(Settled::Replaced {
            balance: 90,
            recovered: true
        })
    );

    let second = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(second.mole, PRESENTED_80);
    assert_eq!(fake.world().issuances, 1);
}

#[tokio::test]
async fn a_failed_recovery_is_retried_at_the_next_challenge() {
    let (fake, client) = signed_in("retried").await;
    {
        let mut world = fake.world();
        world.drop_update_next = true;
        world.fail_recovery_next = true;
    }

    let first = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(
        first.mole,
        Some(Settled::RecoveryFailed(
            "the Moderator refused the request with HTTP 503 Service Unavailable".to_owned()
        ))
    );

    let second = client.fetch(&fake.url("/protected")).await.unwrap();
    assert_eq!(second.mole, PRESENTED_80);
    assert_eq!(fake.world().grants, 1);
    assert_eq!(fake.world().issuances, 1);
}
