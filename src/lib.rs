//! A MoLE client for agents: it answers Moderators' challenges with EC-ACT credentials,
//! redeemed from EC-IHAT endorsements that the World IdP anchor grants.

pub mod anchor;
pub mod client;
pub mod moderator;
mod mole_header;
pub mod oauth;
pub mod server;
pub mod sign_in;
pub mod store;
mod wire;

/// EC-IHAT, the endorsement type the World IdP anchor grants.
const ENDORSEMENT_TYPE: u16 = 0x0002;
/// EC-ACT, the credential type this client spends.
const CREDENTIAL_TYPE: u16 = 0x0001;
const CIPHERSUITE: &str = "P256-SHA256";

/// Seconds since the Unix epoch, for the timestamps in the state file.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// An error and its sources, on one line.
fn report(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(err) = source {
        out.push_str(": ");
        out.push_str(&err.to_string());
        source = err.source();
    }
    out
}
