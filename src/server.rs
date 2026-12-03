//! The MCP tools, and the text the agent reads.

use std::fmt::Write;
use std::num::NonZeroU16;

use rmcp::handler::server::wrapper::Parameters;
use rmcp::{ServerHandler, schemars, tool, tool_handler, tool_router};
use serde::Deserialize;

use crate::client::{Error, MoleClient};
use crate::report;
use crate::sign_in::{self, Link, SIGN_IN_TIMEOUT};

pub struct MoleServer {
    client: MoleClient,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct GetEndorsementsRequest {
    /// How many endorsements to ask for. The anchor may grant fewer.
    count: NonZeroU16,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct FinishSignInRequest {
    /// The full address the person's browser ended on after they approved, starting with `http://127.0.0.1:<port>/callback`.
    callback_url: String,
}

impl MoleServer {
    pub const fn new(client: MoleClient) -> Self {
        Self { client }
    }
}

#[tool_handler(name = "mole-plugin")]
impl ServerHandler for MoleServer {}

#[tool_router]
impl MoleServer {
    #[tool(
        description = "Get MoLE endorsements from the World IdP anchor and keep them in the state file. The anchor may grant fewer than count, up to the account's daily amount. The first call may instead return a World ID link for the person to open."
    )]
    async fn mole_get_endorsements(
        &self,
        Parameters(request): Parameters<GetEndorsementsRequest>,
    ) -> Result<String, String> {
        let endorsements = self
            .client
            .get_endorsements(request.count)
            .await
            .map_err(|err| describe(&err))?;
        Ok(format!(
            "Granted {} of {}; holding {} for issuance epoch {}.",
            endorsements.granted, request.count, endorsements.held, endorsements.epoch
        ))
    }

    #[tool(
        description = "Finish a World ID sign-in that mole_get_endorsements started, when the person's browser couldn't load the callback page. Pass the page's address, which the person pastes."
    )]
    async fn mole_finish_sign_in(
        &self,
        Parameters(request): Parameters<FinishSignInRequest>,
    ) -> Result<String, String> {
        self.client
            .finish_sign_in(&request.callback_url)
            .await
            .map_err(|err| describe(&err))?;
        Ok("Connected to the person's World ID account. Call the tool that asked for sign-in again.".to_owned())
    }
}

/// The error and its causes, with what the agent should do next where that's clear.
fn describe(err: &Error) -> String {
    match err {
        Error::SignIn(sign_in::Error::Required(link)) => sign_in_instructions(link),
        Error::SignIn(sign_in::Error::NotWaiting | sign_in::Error::Failed(_)) => {
            format!("{}; call mole_get_endorsements for a new link", report(err))
        }
        _ => report(err),
    }
}

fn sign_in_instructions(link: &Link) -> String {
    let mut out = String::new();
    if let Some(failure) = &link.last_failure {
        let _ = write!(out, "The last sign-in didn't finish: {failure}. ");
    }
    let _ = write!(
        out,
        "Ask the person to open this World ID link and approve, then call this tool again:\n{}\n\
         If the page they land on doesn't load, ask them to paste its address and pass it to \
         mole_finish_sign_in. The link works for {} minutes.",
        link.url,
        SIGN_IN_TIMEOUT.as_secs() / 60
    );
    out
}
