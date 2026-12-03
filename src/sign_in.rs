//! Signing in to World ID: a link the person opens, and the callback that brings back a token.
//!
//! The authorization response arrives at a loopback listener or, when the browser runs on
//! another machine, as the callback URL the person pastes. One task receives both, so a code is
//! exchanged at most once: World IdP revokes the grant of a code that is replayed.

use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use reqwest::{StatusCode, Url};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::oauth::{self, Authorization, Response};
use crate::store::{Guard, Store, StoredToken};
use crate::{report, unix_now};

pub(crate) const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(600);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REQUEST_BYTES: usize = 8192;
/// Seconds before expiry at which an access token is refreshed.
const EXPIRY_MARGIN: u64 = 60;

/// A World ID link that connects this tool to the person's account.
#[derive(Clone, Debug)]
pub struct Link {
    pub url: Url,
    /// The loopback port the link returns to.
    pub port: u16,
    /// Why the previous sign-in didn't finish.
    pub last_failure: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("World ID sign-in required at {}", .0.url)]
    Required(Link),
    #[error("no sign-in is waiting for a callback")]
    NotWaiting,
    #[error("the callback URL must start with http://127.0.0.1:{0}/callback")]
    WrongCallback(u16),
    #[error("the sign-in failed: {0}")]
    Failed(String),
    #[error("the sign-in callback can't listen")]
    Listen(#[source] io::Error),
    #[error("couldn't read or write the state file")]
    Store(#[from] io::Error),
    #[error(transparent)]
    OAuth(#[from] oauth::Error),
}

pub(crate) struct SignIn {
    http: reqwest::Client,
    store: Store,
    /// 0 picks a free port.
    callback_port: u16,
    status: Arc<Mutex<Status>>,
}

#[derive(Default)]
enum Status {
    #[default]
    Idle,
    Waiting {
        link: Link,
        task: JoinHandle<()>,
        paste: mpsc::Sender<Pasted>,
    },
    Failed(String),
}

/// A pasted callback's request-target, and where its outcome goes.
type Pasted = (String, oneshot::Sender<Result<(), String>>);

/// Where an authorization response came from, so its outcome goes back there.
enum Responder {
    Browser(TcpStream),
    Pasted(oneshot::Sender<Result<(), String>>),
}

impl SignIn {
    pub fn new(http: reqwest::Client, store: Store, callback_port: u16) -> Self {
        Self {
            http,
            store,
            callback_port,
            status: Arc::default(),
        }
    }

    /// The access token for `resource`, renewed when it nears expiry.
    pub async fn token(&self, guard: &mut Guard, resource: &Url) -> Result<String, Error> {
        match guard.state.tokens.get(resource.as_str()) {
            Some(token)
                if token
                    .expires_at
                    .is_none_or(|t| t > unix_now() + EXPIRY_MARGIN) =>
            {
                Ok(token.access_token.clone())
            }
            _ => self.renew(guard, resource).await,
        }
    }

    /// Refreshes the token for `resource`, or forgets it and asks for a new sign-in when it can't.
    pub async fn renew(&self, guard: &mut Guard, resource: &Url) -> Result<String, Error> {
        let key = resource.as_str();
        if let Some(token) = guard.state.tokens.get(key)
            && let Some(refresh_token) = &token.refresh_token
        {
            match oauth::refresh(&self.http, &token.token_endpoint, refresh_token, key).await {
                Ok(refreshed) => {
                    let access_token = refreshed.access_token.clone();
                    guard.state.tokens.insert(key.to_owned(), refreshed);
                    guard.save().await?; // Before use: the old refresh token no longer works.
                    return Ok(access_token);
                }
                Err(err) if !err.needs_sign_in() => return Err(err.into()),
                Err(_) => {}
            }
        }
        if guard.state.tokens.remove(key).is_some() {
            guard.save().await?;
        }
        Err(match self.start(resource).await {
            Ok(link) => Error::Required(link),
            Err(err) => err,
        })
    }

    /// Finishes the waiting sign-in with the callback URL the person's browser ended on.
    pub async fn finish(&self, callback_url: &str) -> Result<(), Error> {
        let (port, paste) = match &*self.status() {
            Status::Waiting { link, task, paste } if !task.is_finished() => {
                (link.port, paste.clone())
            }
            _ => return Err(Error::NotWaiting),
        };
        let url = Url::parse(callback_url).map_err(|_| Error::WrongCallback(port))?;
        if url.scheme() != "http" || url.host_str() != Some("127.0.0.1") || url.port() != Some(port)
        {
            return Err(Error::WrongCallback(port));
        }
        let target = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let (reply, outcome) = oneshot::channel();
        paste
            .send((target, reply))
            .await
            .map_err(|_| Error::NotWaiting)?;
        outcome
            .await
            .map_err(|_| Error::NotWaiting)?
            .map_err(Error::Failed)
    }

    fn status(&self) -> MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the waiting sign-in's link, or starts a sign-in.
    async fn start(&self, resource: &Url) -> Result<Link, Error> {
        let last_failure = match &*self.status() {
            Status::Waiting { link, task, .. } if !task.is_finished() => return Ok(link.clone()),
            Status::Failed(reason) => Some(reason.clone()),
            _ => None,
        };
        let endpoints = oauth::discover(&self.http, resource).await?;
        let listener = TcpListener::bind(("127.0.0.1", self.callback_port))
            .await
            .map_err(Error::Listen)?;
        let port = listener.local_addr().map_err(Error::Listen)?.port();
        let authorization = Authorization::new(endpoints, resource, port)?;
        let link = Link {
            url: authorization.url.clone(),
            port,
            last_failure,
        };
        let (paste, pasted) = mpsc::channel(4);
        let task = tokio::spawn(complete(
            listener,
            pasted,
            self.http.clone(),
            authorization,
            self.store.clone(),
            self.status.clone(),
        ));
        *self.status() = Status::Waiting {
            link: link.clone(),
            task,
            paste,
        };
        Ok(link)
    }
}

/// Waits for the authorization response and saves the token, then answers the browser or the
/// pasting call. The outcome is recorded first, so the agent's next call sees it.
async fn complete(
    listener: TcpListener,
    mut pasted: mpsc::Receiver<Pasted>,
    http: reqwest::Client,
    authorization: Authorization,
    store: Store,
    status: Arc<Mutex<Status>>,
) {
    let received = tokio::time::timeout(
        SIGN_IN_TIMEOUT,
        receive(listener, &mut pasted, &http, &authorization),
    )
    .await;
    let (responder, outcome) = match received {
        Err(_) => (None, Err("the link expired".to_owned())),
        Ok((responder, Err(err))) => (Some(responder), Err(report(&err))),
        Ok((responder, Ok(token))) => {
            let saved = save(&store, &authorization.resource, token).await;
            (Some(responder), saved.map_err(|err| report(&err)))
        }
    };
    *status.lock().unwrap_or_else(PoisonError::into_inner) = match &outcome {
        Ok(()) => Status::Idle,
        Err(reason) => Status::Failed(reason.clone()),
    };
    if let Some(responder) = responder {
        answer(responder, outcome.err().as_deref()).await;
    }
}

async fn save(store: &Store, resource: &Url, token: StoredToken) -> Result<(), Error> {
    let mut guard = store.lock().await?;
    guard.state.tokens.insert(resource.to_string(), token);
    Ok(guard.save().await?)
}

/// Receives callbacks until one answers this request, then exchanges its code.
/// Other requests get an error and don't end the wait.
async fn receive(
    listener: TcpListener,
    pasted: &mut mpsc::Receiver<Pasted>,
    http: &reqwest::Client,
    authorization: &Authorization,
) -> (Responder, Result<StoredToken, oauth::Error>) {
    let (requests, mut received) = mpsc::channel(8);
    let accepting = accept(listener, requests);
    tokio::pin!(accepting);
    loop {
        let (target, responder) = tokio::select! {
            never = &mut accepting => match never {},
            Some(request) = received.recv() => request,
            Some((target, reply)) = pasted.recv() => (target, Responder::Pasted(reply)),
        };
        let result = match authorization.response(&target) {
            Response::Other => {
                let reason = "that URL isn't a sign-in callback";
                reject(responder, StatusCode::NOT_FOUND, "Not found.", reason).await;
                continue;
            }
            Response::Stale => {
                let page = "This sign-in link is out of date. Go back to your agent for a new one.";
                let reason = "that callback URL belongs to another sign-in link";
                reject(responder, StatusCode::BAD_REQUEST, page, reason).await;
                continue;
            }
            Response::Denied(code) => Err(oauth::Error::Denied(code)),
            Response::Code(code) => authorization.exchange(http, &code).await,
        };
        return (responder, result);
    }
}

/// Accepts connections and reads each one's request on its own task, so an idle connection,
/// such as a browser's preconnect, can't hold up the others.
async fn accept(listener: TcpListener, requests: mpsc::Sender<(String, Responder)>) -> Infallible {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            // Accept fails transiently, as when the process runs out of file descriptors.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let requests = requests.clone();
        tokio::spawn(async move {
            match tokio::time::timeout(REQUEST_TIMEOUT, read_target(&mut stream)).await {
                Ok(Some(target)) => {
                    let _ = requests.send((target, Responder::Browser(stream))).await;
                }
                _ => respond(&mut stream, StatusCode::BAD_REQUEST, "Bad request.").await,
            }
        });
    }
}

/// Answers a callback that doesn't end the wait. The browser or tool call may have gone, so
/// failures to answer are ignored, as in [`answer`].
async fn reject(responder: Responder, status: StatusCode, page: &str, reason: &str) {
    match responder {
        Responder::Browser(mut stream) => respond(&mut stream, status, page).await,
        Responder::Pasted(reply) => {
            let _ = reply.send(Err(reason.to_owned()));
        }
    }
}

async fn answer(responder: Responder, failure: Option<&str>) {
    match responder {
        Responder::Browser(mut stream) => {
            let page = failure.map_or_else(
                || "mole-plugin is connected to your World ID account. You can close this tab and go back to your agent.".to_owned(),
                |reason| format!("mole-plugin couldn't connect to your World ID account: {reason}. Go back to your agent for a new link."),
            );
            respond(&mut stream, StatusCode::OK, &page).await;
        }
        Responder::Pasted(reply) => {
            let _ = reply.send(failure.map_or(Ok(()), |reason| Err(reason.to_owned())));
        }
    }
}

/// Reads a request head and returns its request-target, if it is a GET.
async fn read_target(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut buf = [0; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 || head.len() + n > MAX_REQUEST_BYTES {
            return None;
        }
        head.extend_from_slice(&buf[..n]);
    }
    let line = head.split(|&b| b == b'\r').next()?;
    let mut parts = std::str::from_utf8(line).ok()?.split(' ');
    match (parts.next(), parts.next()) {
        (Some("GET"), Some(target)) if target.starts_with('/') => Some(target.to_owned()),
        _ => None,
    }
}

/// Answers in plain text, so nothing from the request is ever rendered as markup.
async fn respond(stream: &mut TcpStream, status: StatusCode, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}
