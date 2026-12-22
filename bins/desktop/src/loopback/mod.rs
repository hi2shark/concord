mod auth;
mod http;
mod routes;
mod rpc;
#[cfg(test)]
mod tests;
mod ws;

use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_api::Control;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::loopback::auth::ControlToken;
use crate::loopback::routes::Routes;

pub type SessionPermit = Arc<tokio::sync::OwnedSemaphorePermit>;

const FIRST_ACCEPT_BACKOFF: Duration = Duration::from_millis(5);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(1);
const MAX_SESSIONS: usize = 256;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum LoopbackError {
    Address(String),
    Io(&'static str, io::Error),
    Token(&'static str),
}

impl fmt::Display for LoopbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(value) => write!(f, "invalid loopback listen address {value}"),
            Self::Io(context, err) => write!(f, "{context}: {err}"),
            Self::Token(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for LoopbackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(_, err) => Some(err),
            _ => None,
        }
    }
}

pub fn parse_listen_addr(value: &str) -> Result<SocketAddr, LoopbackError> {
    let addr = value
        .parse::<SocketAddr>()
        .map_err(|_| LoopbackError::Address(value.to_owned()))?;
    if !addr.ip().is_loopback() {
        return Err(LoopbackError::Address(value.to_owned()));
    }
    Ok(addr)
}

pub async fn prepare(
    options: &crate::standalone::Options,
) -> Result<Option<(TcpListener, SocketAddr, Option<ControlToken>)>, LoopbackError> {
    let Some(addr) = options.control_listen else {
        return Ok(None);
    };
    let token = auth::load_token(options.control_token_file.as_deref()).await?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|err| LoopbackError::Io("cannot bind control listener", err))?;
    let addr = listener
        .local_addr()
        .map_err(|err| LoopbackError::Io("cannot read control listener address", err))?;
    Ok(Some((listener, addr, token)))
}

pub async fn serve(
    control: Arc<Control>,
    listener: TcpListener,
    token: Option<ControlToken>,
    stop: CancellationToken,
) {
    let sessions = TaskTracker::new();
    let ended = stop.child_token();
    let _ended_on_drop = ended.clone().drop_guard();
    let routes = Arc::new(Routes::new(control, sessions.clone(), ended.clone()));
    let slots = Arc::new(Semaphore::new(MAX_SESSIONS));
    let mut backoff = Duration::ZERO;
    loop {
        let slot = tokio::select! {
            () = stop.cancelled() => break,
            slot = slots.clone().acquire_owned() => slot.expect("session semaphore stays open"),
        };
        let accepted = tokio::select! {
            () = stop.cancelled() => break,
            accepted = listener.accept() => accepted,
        };
        let (socket, _) = match accepted {
            Ok(accepted) => accepted,
            Err(err) if connection_error(&err) => continue,
            Err(err) => {
                backoff = (backoff * 2).clamp(FIRST_ACCEPT_BACKOFF, MAX_ACCEPT_BACKOFF);
                tracing::warn!("loopback control accept: {err}; retrying in {backoff:?}");
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(backoff) => {}
                }
                continue;
            }
        };
        backoff = Duration::ZERO;
        let (routes, token, ended) = (routes.clone(), token.clone(), ended.clone());
        sessions.spawn(async move {
            let permit = Arc::new(slot);
            let request_ended = ended.clone();
            let service = service_fn(move |mut request| {
                let (routes, token) = (routes.clone(), token.clone());
                let ended = request_ended.clone();
                let permit = permit.clone();
                async move {
                    request.extensions_mut().insert(permit);
                    answer(routes, token.as_ref(), ended, request).await
                }
            });
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(CLIENT_TIMEOUT)
                .serve_connection(TokioIo::new(socket), service)
                .with_upgrades();
            tokio::select! {
                () = ended.cancelled() => {}
                _ = connection => {}
            }
        });
    }
    ended.cancel();
    sessions.close();
    sessions.wait().await;
}

async fn answer(
    routes: Arc<Routes>,
    token: Option<&ControlToken>,
    ended: CancellationToken,
    request: hyper::Request<hyper::body::Incoming>,
) -> Result<hyper::Response<http::Body>, Infallible> {
    let response = if !auth::host_is_loopback(request.headers()) {
        http::forbidden()
    } else if !auth::authorized(token, request.headers()) {
        http::unauthorized()
    } else {
        routes.handle(request, ended).await
    };
    Ok(response)
}

fn connection_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}
