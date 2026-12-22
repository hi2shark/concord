use std::future::Future;
use std::io;
use std::sync::Arc;

use concord_api::{Control, ControlService, ServiceInfo};
use concord_proto::MAX_MESSAGE;
use concord_rpc::{
    Incoming as RpcIncoming, MessageChannel, MessageReader, MessageWriter, SendError, Server,
};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use http::{HeaderValue, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::http::{self as local_http, Body};

type Socket = WebSocketStream<TokioIo<Upgraded>>;

pub async fn handle(
    mut request: hyper::Request<Incoming>,
    control: Arc<Control>,
    sessions: TaskTracker,
    stop: CancellationToken,
) -> Response<Body> {
    if !local_http::is_websocket(request.headers()) {
        let mut response =
            local_http::error_json(StatusCode::UPGRADE_REQUIRED, "websocket upgrade required");
        response
            .headers_mut()
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        response.headers_mut().insert(
            header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static("13"),
        );
        return response;
    }
    let accept = match local_http::ws_handshake(request.headers()) {
        Ok(accept) => accept,
        Err((status, message)) => {
            let mut response = local_http::error_json(status, message);
            if status == StatusCode::UPGRADE_REQUIRED {
                response.headers_mut().insert(
                    header::SEC_WEBSOCKET_VERSION,
                    HeaderValue::from_static("13"),
                );
            }
            return response;
        }
    };
    let permit = request.extensions_mut().remove::<super::SessionPermit>();
    let mut response = local_http::empty(StatusCode::SWITCHING_PROTOCOLS);
    let headers = response.headers_mut();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(accept) = HeaderValue::from_str(&accept) {
        headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    }
    sessions.spawn(async move {
        let _permit = permit;
        let upgraded = tokio::select! {
            () = stop.cancelled() => return,
            upgraded = hyper::upgrade::on(request) => match upgraded {
                Ok(upgraded) => upgraded,
                Err(_) => return,
            },
        };
        let limit = usize::try_from(MAX_MESSAGE).unwrap_or(usize::MAX);
        let config = WebSocketConfig::default()
            .max_message_size(Some(limit))
            .max_frame_size(Some(limit));
        let socket =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config))
                .await;
        let server = Server::new(Arc::new(LoopbackControl(control)));
        tokio::select! {
            () = stop.cancelled() => {}
            _ = server.serve(Channel { socket }) => {}
        }
    });
    response
}

pub(super) struct LoopbackControl(pub(super) Arc<Control>);

macro_rules! forward_method {
    (rpc, $fun:ident, $params:ty, $result:ty, $event:ty) => {};
    (unary, debug_crash, $params:ty, $result:ty, $event:ty) => {
        fn debug_crash(
            &self,
            _params: $params,
        ) -> impl Future<Output = Result<$result, concord_proto::ApiError>> + Send {
            async { Err(super::rpc::disabled_debug()) }
        }
    };
    (unary, $fun:ident, $params:ty, $result:ty, $event:ty) => {
        fn $fun(
            &self,
            params: $params,
        ) -> impl Future<Output = Result<$result, concord_proto::ApiError>> + Send {
            self.0.$fun(params)
        }
    };
    (sized, $fun:ident, $params:ty, $result:ty, $event:ty) => {
        fn $fun(
            &self,
            params: $params,
            room: usize,
        ) -> impl Future<Output = Result<$result, concord_proto::ApiError>> + Send {
            self.0.$fun(params, room)
        }
    };
    (stream, $fun:ident, $params:ty, $result:ty, $event:ty) => {
        fn $fun(
            &self,
            params: $params,
        ) -> impl Future<
            Output = Result<concord_api::Subscription<$result, $event>, concord_proto::ApiError>,
        > + Send {
            self.0.$fun(params)
        }
    };
}

macro_rules! loopback_service {
    ($({ kind: $kind:ident, fun: $fun:ident, name: $name:literal, exec: $exec:ident, params: $params:ty, result: $result:ty, event: $event:ty, policy: $policy:ident, cap: $cap:ident })*) => {
        impl ControlService for LoopbackControl {
            fn info(&self) -> ServiceInfo {
                let mut info = self.0.info();
                info.debug = false;
                info
            }

            $(
                forward_method!($kind, $fun, $params, $result, $event);
            )*
        }
    };
}

concord_proto::with_methods!(loopback_service);

struct Channel {
    socket: Socket,
}

struct Reader(SplitStream<Socket>);

struct Writer(SplitSink<Socket, Message>);

impl MessageChannel for Channel {
    type Reader = Reader;
    type Writer = Writer;

    fn split(self) -> (Self::Reader, Self::Writer) {
        let (writer, reader) = self.socket.split();
        (Reader(reader), Writer(writer))
    }
}

impl MessageReader for Reader {
    async fn recv(&mut self) -> io::Result<Option<RpcIncoming>> {
        loop {
            let message = match self.0.next().await {
                Some(Ok(message)) => message,
                Some(Err(
                    tokio_tungstenite::tungstenite::Error::ConnectionClosed
                    | tokio_tungstenite::tungstenite::Error::AlreadyClosed,
                ))
                | None => {
                    return Ok(None);
                }
                Some(Err(err)) => return Err(io::Error::other(err)),
            };
            match message {
                Message::Text(text) => {
                    return Ok(Some(RpcIncoming::Message(
                        text.as_str().as_bytes().to_vec(),
                    )));
                }
                Message::Binary(data) => {
                    return Ok(Some(RpcIncoming::Message(data.to_vec())));
                }
                Message::Close(_) => return Ok(None),
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    }
}

impl MessageWriter for Writer {
    async fn send(&mut self, message: Vec<u8>) -> Result<(), SendError> {
        let message = match String::from_utf8(message) {
            Ok(text) => Message::Text(text.into()),
            Err(err) => Message::Binary(err.into_bytes().into()),
        };
        self.0
            .send(message)
            .await
            .map_err(|err| SendError::Broken(io::Error::other(err)))
    }
}
