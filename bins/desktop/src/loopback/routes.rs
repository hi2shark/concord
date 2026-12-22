use std::future::Future;
use std::sync::Arc;

use ::http::{Method, Request, Response, StatusCode, Uri};
use concord_api::{Control, ControlService, Origin, Reload, connection_info};
use concord_proto::types::{ConnectionCloseParams, CoreStatsParams, Empty, StatsView};
use concord_proto::{ApiError, ErrorData};
use hyper::body::Incoming;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::http::{self, Body};
use super::{rpc, ws};

pub type Serial = Arc<tokio::sync::Mutex<()>>;

pub struct Routes {
    control: Arc<Control>,
    serial: Serial,
    sessions: TaskTracker,
    stop: CancellationToken,
}

impl Routes {
    pub fn new(control: Arc<Control>, sessions: TaskTracker, stop: CancellationToken) -> Self {
        Self {
            control,
            serial: Arc::new(tokio::sync::Mutex::new(())),
            sessions,
            stop,
        }
    }

    pub async fn handle(
        &self,
        request: Request<Incoming>,
        stop: CancellationToken,
    ) -> Response<Body> {
        let method = request.method().clone();
        let uri = request.uri().clone();
        let segments = http::segments(uri.path());
        let parts: Vec<&str> = segments.iter().map(String::as_str).collect();
        match (method.clone(), parts.as_slice()) {
            (method, ["health"]) if method == Method::GET => self.health(),
            (method, ["stats"]) if method == Method::GET => self.stats(&uri).await,
            (method, ["traffic"]) if method == Method::GET => self.traffic(),
            (method, ["connections"]) if method == Method::GET => self.connections(),
            (method, ["connections"]) if method == Method::DELETE => {
                self.close_connections(None).await
            }
            (method, ["connections", id]) if method == Method::DELETE => {
                self.close_connection(id).await
            }
            (method, ["memory", "release"]) if method == Method::POST => {
                self.empty_call(self.control.core_release_memory(Empty {}))
                    .await
            }
            (method, ["rules", "disable"]) if method == Method::POST => {
                self.disable_rules(request).await
            }
            (method, ["config", "reload"]) if method == Method::POST => {
                self.reload(request, &uri).await
            }
            (method, ["cache", "dns", "flush"]) if method == Method::POST => {
                self.serial_empty(self.control.dns_clear_cache(Empty {}))
                    .await
            }
            (method, ["cache", "fakeip", "flush"]) if method == Method::POST => {
                self.serial_empty(self.control.dns_flush_fake_ip(Empty {}))
                    .await
            }
            (method, ["rpc"]) if method == Method::POST => {
                rpc::unary(request, self.control.clone(), self.serial.clone()).await
            }
            (method, ["rpc", "stream"]) if method == Method::POST => {
                rpc::stream_post(request, self.control.clone(), self.serial.clone(), stop).await
            }
            (method, ["stream", _]) if method == Method::GET => {
                rpc::stream_get(&uri, self.control.clone(), self.serial.clone(), stop).await
            }
            (method, ["ws"]) if method == Method::GET => {
                ws::handle(
                    request,
                    self.control.clone(),
                    self.sessions.clone(),
                    self.stop.clone(),
                )
                .await
            }
            _ if known_path(&parts) => http::method_not_allowed(allowed_methods(&parts)),
            _ => http::not_found(),
        }
    }

    fn health(&self) -> Response<Body> {
        let engine = self.control.info().engine;
        http::json(&json!({
            "ok": true,
            "state": engine.state,
            "kind": engine.kind,
            "faults": engine.faults,
        }))
    }

    async fn stats(&self, uri: &Uri) -> Response<Body> {
        let view = match http::query(uri, "view") {
            None => None,
            Some(view) if view == "summary" => Some(StatsView::Summary),
            Some(view) if view == "detail" => Some(StatsView::Detail),
            Some(_) => return http::bad_request("view must be summary or detail"),
        };
        match self.control.core_stats(CoreStatsParams { view }).await {
            Ok(stats) => http::json(&stats),
            Err(err) => http::api_error(error_status(&err), &err),
        }
    }

    fn traffic(&self) -> Response<Body> {
        let (up, down) = self.control.traffic_totals();
        http::json(&json!({ "totalUp": up, "totalDown": down }))
    }

    fn connections(&self) -> Response<Body> {
        let mut records = self.control.connection_records();
        records.sort_unstable_by_key(|record| record.seq);
        let connections: Vec<_> = records
            .iter()
            .map(|record| connection_info(record))
            .collect();
        let (up, down) = self.control.traffic_totals();
        http::json(&json!({
            "connections": connections,
            "totalUp": up,
            "totalDown": down,
        }))
    }

    async fn close_connections(&self, id: Option<&str>) -> Response<Body> {
        let params = match id {
            Some(id) => {
                let Ok(id) = id.parse::<u64>() else {
                    return http::bad_request("connection id must be an integer");
                };
                ConnectionCloseParams {
                    ids: Some(vec![id]),
                    all: false,
                }
            }
            None => ConnectionCloseParams {
                ids: None,
                all: true,
            },
        };
        match self.control.connection_close(params).await {
            Ok(_) => http::empty(StatusCode::NO_CONTENT),
            Err(err) => http::api_error(error_status(&err), &err),
        }
    }

    async fn close_connection(&self, id: &str) -> Response<Body> {
        self.close_connections(Some(id)).await
    }

    async fn empty_call(
        &self,
        call: impl Future<Output = Result<Empty, ApiError>>,
    ) -> Response<Body> {
        match call.await {
            Ok(_) => http::empty(StatusCode::NO_CONTENT),
            Err(err) => http::api_error(error_status(&err), &err),
        }
    }

    async fn serial_empty(
        &self,
        call: impl Future<Output = Result<Empty, ApiError>>,
    ) -> Response<Body> {
        let _serial = self.serial.lock().await;
        self.empty_call(call).await
    }

    async fn disable_rules(&self, request: Request<Incoming>) -> Response<Body> {
        let bytes = match http::read_body_limited(request).await {
            Ok(bytes) => bytes,
            Err(err) => return body_error(err),
        };
        let value: Value = match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) if value.is_object() => value,
            _ => return http::bad_request("expected a JSON object"),
        };
        let mut updates = Vec::new();
        for (index, disabled) in value.as_object().expect("object checked above") {
            let Ok(index) = index.parse::<usize>() else {
                return http::bad_request("rule index must be an integer");
            };
            let Some(disabled) = disabled.as_bool() else {
                return http::bad_request("rule state must be a boolean");
            };
            updates.push((index, disabled));
        }
        if updates.iter().any(|(_, disabled)| *disabled) {
            // Concord stores rule disable flags inside `RuleStats`.
            self.control.engine().set_rule_stats_enabled(true);
        }
        self.control.rule_disable(&updates);
        http::empty(StatusCode::NO_CONTENT)
    }

    async fn reload(&self, request: Request<Incoming>, uri: &Uri) -> Response<Body> {
        let force = match http::query(uri, "force") {
            None => false,
            Some(value) if value.is_empty() => false,
            Some(value) if value == "true" => true,
            Some(value) if value == "false" => false,
            Some(_) => return http::bad_request("force must be true or false"),
        };
        let bytes = match http::read_body_limited(request).await {
            Ok(bytes) => bytes,
            Err(err) => return body_error(err),
        };
        let reload = if bytes.trim_ascii().is_empty() {
            Reload::Started
        } else {
            let value: Value = match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) if value.is_object() => value,
                _ => return http::bad_request("expected a JSON object"),
            };
            let field = |name| match value.get(name) {
                None => Ok(None),
                Some(Value::String(text)) => Ok(Some(text.clone())),
                Some(_) => Err(if name == "payload" {
                    "payload must be a string"
                } else {
                    "path must be a string"
                }),
            };
            let payload = match field("payload") {
                Ok(payload) => payload,
                Err(message) => return http::bad_request(message),
            };
            let path = match field("path") {
                Ok(path) => path,
                Err(message) => return http::bad_request(message),
            };
            match (
                payload.filter(|text| !text.is_empty()),
                path.filter(|text| !text.is_empty()),
            ) {
                (Some(payload), _) => Reload::Text(payload),
                (None, Some(path)) => Reload::Path(path),
                (None, None) => Reload::Started,
            }
        };
        let _serial = self.serial.lock().await;
        match self
            .control
            .reload_profile_forcing(Origin::Host, reload, force)
            .await
        {
            Ok(applied) => http::json(&applied),
            Err(err) => http::api_error(error_status(&err), &err),
        }
    }
}

fn body_error(err: http::BodyReadError) -> Response<Body> {
    match err {
        http::BodyReadError::TooLarge => http::payload_too_large(),
        http::BodyReadError::Timeout => http::bad_request("request body timed out"),
        http::BodyReadError::Body(message) => {
            http::bad_request(&format!("invalid body: {message}"))
        }
    }
}

fn error_status(error: &ApiError) -> StatusCode {
    match error.data {
        ErrorData::InvalidParams { .. } | ErrorData::Rejected { .. } => StatusCode::BAD_REQUEST,
        ErrorData::NotFound { .. } => StatusCode::NOT_FOUND,
        ErrorData::Conflict { .. } => StatusCode::CONFLICT,
        ErrorData::Unavailable { .. } => StatusCode::SERVICE_UNAVAILABLE,
        ErrorData::Timeout { .. } => StatusCode::GATEWAY_TIMEOUT,
        ErrorData::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorData::Unsupported { .. } | ErrorData::Internal | ErrorData::Cancelled => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

fn known_path(segments: &[&str]) -> bool {
    matches!(
        segments,
        ["health"]
            | ["stats"]
            | ["traffic"]
            | ["connections"]
            | ["memory", "release"]
            | ["rules", "disable"]
            | ["config", "reload"]
            | ["cache", "dns", "flush"]
            | ["cache", "fakeip", "flush"]
            | ["rpc"]
            | ["rpc", "stream"]
            | ["ws"]
            | ["stream", _]
            | ["connections", _]
    )
}

fn allowed_methods(segments: &[&str]) -> &'static [&'static str] {
    match segments {
        ["connections"] => &["GET", "DELETE"],
        ["connections", _] => &["DELETE"],
        ["health"] | ["stats"] | ["traffic"] | ["ws"] => &["GET"],
        ["stream", _] => &["GET"],
        _ => &["POST"],
    }
}
