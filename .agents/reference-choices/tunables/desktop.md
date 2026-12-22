## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `desktop::TOKEN_LINE_LIMIT` | `concord_ipc::TOKEN_LEN as u64 + 2` | O | The session token (`crates/ipc/src/auth.rs:14`) plus its line end, CR LF at most: the host writes it with `stdin.writeln` and closes stdin (FlClash `rs` `lib/core/desktop/launcher.dart:56-57`), and `read_token` trims both (`bins/desktop/src/main.rs:141`). |
| `desktop::loopback::CLIENT_TIMEOUT` | 30 s | B | Bounds a request head, an idle keep-alive wait and a request body, matching `controller::CLIENT_TIMEOUT`: Rust hyper 1.12.0 `src/server/conn/http1.rs:253`. |
| `desktop::loopback::MAX_SESSIONS` | 256 | O | Matches `controller::MAX_SESSIONS`; mihomo's controller has no connection limit (`hub/route/server.go:180-184`), so descriptors and tasks are bounded against clients holding connections open while ordinary dashboards stay far below 256. |
| `desktop::loopback::FIRST_ACCEPT_BACKOFF` | 5 ms | B | Matches `controller::FIRST_ACCEPT_BACKOFF`: Go's `http.Server.Serve` waits 5 ms after the first accept error (`net/http/server.go:3580-3581`). |
| `desktop::loopback::MAX_ACCEPT_BACKOFF` | 1 s | B | Matches `controller::MAX_ACCEPT_BACKOFF`: Go's `http.Server.Serve` doubles that wait up to 1 s and resets it on success (`net/http/server.go:3583-3586`, `:3601`). |
