use std::fs;
use std::io::Read;
use std::path::Path;

use ::http::header::{self, HeaderValue};
use ::http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

use concord_common::Tasks;

use crate::http::{self, Body};

const MAX_UI_FILE_BYTES: u64 = 32 * 1024 * 1024;
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub fn matches(path: &str) -> bool {
    path == "/ui" || path.starts_with("/ui/")
}

pub async fn serve(root: &Path, tasks: &Tasks, request: &Request<Incoming>) -> Response<Body> {
    serve_path(
        root,
        tasks,
        request.method(),
        request.uri().path(),
        MAX_UI_FILE_BYTES,
    )
    .await
}

async fn serve_path(
    root: &Path,
    tasks: &Tasks,
    method: &Method,
    path: &str,
    max_bytes: u64,
) -> Response<Body> {
    if method != Method::GET && method != Method::HEAD {
        let mut response = http::error(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    if path == "/ui" {
        return redirect("/ui/");
    }
    let segments = match segments(path) {
        Ok(segments) => segments,
        Err(status) => return http::error(status, "Invalid UI path"),
    };
    let trailing_slash = path.ends_with('/');
    let root = root.to_path_buf();
    let loaded = tasks
        .spawn_blocking(move || load(&root, &segments, trailing_slash, max_bytes))
        .await;
    match loaded {
        Ok(Ok(Load::File(file))) => file_response(method, file),
        Ok(Ok(Load::Redirect(location))) => redirect(&location),
        Ok(Err(status)) => http::error(status, status.as_str()),
        Err(_) => http::error(StatusCode::INTERNAL_SERVER_ERROR, "UI file read failed"),
    }
}

fn segments(path: &str) -> Result<Vec<String>, StatusCode> {
    let relative = path.strip_prefix("/ui/").ok_or(StatusCode::NOT_FOUND)?;
    relative
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let decoded = percent_decode_str(segment)
                .decode_utf8()
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            if decoded.contains("..")
                || decoded.contains('/')
                || decoded.contains('\\')
                || decoded.contains('\0')
                || decoded.contains('\r')
                || decoded.contains('\n')
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(decoded.into_owned())
        })
        .collect()
}

enum Load {
    File(File),
    Redirect(String),
}

struct File {
    bytes: Vec<u8>,
    content_type: &'static str,
    no_cache: bool,
}

fn load(
    root: &Path,
    segments: &[String],
    trailing_slash: bool,
    max_bytes: u64,
) -> Result<Load, StatusCode> {
    let root = root.canonicalize().map_err(|_| StatusCode::NOT_FOUND)?;
    let mut candidate = root.clone();
    candidate.extend(segments);
    let mut target = candidate
        .canonicalize()
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if !target.starts_with(&root) {
        return Err(StatusCode::NOT_FOUND);
    }
    if target.is_dir() {
        if !trailing_slash {
            let encoded: Vec<String> = segments
                .iter()
                .map(|segment| utf8_percent_encode(segment, PATH_SEGMENT).to_string())
                .collect();
            let mut location = format!("/ui/{}", encoded.join("/"));
            location.push('/');
            return Ok(Load::Redirect(location));
        }
        target.push("index.html");
        target = target.canonicalize().map_err(|_| StatusCode::NOT_FOUND)?;
        if !target.starts_with(&root) {
            return Err(StatusCode::NOT_FOUND);
        }
    }
    let metadata = fs::metadata(&target).map_err(|_| StatusCode::NOT_FOUND)?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(if metadata.is_file() {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::NOT_FOUND
        });
    }
    let file = fs::File::open(&target).map_err(|_| StatusCode::NOT_FOUND)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if bytes.len() as u64 > max_bytes {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let (content_type, no_cache) = content_type(&target);
    Ok(Load::File(File {
        bytes,
        content_type,
        no_cache,
    }))
}

fn content_type(path: &Path) -> (&'static str, bool) {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let content_type = match extension.as_str() {
        "html" | "htm" => return ("text/html; charset=utf-8", true),
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "map" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    };
    (content_type, false)
}

fn file_response(method: &Method, file: File) -> Response<Body> {
    let length = file.bytes.len();
    let mut response = Response::new(http::full(if method == Method::HEAD {
        Vec::new()
    } else {
        file.bytes
    }));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(file.content_type),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&length.to_string()).unwrap(),
    );
    if file.no_cache {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    response
}

fn redirect(location: &str) -> Response<Body> {
    let valid = location.starts_with("/ui/")
        && !location.contains('\r')
        && !location.contains('\n')
        && HeaderValue::from_str(location).is_ok();
    if !valid {
        return http::error(StatusCode::BAD_REQUEST, "Invalid redirect");
    }
    let mut response = Response::new(http::full(Vec::<u8>::new()));
    *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_str(location).unwrap());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    async fn request(root: &Path, method: Method, path: &str) -> Response<Body> {
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        serve_path(root, &tasks, &method, path, MAX_UI_FILE_BYTES).await
    }

    async fn body(response: Response<Body>) -> Vec<u8> {
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .into()
    }

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let board = dir.path().join("zashboard");
        fs::create_dir_all(board.join("assets")).unwrap();
        fs::write(board.join("index.html"), "<h1>dashboard</h1>").unwrap();
        fs::write(board.join("assets/app.js"), "console.log('ok');").unwrap();
        dir
    }

    #[tokio::test]
    async fn ui_and_dashboard_directories_redirect_to_a_slash() {
        let dir = fixture();
        for (path, location) in [("/ui", "/ui/"), ("/ui/zashboard", "/ui/zashboard/")] {
            let response = request(dir.path(), Method::GET, path).await;
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(response.headers()[header::LOCATION], location);
        }
    }

    #[tokio::test]
    async fn a_dashboard_serves_its_index_and_assets() {
        let dir = fixture();
        let index = request(dir.path(), Method::GET, "/ui/zashboard/").await;
        assert_eq!(index.status(), StatusCode::OK);
        assert_eq!(
            index.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert_eq!(index.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(body(index).await, b"<h1>dashboard</h1>");

        let script = request(dir.path(), Method::GET, "/ui/zashboard/assets/app.js").await;
        assert_eq!(script.status(), StatusCode::OK);
        assert_eq!(
            script.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        assert_eq!(body(script).await, b"console.log('ok');");
    }

    #[tokio::test]
    async fn redirects_escape_reserved_characters_in_directory_names() {
        let dir = fixture();
        for (name, path, location) in [
            ("a?b", "/ui/a%3Fb", "/ui/a%3Fb/"),
            ("a#b", "/ui/a%23b", "/ui/a%23b/"),
            ("space name", "/ui/space%20name", "/ui/space%20name/"),
        ] {
            fs::create_dir(dir.path().join(name)).unwrap();
            let response = request(dir.path(), Method::GET, path).await;
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(response.headers()[header::LOCATION], location);
        }
    }

    #[tokio::test]
    async fn directory_redirects_keep_rfc3986_unreserved_characters() {
        let dir = fixture();
        for (name, location) in [
            ("my-ui", "/ui/my-ui/"),
            ("my_ui", "/ui/my_ui/"),
            ("my.ui", "/ui/my.ui/"),
            ("my~ui", "/ui/my~ui/"),
        ] {
            fs::create_dir(dir.path().join(name)).unwrap();
            let path = format!("/ui/{name}");
            let response = request(dir.path(), Method::GET, &path).await;
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(response.headers()[header::LOCATION], location);
        }
    }

    #[tokio::test]
    async fn head_has_the_get_headers_and_no_body() {
        let dir = fixture();
        let get = request(dir.path(), Method::GET, "/ui/zashboard/").await;
        let head = request(dir.path(), Method::HEAD, "/ui/zashboard/").await;
        assert_eq!(head.status(), StatusCode::OK);
        for name in [
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::CACHE_CONTROL,
        ] {
            assert_eq!(head.headers()[name.as_str()], get.headers()[name.as_str()]);
        }
        assert_eq!(head.headers()[header::CONTENT_LENGTH], "18");
        assert!(body(head).await.is_empty());
    }

    #[tokio::test]
    async fn missing_files_and_unsupported_methods_are_refused() {
        let dir = fixture();
        let missing = request(dir.path(), Method::GET, "/ui/missing").await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let post = request(dir.path(), Method::POST, "/ui/").await;
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn traversal_and_invalid_segments_never_escape_the_root() {
        let dir = fixture();
        fs::write(dir.path().join("secret.txt"), "outside").unwrap();
        for path in [
            "/ui/..",
            "/ui/%2e%2e/secret.txt",
            "/ui/zashboard/..",
            "/ui/..%2fsecret.txt",
            "/ui/\\secret.txt",
            "/ui/%5csecret.txt",
            "/ui/%00",
            "/ui/zashboard%2f..%2fsecret.txt",
            "/ui/zashboard%0d%0aLocation:%20//evil.test",
        ] {
            let response = request(dir.path(), Method::GET, path).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_out_of_the_root_is_refused() {
        let dir = fixture();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), "outside").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("zashboard/link")).unwrap();
        let response = request(dir.path(), Method::GET, "/ui/zashboard/link/secret.txt").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_index_symlink_out_of_the_root_is_refused() {
        let dir = fixture();
        let outside = tempfile::tempdir().unwrap();
        let index = outside.path().join("index.html");
        fs::write(&index, "outside").unwrap();
        fs::remove_file(dir.path().join("zashboard/index.html")).unwrap();
        std::os::unix::fs::symlink(index, dir.path().join("zashboard/index.html")).unwrap();
        let response = request(dir.path(), Method::GET, "/ui/zashboard/").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn content_types_cover_the_dashboard_formats() {
        for (extension, expected, no_cache) in [
            ("html", "text/html; charset=utf-8", true),
            ("htm", "text/html; charset=utf-8", true),
            ("js", "text/javascript; charset=utf-8", false),
            ("mjs", "text/javascript; charset=utf-8", false),
            ("css", "text/css; charset=utf-8", false),
            ("json", "application/json; charset=utf-8", false),
            ("svg", "image/svg+xml", false),
            ("png", "image/png", false),
            ("jpg", "image/jpeg", false),
            ("jpeg", "image/jpeg", false),
            ("gif", "image/gif", false),
            ("webp", "image/webp", false),
            ("ico", "image/x-icon", false),
            ("woff", "font/woff", false),
            ("woff2", "font/woff2", false),
            ("ttf", "font/ttf", false),
            ("otf", "font/otf", false),
            ("map", "application/json", false),
            ("txt", "text/plain; charset=utf-8", false),
            ("webmanifest", "application/manifest+json", false),
            ("wasm", "application/wasm", false),
            ("JS", "text/javascript; charset=utf-8", false),
            ("unknown", "application/octet-stream", false),
        ] {
            assert_eq!(
                content_type(Path::new(&format!("asset.{extension}"))),
                (expected, no_cache),
                "{extension}"
            );
        }
    }

    #[tokio::test]
    async fn a_file_over_the_size_cap_is_refused() {
        let dir = fixture();
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        fs::write(dir.path().join("large.txt"), b"12345").unwrap();
        let response = serve_path(dir.path(), &tasks, &Method::GET, "/ui/large.txt", 4).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        fs::write(dir.path().join("large.txt"), b"1234").unwrap();
        let response = serve_path(dir.path(), &tasks, &Method::GET, "/ui/large.txt", 4).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "4");
    }
}
