use std::path::Path;
use std::process::Command;

use crate::loopback::LoopbackError;
use crate::loopback::auth::{ControlToken, load_token};

use super::TOKEN;

#[tokio::test]
#[rustfmt::skip]
async fn token_file_is_trimmed_and_invalid_files_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    std::fs::write(&path, " \tfile-secret\r\n").unwrap();
    assert_eq!(load_token(Some(&path)).await.unwrap().unwrap().as_str(), "file-secret");
    for text in ["", " \t\r\n"] {
        std::fs::write(&path, text).unwrap();
        assert!(matches!(load_token(Some(&path)).await, Err(LoopbackError::Token(_))));
    }
    assert!(matches!(load_token(Some(&dir.path().join("missing"))).await, Err(LoopbackError::Io(..))));
    std::fs::write(&path, b"\xffnever-print-this").unwrap();
    let error = load_token(Some(&path)).await.unwrap_err();
    assert!(matches!(error, LoopbackError::Io(..)));
    assert!(!format!("{error}").contains("never-print-this"));
    let token = ControlToken::new(TOKEN.to_owned());
    let debug = format!("{token:?}");
    assert!(debug.contains("redacted"));
    assert!(!debug.contains(TOKEN));
}

#[tokio::test]
#[rustfmt::skip]
async fn token_environment_and_file_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    let empty = dir.path().join("empty");
    let invalid = dir.path().join("invalid");
    let missing = dir.path().join("missing");
    std::fs::write(&file, " file-token\n").unwrap();
    std::fs::write(&empty, " \n").unwrap();
    std::fs::write(&invalid, b"\xff").unwrap();
    for (case, token, path) in [
        ("none", None, None), ("env", Some("env-token"), None), ("empty-env", Some(" \t"), None),
        ("file", Some("env-token"), Some(&file)), ("empty-file", Some("env-token"), Some(&empty)),
        ("missing", Some("env-token"), Some(&missing)), ("invalid-file", Some("env-token"), Some(&invalid)),
    ] {
        let output = token_child(case, token, path.map(|path| path.as_path()));
        assert!(output.status.success(), "{case}: {}", String::from_utf8_lossy(&output.stdout));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "loopback::tests::token::token_environment_child"])
            .env("CONCORD_TEST_TOKEN_CASE", "invalid-env")
            .env("CONCORD_CONTROL_TOKEN", std::ffi::OsString::from_vec(vec![0xff]))
            .env_remove("CONCORD_TEST_TOKEN_FILE")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    }
}

fn token_child(case: &str, token: Option<&str>, file: Option<&Path>) -> std::process::Output {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "loopback::tests::token::token_environment_child"])
        .env("CONCORD_TEST_TOKEN_CASE", case)
        .env_remove("CONCORD_CONTROL_TOKEN")
        .env_remove("CONCORD_TEST_TOKEN_FILE");
    if let Some(token) = token {
        command.env("CONCORD_CONTROL_TOKEN", token);
    }
    if let Some(file) = file {
        command.env("CONCORD_TEST_TOKEN_FILE", file);
    }
    command.output().unwrap()
}

#[test]
fn token_environment_child() {
    let Some(case) = std::env::var_os("CONCORD_TEST_TOKEN_CASE") else {
        return;
    };
    let file = std::env::var_os("CONCORD_TEST_TOKEN_FILE");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = runtime.block_on(load_token(file.as_deref().map(Path::new)));
    match case.to_string_lossy().as_ref() {
        "none" => assert!(result.unwrap().is_none()),
        "env" => assert_eq!(result.unwrap().unwrap().as_str(), "env-token"),
        "empty-env" | "empty-file" => assert!(matches!(result, Err(LoopbackError::Token(_)))),
        "invalid-env" => assert!(matches!(result, Err(LoopbackError::Token(_)))),
        "missing" | "invalid-file" => assert!(matches!(result, Err(LoopbackError::Io(..)))),
        "file" => assert_eq!(result.unwrap().unwrap().as_str(), "file-token"),
        other => panic!("unknown token case {other}"),
    }
}
