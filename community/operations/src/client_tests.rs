use super::*;
use crate::fsutil::test_support::{TempDir, mode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn policy(root: &TempDir) -> NativePolicy {
    let read = root.write("read.key", format!("API_{}", "a".repeat(38)).as_bytes());
    NativePolicy {
        origin: "http://127.0.0.1:1".into(),
        allowed_ips: vec!["127.0.0.1".parse().unwrap()],
        allow_loopback_http: true,
        account_id: "a".into(),
        api_key_file: read,
        renewal_api_key_file: None,
    }
}

#[test]
fn optional_renewal_credentials_always_validate_and_remain_distinct() {
    let root = TempDir::new();
    let mut policy = policy(&root);
    assert!(NativeClient::new(&policy, false).is_ok());
    assert!(matches!(NativeClient::new(&policy, true), Err(E::Invalid)));
    policy.renewal_api_key_file = Some(root.path.join("missing.key"));
    assert!(NativeClient::new(&policy, false).is_err());
    let invalid = root.write("invalid.key", b"invalid");
    policy.renewal_api_key_file = Some(invalid);
    assert!(NativeClient::new(&policy, false).is_err());
    let duplicate = root.write(
        "duplicate.key",
        format!("API_{}", "a".repeat(38)).as_bytes(),
    );
    policy.renewal_api_key_file = Some(duplicate);
    assert!(matches!(NativeClient::new(&policy, false), Err(E::Invalid)));
    let renewal = root.write("renewal.key", format!("API_{}", "b".repeat(38)).as_bytes());
    policy.renewal_api_key_file = Some(renewal.clone());
    assert!(NativeClient::new(&policy, false).is_ok());
    assert!(NativeClient::new(&policy, true).is_ok());
    mode(&renewal, 0o644);
    assert!(NativeClient::new(&policy, false).is_err());
}

#[test]
fn endpoint_policy_excludes_remote_cleartext_credentials_and_untrusted_urls() {
    let local = ["127.0.0.1".parse().unwrap()];
    for origin in [
        "http://127.0.0.1:0",
        "http://example.invalid",
        "http://127.0.0.1/path",
        "http://u:p@127.0.0.1",
        "http://127.0.0.1/?q=1",
        "http://127.0.0.1/#fragment",
    ] {
        assert!(endpoint(origin, &local, true).is_err());
    }
    assert!(endpoint("http://127.0.0.1", &local, false).is_err());
    assert!(endpoint("http://192.0.2.1", &["192.0.2.1".parse().unwrap()], true).is_err());
    assert!(
        endpoint(
            "https://169.254.169.254",
            &["169.254.169.254".parse().unwrap()],
            false
        )
        .is_err()
    );
    assert!(endpoint("https://192.0.2.1", &["192.0.2.1".parse().unwrap()], false).is_ok());
}

async fn server(reply: Vec<u8>) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(3), async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 2048];
            loop {
                let length = stream.read(&mut buffer).await.unwrap();
                if length == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..length]);
                assert!(request.len() < 16_384);
                if let Some(end) = request.windows(4).position(|v| v == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                    let content_length = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if request.len() >= end + 4 + content_length {
                        break;
                    }
                }
            }
            let _ = stream.write_all(&reply).await;
            request
        })
        .await
        .unwrap()
    });
    (origin, task)
}

#[tokio::test]
async fn authenticated_client_binds_account_and_rejects_mismatched_native_reply() {
    let root = TempDir::new();
    let mut policy = policy(&root);
    let body=json!({"methodResponses":[["x:Certificate/query",{"accountId":"b","ids":[]},"operations"]]}).to_string();
    let (origin, request) = server(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
    .await;
    policy.origin = origin;
    let client = NativeClient::new(&policy, false).unwrap();
    assert!(matches!(
        client
            .call("x:Certificate/query", json!({"accountId":"foreign"}))
            .await,
        Err(E::Unavailable)
    ));
    let request = request.await.unwrap();
    let end = request.windows(4).position(|v| v == b"\r\n\r\n").unwrap() + 4;
    let body: Value = serde_json::from_slice(&request[end..]).unwrap();
    assert_eq!(body["methodCalls"][0][1]["accountId"], "a");
}

#[tokio::test]
async fn redirects_and_streamed_oversized_responses_fail_closed() {
    let root = TempDir::new();
    let mut policy = policy(&root);
    let redirect_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (origin,request)=server(format!("HTTP/1.1 302 Found\r\nLocation: http://{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",redirect_target.local_addr().unwrap()).into_bytes()).await;
    policy.origin = origin;
    assert!(
        NativeClient::new(&policy, false)
            .unwrap()
            .call("x:Certificate/query", json!({}))
            .await
            .is_err()
    );
    request.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), redirect_target.accept())
            .await
            .is_err()
    );
    let mut reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    reply.extend(vec![b' '; 256 * 1024 + 1]);
    let (origin, request) = server(reply).await;
    policy.origin = origin;
    assert!(matches!(
        NativeClient::new(&policy, false)
            .unwrap()
            .call("x:Certificate/query", json!({}))
            .await,
        Err(E::Capacity)
    ));
    request.await.unwrap();
}
