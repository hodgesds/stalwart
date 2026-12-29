// SPDX-License-Identifier: AGPL-3.0-only
use crate::auth::authenticate::{Authenticator, HttpAuthenticated, HttpHeaders};
use common::Server;
use email::community_recovery::{
    self as recovery,
    retention::{Failure, Record},
};
use http_proto::{HttpRequest, HttpResponse, HttpSessionData, request::fetch_body};
use hyper::{Method, StatusCode, header};
use serde_json::{Value, json};
use utils::url_params::UrlParams;

fn reply(status: StatusCode, value: Value) -> HttpResponse {
    HttpResponse::new(status)
        .with_no_store()
        .with_content_type("application/json; charset=utf-8")
        .with_text_body(value.to_string())
}

fn failure(error: Failure) -> HttpResponse {
    let status = match error {
        Failure::Invalid => StatusCode::BAD_REQUEST,
        Failure::NotFound | Failure::Expired => StatusCode::NOT_FOUND,
        Failure::Capacity => StatusCode::INSUFFICIENT_STORAGE,
        Failure::Conflict | Failure::NeedsAttention => StatusCode::CONFLICT,
        Failure::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    };
    reply(status, json!({"error":error.code()}))
}

pub(super) fn public_record(record: Record) -> Value {
    json!({"id":record.id,"sourceAccountId":record.envelope.source.account_id,
        "sourceCreatedAt":record.envelope.source.created_at,"originalDocumentId":record.envelope.document_id,
        "capturedAt":record.envelope.created_at,"expiresAt":record.envelope.expires_at,"status":record.status,
        "requestId":record.request_id,"targetAccountId":record.target.map(|t|t.account_id),
        "restoredDocumentId":record.receipt.map(|r|r.document_id)})
}

fn foreign_origin(headers: &hyper::HeaderMap, is_tls: bool) -> bool {
    if headers.get_all(header::ORIGIN).iter().count() > 1
        || headers.get_all(header::HOST).iter().count() > 1
    {
        return true;
    }
    let Some(value) = headers.get(header::ORIGIN) else {
        return false;
    };
    let Some(origin) = value
        .to_str()
        .ok()
        .and_then(|value| reqwest::Url::parse(value).ok())
    else {
        return true;
    };
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
    else {
        return true;
    };
    let expected = reqwest::Url::parse(&format!(
        "{}://{host}/",
        if is_tls { "https" } else { "http" }
    ));
    !["http", "https"].contains(&origin.scheme())
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || expected.map_or(true, |expected| expected.origin() != origin.origin())
}

pub async fn handle(
    server: &Server,
    req: &mut HttpRequest,
    session: &HttpSessionData,
) -> trc::Result<HttpResponse> {
    // Authenticate even when disabled. Keep the native account concurrency guard
    // alive through all disk/store work; query-string tokens are not accepted.
    let HttpAuthenticated {
        in_flight: _in_flight,
        access_token,
        ..
    } = server.authenticate_headers(req, session).await?;
    let retention = recovery::current().ok_or_else(|| trc::ResourceEvent::NotFound.into_err())?;
    if let Err(error) = recovery::authorize(&retention, &access_token) {
        recovery::audit("operator_denied", access_token.account_id(), 0, 0, "", "");
        return Err(error);
    }
    if req.is_cross_origin() || foreign_origin(req.headers(), session.is_tls) {
        return Ok(failure(Failure::Invalid));
    }
    let path = req
        .uri()
        .path()
        .split('/')
        .skip(4)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let operator = access_token.account_id();
    match (req.method(), path.as_slice()) {
        (&Method::GET, []) | (&Method::GET, [_]) if path.is_empty() || path == [""] => {
            let params = UrlParams::new(req.uri().query());
            let account = match params.get("accountId") {
                Some(value) => match value.parse::<u32>() {
                    Ok(id) => Some(id),
                    Err(_) => return Ok(failure(Failure::Invalid)),
                },
                None => None,
            };
            let limit = match params.get("limit") {
                Some(value) => match value.parse::<usize>() {
                    Ok(limit) => limit,
                    Err(_) => return Ok(failure(Failure::Invalid)),
                },
                None => 50,
            };
            let after = params.get("after").map(str::to_owned);
            let result =
                recovery::blocking(move || retention.list(account, after.as_deref(), limit)).await;
            recovery::audit(
                if result.is_ok() {
                    "list_succeeded"
                } else {
                    "list_failed"
                },
                operator,
                account.unwrap_or(0),
                0,
                "",
                "",
            );
            Ok(match result {
                Ok(records) => {
                    let after = records.last().map(|r| r.id.clone());
                    reply(
                        StatusCode::OK,
                        json!({"records":records.into_iter().map(public_record).collect::<Vec<_>>(),"after":after}),
                    )
                }
                Err(error) => failure(error),
            })
        }
        (&Method::POST, [id, action])
            if action == "restore" && recovery::retention::id_valid(id) =>
        {
            let is_json = req
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|value| {
                    value
                        .split(';')
                        .next()
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
                });
            if !is_json {
                return Ok(failure(Failure::Invalid));
            }
            let body = fetch_body(req, 1024, session.session_id)
                .await
                .ok_or_else(|| trc::LimitEvent::SizeRequest.into_err())?;
            let request = match serde_json::from_slice::<recovery::RestoreRequest>(&body) {
                Ok(request) => request,
                Err(_) => return Ok(failure(Failure::Invalid)),
            };
            // Log only validated IDs; request bodies never enter telemetry.
            if !recovery::retention::id_valid(&request.request_id) {
                return Ok(failure(Failure::Invalid));
            }
            let request_id = request.request_id.clone();
            let target = request.target_account_id.unwrap_or(0);
            let copy = retention.clone();
            let record_id = id.clone();
            let source = recovery::blocking(move || copy.record(&record_id))
                .await
                .map(|r| r.envelope.source.account_id)
                .unwrap_or(0);
            let result = recovery::restore(
                server,
                retention,
                id.clone(),
                request,
                &access_token,
                session.remote_ip,
                session.session_id,
            )
            .await;
            recovery::audit(
                if result.is_ok() {
                    "restore_succeeded"
                } else {
                    "restore_failed_or_unknown"
                },
                operator,
                source,
                result.as_ref().map_or(target, |r| r.target.account_id),
                id,
                &request_id,
            );
            Ok(match result {
                Ok(receipt) => reply(
                    StatusCode::OK,
                    json!({"documentId":receipt.document_id,"targetAccountId":receipt.target.account_id,"targetCreatedAt":receipt.target.created_at}),
                ),
                Err(error) => failure(error),
            })
        }
        (&Method::DELETE, [id]) if recovery::retention::id_valid(id) => {
            let copy = retention.clone();
            let record_id = id.clone();
            let source = recovery::blocking(move || copy.record(&record_id))
                .await
                .map(|r| r.envelope.source.account_id)
                .unwrap_or(0);
            let record_id = id.clone();
            let result = recovery::blocking(move || retention.erase(&record_id)).await;
            recovery::audit(
                if result.is_ok() {
                    "retained_copy_erased"
                } else {
                    "retained_copy_erase_failed"
                },
                operator,
                source,
                0,
                id,
                "",
            );
            Ok(match result {
                Ok(()) => reply(StatusCode::OK, json!({"erased":id})),
                Err(error) => failure(error),
            })
        }
        _ => Err(trc::ResourceEvent::NotFound.into_err()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_origin_is_checked_without_fetch_metadata() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(header::HOST, "localhost:8080".parse().unwrap());
        assert!(!foreign_origin(&headers, false));
        headers.insert(header::ORIGIN, "https://unrelated.example".parse().unwrap());
        assert!(foreign_origin(&headers, false));
        headers.insert(header::ORIGIN, "http://localhost:8080".parse().unwrap());
        assert!(!foreign_origin(&headers, false));
        assert!(foreign_origin(&headers, true));
        for origin in [
            "null",
            "http://user@localhost:8080",
            "http://localhost:8080/path",
            "http://localhost:8080/?query",
            "http://localhost:8080/#fragment",
            "http://localhost:9090",
        ] {
            headers.insert(header::ORIGIN, origin.parse().unwrap());
            assert!(foreign_origin(&headers, false));
        }
        headers.insert(header::ORIGIN, "http://localhost:8080".parse().unwrap());
        headers.append(header::ORIGIN, "http://localhost:8080".parse().unwrap());
        assert!(foreign_origin(&headers, false));
        headers.remove(header::ORIGIN);
        headers.insert(header::HOST, "localhost".parse().unwrap());
        headers.insert(header::ORIGIN, "https://localhost:443".parse().unwrap());
        assert!(!foreign_origin(&headers, true));
    }
}
