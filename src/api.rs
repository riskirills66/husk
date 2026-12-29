use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use crate::auth::{self, AuthPurpose};
use crate::ipc::{ErrorCode, Request};
use crate::service::{ClientIdentity, ServiceCore, now_ms};

pub const API_BIND_ADDR: &str = "127.0.0.1:8765";
pub const OPENAPI_PATH: &str = "/openapi.json";
pub const DOCS_PATH: &str = "/docs";
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
static NEXT_API_ID: AtomicU64 = AtomicU64::new(0x8000_0000_0000_0000);

#[derive(Debug, Clone)]
struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    }
}

fn json_response(status: u16, value: &Value) -> HttpResponse {
    HttpResponse {
        status,
        content_type: "application/json; charset=utf-8",
        body: serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

fn error_response(status: u16, code: &str, message: &str) -> HttpResponse {
    json_response(
        status,
        &json!({"ok": false, "error": {"code": code, "message": message}}),
    )
}

fn status_for_error(code: ErrorCode) -> u16 {
    match code {
        ErrorCode::Invalid => 400,
        ErrorCode::AuthRequired | ErrorCode::AuthFailed => 401,
        ErrorCode::RateLimited => 429,
        ErrorCode::NotFound => 404,
        ErrorCode::Conflict => 409,
        ErrorCode::PolicyFailed | ErrorCode::IdentityFailed | ErrorCode::VfsDenied => 403,
        ErrorCode::SessionUnavailable
        | ErrorCode::LockRequired
        | ErrorCode::AuditUnavailable
        | ErrorCode::Internal => 500,
    }
}

fn parse_request(bytes: &[u8]) -> Result<Option<HttpRequest>, String> {
    let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Err("HTTP headers are incomplete".into());
    };
    if header_end > MAX_HEADER_BYTES {
        return Err("HTTP headers are too large".into());
    }
    let head = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| "HTTP headers are not UTF-8".to_string())?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "missing request line".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_string())?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| "missing HTTP path".to_string())?;
    let (path, query) = target
        .split_once('?')
        .map(|(path, query)| (path.to_string(), query.to_string()))
        .unwrap_or_else(|| (target.to_string(), String::new()));
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err("HTTP request body is too large".into());
    }
    let body_start = header_end + 4;
    if bytes.len() < body_start + content_length {
        return Ok(None);
    }
    let body = bytes[body_start..body_start + content_length].to_vec();
    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn read_request(stream: &mut TcpStream) -> io::Result<Option<HttpRequest>> {
    let mut bytes = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            return Ok(None);
        }
        bytes.extend_from_slice(&chunk[..count]);
        if bytes.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request exceeds limits",
            ));
        }
        if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
            match parse_request(&bytes) {
                Ok(Some(request)) => return Ok(Some(request)),
                Ok(None) => {}
                Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
            }
        }
    }
}

fn write_response(stream: &mut TcpStream, response: &HttpResponse) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn openapi_spec() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Husk Sandbox API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Loopback-only management API for the Husk Windows sandbox launcher. Authenticate with the sandbox administrator password as an HTTP Bearer token. The service binds only to 127.0.0.1 and never exposes remote desktop capture or input injection."
        },
        "servers": [{"url": format!("http://{API_BIND_ADDR}")}],
        "components": {
            "securitySchemes": {
                "bearerPassword": {"type": "http", "scheme": "bearer"}
            }
        },
        "security": [{"bearerPassword": []}],
        "paths": {
            "/health": {
                "get": {
                    "summary": "Liveness check",
                    "security": [],
                    "responses": {"200": {"description": "Service is reachable"}}
                }
            },
            "/openapi.json": {
                "get": {
                    "summary": "This OpenAPI document",
                    "security": [],
                    "responses": {"200": {"description": "OpenAPI JSON"}}
                }
            },
            "/docs": {
                "get": {
                    "summary": "Swagger UI",
                    "security": [],
                    "responses": {"200": {"description": "HTML documentation"}}
                }
            },
            "/api/applications": {
                "get": {
                    "summary": "List configured applications and instances",
                    "responses": {
                        "200": {"description": "Applications and instances"},
                        "401": {"description": "Missing or invalid administrator password"}
                    }
                }
            },
            "/api/applications/{id}/launch": {
                "post": {
                    "summary": "Launch or switch to an application",
                    "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "requestBody": {"required": false, "content": {"application/json": {"schema": {"type": "object", "properties": {"session_id": {"type": "integer"}}}}}},
                    "responses": {"200": {"description": "Launch result"}}
                }
            },
            "/api/applications/{id}/terminate": {
                "post": {
                    "summary": "Terminate a running application",
                    "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Termination result"}}
                }
            },
            "/api/applications/{id}/backup": {
                "post": {
                    "summary": "Create a single-file VFS and identity backup",
                    "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "requestBody": {"required": false, "content": {"application/json": {"schema": {"type": "object", "properties": {"destination_path": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "Backup summary"}}
                }
            },
            "/api/applications/{id}/vfs": {
                "get": {
                    "summary": "List a directory in the virtual filesystem",
                    "parameters": [
                        {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}},
                        {"name": "path", "in": "query", "required": false, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "Virtual filesystem entries"}}
                }
            },
            "/api/restore": {
                "post": {
                    "summary": "Restore an application from a .huskbackup file",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object", "required": ["backup_path"], "properties": {"backup_path": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "Restore result"}}
                }
            },
            "/api/rpc": {
                "post": {
                    "summary": "Invoke any management RPC method",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object", "required": ["method"], "properties": {"method": {"type": "string"}, "params": {"type": "object"}, "session_id": {"type": "integer"}}}}}},
                    "responses": {"200": {"description": "RPC response"}}
                }
            }
        }
    })
}

fn swagger_html() -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Husk Sandbox API</title>
<link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head>
<body>
<div id="swagger-ui"></div>
<p style="font-family:sans-serif;padding:0 16px">Offline: the OpenAPI document is available at <a href="{OPENAPI_PATH}">{OPENAPI_PATH}</a>. Swagger UI assets load from unpkg when online. Authenticate with the sandbox administrator password using <code>Authorize</code>.</p>
<script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>
window.addEventListener('load', function () {{
  window.ui = SwaggerUIBundle({{ url: '{OPENAPI_PATH}', dom_id: '#swagger-ui', persistAuthorization: true }});
}});
</script>
</body>
</html>"#
    )
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                output.push(((high << 4) | low) as u8);
                index += 3;
                continue;
            }
        }
        output.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode(key) == name).then(|| percent_decode(value))
    })
}

fn bearer_token(request: &HttpRequest) -> Option<&str> {
    let value = header(request, "authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|token| !token.is_empty())
}

fn parse_json_body(body: &[u8]) -> Result<Value, HttpResponse> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body).map_err(|error| {
        error_response(
            400,
            "invalid",
            &format!("request body is not valid JSON: {error}"),
        )
    })
}

fn authorize_api(core: &mut ServiceCore, password: &str) -> Result<(), HttpResponse> {
    let now = now_ms();
    if let Err(remaining) = core.limiter.check(AuthPurpose::Management, now) {
        return Err(json_response(
            429,
            &json!({"ok": false, "error": {"code": "rate_limited", "message": format!("Too many attempts. Try again in {remaining} seconds."), "retry_after_seconds": remaining}}),
        ));
    }
    match auth::verify_stored_password(&core.store, password) {
        Ok(true) => {
            core.limiter.record_success(AuthPurpose::Management);
            Ok(())
        }
        Ok(false) => {
            let cooldown = core.limiter.record_failure(AuthPurpose::Management, now);
            let _ = core.record_audit(
                crate::audit::AuditEvent::new(
                    crate::audit::AuditEventKind::AuthFailure,
                    core.owner_sid.clone(),
                    "failed",
                )
                .detail("HTTP API authentication failed"),
            );
            Err(match cooldown {
                Err(remaining) => json_response(
                    429,
                    &json!({"ok": false, "error": {"code": "rate_limited", "message": format!("Too many attempts. Try again in {remaining} seconds."), "retry_after_seconds": remaining}}),
                ),
                Ok(()) => error_response(
                    401,
                    "auth_failed",
                    "Sandbox administrator password is incorrect.",
                ),
            })
        }
        Err(auth::AuthError::NoPasswordConfigured) => Err(error_response(
            409,
            "conflict",
            "sandbox administrator password is not configured",
        )),
        Err(error) => Err(error_response(500, "internal", &error.to_string())),
    }
}

fn call_rpc(
    core: &Arc<Mutex<ServiceCore>>,
    request: &HttpRequest,
    method: &str,
    mut params: Value,
    session_id: Option<u32>,
) -> HttpResponse {
    let Some(password) = bearer_token(request) else {
        return error_response(
            401,
            "auth_required",
            "Provide the sandbox administrator password as a Bearer token.",
        );
    };
    let Ok(mut guard) = core.lock() else {
        return error_response(500, "internal", "service lock poisoned");
    };
    if let Err(response) = authorize_api(&mut guard, password) {
        return response;
    }
    let connection_id = NEXT_API_ID.fetch_add(1, Ordering::Relaxed);
    let session = session_id
        .or_else(|| {
            params
                .get("session_id")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
        })
        .or_else(|| crate::session::active_session_ids().into_iter().next())
        .unwrap_or(0);
    if method == "launch" && params.get("session_id").is_none() {
        if session == 0 {
            return error_response(
                409,
                "session_unavailable",
                "No active interactive session is available for launch.",
            );
        }
        if let Some(object) = params.as_object_mut() {
            object.insert("session_id".into(), json!(session));
        }
    }
    let owner_sid = guard.owner_sid.clone();
    guard.connections.insert(
        connection_id,
        ClientIdentity {
            user_sid: owner_sid,
            is_appcontainer: false,
            image_path: "http-api".into(),
            session_id: session,
        },
    );
    let now = now_ms();
    guard.grants.grant(connection_id, now);
    let rpc = Request::new(1, method.to_string(), params);
    let response = guard.handle_request(connection_id, &rpc, now);
    guard.grants.revoke(connection_id);
    guard.connections.remove(&connection_id);
    drop(guard);
    match response.error {
        Some(error) => json_response(
            status_for_error(error.code),
            &json!({"ok": false, "error": {"code": error.code, "message": error.message}}),
        ),
        None => json_response(
            200,
            &json!({"ok": true, "result": response.result.unwrap_or(Value::Null)}),
        ),
    }
}

fn handle_http(core: &Arc<Mutex<ServiceCore>>, request: &HttpRequest) -> HttpResponse {
    if request.method == "GET" && request.path == "/health" {
        return json_response(200, &json!({"ok": true, "service": "huskd"}));
    }
    if request.method == "GET" && request.path == OPENAPI_PATH {
        return json_response(200, &openapi_spec());
    }
    if request.method == "GET" && request.path == DOCS_PATH {
        return HttpResponse {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: swagger_html().into_bytes(),
        };
    }
    if !request.path.starts_with("/api/") {
        return error_response(404, "not_found", "endpoint not found");
    }
    if request.method == "GET" && request.path == "/api/applications" {
        return call_rpc(core, request, "list", json!({}), None);
    }
    if request.method == "POST" && request.path == "/api/rpc" {
        let body = match parse_json_body(&request.body) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Some(method) = body.get("method").and_then(Value::as_str) else {
            return error_response(400, "invalid", "method is required");
        };
        let params = body.get("params").cloned().unwrap_or_else(|| json!({}));
        if !params.is_object() {
            return error_response(400, "invalid", "params must be a JSON object");
        }
        let session = body
            .get("session_id")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());
        return call_rpc(core, request, method, params, session);
    }
    if request.method == "POST" && request.path == "/api/restore" {
        let body = match parse_json_body(&request.body) {
            Ok(body) => body,
            Err(response) => return response,
        };
        return call_rpc(core, request, "restore_sandbox", body, None);
    }
    if let Some(rest) = request.path.strip_prefix("/api/applications/") {
        let mut parts = rest.split('/');
        let id = parts.next().unwrap_or("");
        let action = parts.next().unwrap_or("");
        if id.is_empty() || action.is_empty() || parts.next().is_some() {
            return error_response(404, "not_found", "endpoint not found");
        }
        let id = percent_decode(id);
        let body = match parse_json_body(&request.body) {
            Ok(body) => body,
            Err(response) => return response,
        };
        match (request.method.as_str(), action) {
            ("POST", "launch") => {
                let session = body
                    .get("session_id")
                    .and_then(Value::as_u64)
                    .and_then(|value| u32::try_from(value).ok());
                return call_rpc(core, request, "launch", json!({"profile_id": id}), session);
            }
            ("POST", "terminate") => {
                return call_rpc(core, request, "terminate", json!({"profile_id": id}), None);
            }
            ("POST", "backup") => {
                let mut params = json!({"profile_id": id});
                if let Some(destination) = body.get("destination_path") {
                    params["destination_path"] = destination.clone();
                }
                return call_rpc(core, request, "backup_sandbox", params, None);
            }
            ("GET", "vfs") => {
                let path = query_param(&request.query, "path").unwrap_or_default();
                return call_rpc(
                    core,
                    request,
                    "vfs_list",
                    json!({"profile_id": id, "path": path}),
                    None,
                );
            }
            _ => return error_response(405, "method_not_allowed", "unsupported endpoint method"),
        }
    }
    error_response(404, "not_found", "endpoint not found")
}

fn serve_connection(mut stream: TcpStream, core: Arc<Mutex<ServiceCore>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let request = match read_request(&mut stream) {
        Ok(Some(request)) => request,
        Ok(None) => return,
        Err(error) => {
            let _ = write_response(
                &mut stream,
                &error_response(400, "invalid", &error.to_string()),
            );
            return;
        }
    };
    let response = handle_http(&core, &request);
    let _ = write_response(&mut stream, &response);
}

pub fn start_api_server(core: Arc<Mutex<ServiceCore>>) {
    let listener = match TcpListener::bind(API_BIND_ADDR) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("husk api: cannot bind {API_BIND_ADDR}: {error}");
            return;
        }
    };
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let core = Arc::clone(&core);
                    std::thread::spawn(move || serve_connection(stream, core));
                }
                Err(error) => eprintln!("husk api: accept failed: {error}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Store;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "husk-api-test-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn core(tag: &str) -> (TempDir, Arc<Mutex<ServiceCore>>) {
        let temp = TempDir::new(tag);
        let store = Store::new(&temp.0);
        let core = ServiceCore::new("S-1-5-21-1".into(), store).unwrap();
        (temp, Arc::new(Mutex::new(core)))
    }

    fn request(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            headers: headers
                .iter()
                .map(|(key, value)| ((*key).into(), (*value).into()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn openapi_and_docs_are_served_without_auth() {
        let (_temp, core) = core("docs");
        let response = handle_http(&core, &request("GET", OPENAPI_PATH, &[], ""));
        assert_eq!(response.status, 200);
        let spec: Value = serde_json::from_slice(&response.body).unwrap();
        assert!(spec["paths"]["/api/applications"].is_object());
        assert!(spec["components"]["securitySchemes"]["bearerPassword"].is_object());
        let docs = handle_http(&core, &request("GET", DOCS_PATH, &[], ""));
        assert_eq!(docs.status, 200);
        assert!(
            String::from_utf8(docs.body)
                .unwrap()
                .contains("SwaggerUIBundle")
        );
    }

    #[test]
    fn api_requires_bearer_authentication_and_exposes_list() {
        let (_temp, core) = core("auth");
        {
            let guard = core.lock().unwrap();
            auth::setup_password(&guard.store, "correct horse battery").unwrap();
        }
        let unauthorized = handle_http(&core, &request("GET", "/api/applications", &[], ""));
        assert_eq!(unauthorized.status, 401);
        let wrong = handle_http(
            &core,
            &request(
                "GET",
                "/api/applications",
                &[("Authorization", "Bearer wrong password")],
                "",
            ),
        );
        assert_eq!(wrong.status, 401);
        let authorized = handle_http(
            &core,
            &request(
                "GET",
                "/api/applications",
                &[("Authorization", "Bearer correct horse battery")],
                "",
            ),
        );
        assert_eq!(authorized.status, 200);
        let body: Value = serde_json::from_slice(&authorized.body).unwrap();
        assert_eq!(body["ok"], true);
        assert!(body["result"]["profiles"].is_array());
    }

    #[test]
    fn actual_loopback_socket_serves_health() {
        let (_temp, core) = core("socket");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Some(stream) = listener.incoming().next().and_then(Result::ok) {
                serve_connection(stream, core);
            }
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.contains("\"service\":\"huskd\""));
        server.join().unwrap();
    }

    #[test]
    fn http_parser_handles_content_length_and_rejects_incomplete_or_large() {
        let raw = b"POST /api/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
        let request = parse_request(raw).unwrap().unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/api/rpc");
        assert_eq!(request.body, b"{}");
        assert!(
            parse_request(b"POST /api/rpc HTTP/1.1\r\nContent-Length: 5\r\n\r\n{}")
                .unwrap()
                .is_none()
        );
    }
}
