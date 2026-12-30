use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha1::{Digest, Sha1};

use serde_json::{Value, json};

use crate::auth::{self, AuthPurpose};
use crate::ipc::{ErrorCode, Request};
use crate::service::{ApiSessionInfo, ClientIdentity, ServiceCore, now_ms};

pub const API_BIND_ADDR: &str = "127.0.0.1:8765";
pub const OPENAPI_PATH: &str = "/openapi.json";
pub const DOCS_PATH: &str = "/docs";
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
static NEXT_API_ID: AtomicU64 = AtomicU64::new(0x8000_0000_0000_0000);
static API_REBIND: Mutex<Option<String>> = Mutex::new(None);

/// Asks the running API listener to rebind to a new `IP:port` address.
pub fn request_api_rebind(address: &str) {
    if let Ok(mut pending) = API_REBIND.lock() {
        *pending = Some(address.to_string());
    }
}

fn take_pending_api_rebind() -> Option<String> {
    API_REBIND
        .lock()
        .ok()
        .and_then(|mut pending| pending.take())
}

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

fn openapi_spec(server_url: &str) -> Value {
    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Husk Sandbox API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Management API for the Husk Windows sandbox launcher. Login with a local Administrator account listed in allowed_windows_users via POST /api/auth/login, then send the returned session token as Authorization: Bearer. Sessions expire after 5 minutes idle or 6 hours maximum. A blank allowed_windows_users list disables API login. Remote display streams only the selected isolated sandbox desktop over WebSocket; 30 minutes without remote input disconnects the stream."
        },
        "servers": [{"url": server_url}],
        "components": {
            "securitySchemes": {
                "sessionAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "Husk session token",
                    "description": "Session token returned by POST /api/auth/login. Required on all /api routes except login."
                }
            },
            "parameters": {
                "ProfileId": {
                    "name": "id",
                    "in": "path",
                    "required": true,
                    "schema": {"type": "string"}
                }
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "properties": {
                        "ok": {"type": "boolean"},
                        "error": {
                            "type": "object",
                            "properties": {
                                "code": {"type": "string"},
                                "message": {"type": "string"}
                            },
                            "required": ["code", "message"]
                        }
                    },
                    "required": ["ok", "error"]
                },
                "LoginRequest": {
                    "type": "object",
                    "properties": {
                        "username": {"type": "string", "description": "Windows account such as PC\\Administrator or Administrator"},
                        "password": {"type": "string", "format": "password"}
                    },
                    "required": ["username", "password"]
                },
                "Session": {
                    "type": "object",
                    "properties": {
                        "account": {"type": "string"},
                        "domain": {"type": "string"},
                        "username": {"type": "string"},
                        "idle_timeout_seconds": {"type": "integer", "example": 300},
                        "max_lifetime_seconds": {"type": "integer", "example": 21600},
                        "expires_at_ms": {"type": "integer"},
                        "last_used_at_ms": {"type": "integer"}
                    }
                },
                "LoginResponse": {
                    "type": "object",
                    "properties": {
                        "token": {"type": "string"},
                        "account": {"type": "string"},
                        "domain": {"type": "string"},
                        "username": {"type": "string"},
                        "idle_timeout_seconds": {"type": "integer", "example": 300},
                        "max_lifetime_seconds": {"type": "integer", "example": 21600},
                        "expires_at_ms": {"type": "integer"},
                        "last_used_at_ms": {"type": "integer"}
                    },
                    "required": ["token"]
                },
                "AllowedUsers": {
                    "type": "object",
                    "properties": {
                        "allowed_windows_users": {"type": "array", "items": {"type": "string"}}
                    }
                },
                "AllowedUsersRequest": {
                    "type": "object",
                    "properties": {
                        "users": {"type": "array", "items": {"type": "string"}}
                    },
                    "required": ["users"]
                },
                "Settings": {
                    "type": "object",
                    "properties": {
                        "api_bind": {"type": "string"},
                        "remote_base_url": {"type": "string"},
                        "allowed_windows_users": {"type": "array", "items": {"type": "string"}},
                        "api_ready": {"type": "boolean"}
                    }
                },
                "HelperRule": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "path": {"type": "string", "nullable": true}
                    },
                    "required": ["name"]
                },
                "AppLock": {
                    "type": "object",
                    "properties": {
                        "enabled": {"type": "boolean"},
                        "idle_timeout_ms": {"type": "integer"}
                    }
                },
                "EndpointRule": {
                    "type": "object",
                    "properties": {
                        "protocol": {"type": "string", "enum": ["tcp", "udp"]},
                        "remote": {"type": "string"},
                        "port": {"type": "integer"}
                    },
                    "required": ["protocol", "remote", "port"]
                },
                "Profile": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "Generated when omitted"},
                        "name": {"type": "string"},
                        "executable": {"type": "string"},
                        "app_id": {"type": "string"},
                        "process_names": {"type": "array", "items": {"type": "string"}},
                        "helper_rules": {"type": "array", "items": {"$ref": "#/components/schemas/HelperRule"}},
                        "launch_mode": {"type": "string", "enum": ["isolated", "launcher_only"]},
                        "identity_mode": {"type": "string", "enum": ["dedicated_user", "existing_user"], "nullable": true},
                        "permitted_paths": {"type": "array", "items": {"type": "string"}},
                        "runtime_dlls": {"type": "array", "items": {"type": "string"}},
                        "network_policy": {"type": "string", "enum": ["allow", "block", "restrict"]},
                        "network_endpoints": {"type": "array", "items": {"$ref": "#/components/schemas/EndpointRule"}},
                        "applock": {"$ref": "#/components/schemas/AppLock"},
                        "sandbox_guid": {"type": "string", "nullable": true},
                        "dedicated_user_name": {"type": "string", "nullable": true},
                        "dedicated_user_sid": {"type": "string", "nullable": true},
                        "cleanup_required": {"type": "boolean"},
                        "remote_url": {"type": "string", "readOnly": true}
                    },
                    "required": ["name", "executable", "app_id", "process_names", "launch_mode"]
                },
                "LaunchRecord": {
                    "type": "object",
                    "properties": {
                        "instance_id": {"type": "string"},
                        "profile_id": {"type": "string"},
                        "owner_sid": {"type": "string"},
                        "session_id": {"type": "integer"},
                        "pid": {"type": "integer"},
                        "start_time": {"type": "string"},
                        "launch_mode": {"type": "string"},
                        "identity_mode": {"type": "string", "nullable": true},
                        "identity_sid": {"type": "string", "nullable": true},
                        "identity_name": {"type": "string", "nullable": true},
                        "appcontainer_sid": {"type": "string", "nullable": true},
                        "desktop_name": {"type": "string"},
                        "applock_idle_timeout_ms": {"type": "integer"},
                        "applock_enabled": {"type": "boolean"},
                        "state": {"type": "string", "enum": ["running", "locked", "stopped", "terminated_unauthorized"]},
                        "terminal_status": {"type": "string", "nullable": true}
                    }
                },
                "Instance": {
                    "type": "object",
                    "properties": {
                        "record": {"$ref": "#/components/schemas/LaunchRecord"},
                        "instance_number": {"type": "integer"},
                        "restart_required": {"type": "boolean"}
                    }
                },
                "ApplicationList": {
                    "type": "object",
                    "properties": {
                        "api_bind": {"type": "string"},
                        "remote_base_url": {"type": "string"},
                        "allowed_windows_users": {"type": "array", "items": {"type": "string"}},
                        "profiles": {"type": "array", "items": {"$ref": "#/components/schemas/Profile"}},
                        "instances": {"type": "array", "items": {"$ref": "#/components/schemas/Instance"}}
                    }
                },
                "ApplicationDetail": {
                    "type": "object",
                    "properties": {
                        "profile": {"$ref": "#/components/schemas/Profile"},
                        "instance": {"$ref": "#/components/schemas/Instance"}
                    }
                },
                "VfsEntry": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "is_dir": {"type": "boolean"},
                        "size": {"type": "integer"}
                    }
                },
                "VfsList": {
                    "type": "object",
                    "properties": {
                        "entries": {"type": "array", "items": {"$ref": "#/components/schemas/VfsEntry"}}
                    }
                },
                "VfsContent": {
                    "type": "object",
                    "properties": {"content": {"type": "string"}}
                },
                "VfsWriteRequest": {
                    "type": "object",
                    "properties": {"content": {"type": "string"}},
                    "required": ["content"]
                },
                "VfsImportRequest": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "source_path": {"type": "string"}
                    },
                    "required": ["path", "source_path"]
                },
                "BackupSummary": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "profile_id": {"type": "string"},
                        "files": {"type": "integer"},
                        "directories": {"type": "integer"},
                        "bytes": {"type": "integer"},
                        "registry_hive": {"type": "boolean"}
                    }
                },
                "BackupRequest": {
                    "type": "object",
                    "properties": {"destination_path": {"type": "string"}}
                },
                "RestoreRequest": {
                    "type": "object",
                    "properties": {"backup_path": {"type": "string"}},
                    "required": ["backup_path"]
                },
                "LaunchRequest": {
                    "type": "object",
                    "properties": {
                        "session_id": {
                            "type": "integer",
                            "nullable": true,
                            "description": "Omit, null, or 0 to use the first active interactive Windows session; use GET /api/sessions to select a specific active session."
                        }
                    }
                },
                "DeleteRequest": {
                    "type": "object",
                    "properties": {"delete_user": {"type": "boolean"}}
                },
                "PathsRequest": {
                    "type": "object",
                    "properties": {"paths": {"type": "array", "items": {"type": "string"}}},
                    "required": ["paths"]
                },
                "NetworkRequest": {
                    "type": "object",
                    "properties": {
                        "policy": {"type": "string", "enum": ["allow", "block", "restrict"]},
                        "endpoints": {"type": "array", "items": {"$ref": "#/components/schemas/EndpointRule"}}
                    },
                    "required": ["policy"]
                },
                "IdentityRequest": {
                    "type": "object",
                    "properties": {"identity_mode": {"type": "string", "enum": ["dedicated_user", "existing_user"]}},
                    "required": ["identity_mode"]
                },
                "RemoteUrl": {
                    "type": "object",
                    "properties": {
                        "profile_id": {"type": "string"},
                        "remote_url": {"type": "string"}
                    }
                }
            }
        },
        "security": [{"sessionAuth": []}],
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
                    "responses": {"200": {"description": "HTML documentation with login helper"}}
                }
            },
            "/remote/{id}": {
                "get": {
                    "summary": "Per-container web remote desktop page",
                    "description": "Public HTML login page; it logs in through POST /api/auth/login and starts the remote display over WebSocket.",
                    "security": [],
                    "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Remote viewer HTML"}}
                }
            },
            "/api/auth/login": {
                "post": {
                    "summary": "Login with a listed Windows local Administrator account",
                    "security": [],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/LoginRequest"}}}},
                    "responses": {
                        "200": {"description": "Session token", "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "result": {"$ref": "#/components/schemas/LoginResponse"}}}}}},
                        "400": {"description": "Invalid request"},
                        "401": {"description": "Invalid Windows credentials or account not allowed"},
                        "403": {"description": "allowed_windows_users is blank; API is not ready"},
                        "429": {"description": "Too many login attempts"}
                    }
                }
            },
            "/api/auth/logout": {
                "post": {
                    "summary": "Revoke the current session token",
                    "responses": {"200": {"description": "Logged out"}, "401": {"description": "Missing or expired session"}}
                }
            },
            "/api/auth/session": {
                "get": {
                    "summary": "Inspect the current session",
                    "responses": {"200": {"description": "Session details and remaining lifetime"}, "401": {"description": "Missing or expired session"}}
                }
            },
            "/api/sessions": {
                "get": {
                    "summary": "List active interactive Windows session IDs for launch",
                    "responses": {"200": {"description": "Active session IDs"}, "401": {"description": "Not authenticated"}}
                }
            },
            "/api/settings": {
                "get": {
                    "summary": "Read API bind, remote base URL, and allowed users",
                    "responses": {"200": {"description": "Settings", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Settings"}}}}}
                }
            },
            "/api/settings/api-bind": {
                "put": {
                    "summary": "Change API listener address and optional remote base URL",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object", "properties": {"api_bind": {"type": "string"}, "remote_base_url": {"type": "string"}}, "required": ["api_bind"]}}}},
                    "responses": {"200": {"description": "Updated settings"}, "400": {"description": "Invalid address"}, "401": {"description": "Not authenticated"}}
                }
            },
            "/api/settings/allowed-users": {
                "get": {
                    "summary": "Read allowed Windows users",
                    "responses": {"200": {"description": "Allowed users", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AllowedUsers"}}}}}
                },
                "put": {
                    "summary": "Replace allowed Windows users",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AllowedUsersRequest"}}}},
                    "responses": {"200": {"description": "Updated allowed users"}, "400": {"description": "Invalid account list"}, "401": {"description": "Not authenticated"}}
                }
            },
            "/api/applications": {
                "get": {
                    "summary": "List configured sandboxes, instances, and remote URLs",
                    "responses": {"200": {"description": "Applications and instances", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ApplicationList"}}}}, "401": {"description": "Not authenticated"}}
                },
                "post": {
                    "summary": "Add a sandbox profile",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Profile"}}}},
                    "responses": {"200": {"description": "Created profile"}, "400": {"description": "Invalid profile"}, "401": {"description": "Not authenticated"}, "409": {"description": "Profile or sandbox GUID already exists"}}
                }
            },
            "/api/applications/{id}": {
                "get": {
                    "summary": "Get one sandbox profile and instance",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Profile detail", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ApplicationDetail"}}}}, "401": {"description": "Not authenticated"}, "404": {"description": "Profile not found"}}
                },
                "put": {
                    "summary": "Update a sandbox profile",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Profile"}}}},
                    "responses": {"200": {"description": "Updated profile"}, "400": {"description": "Invalid profile"}, "401": {"description": "Not authenticated"}, "404": {"description": "Profile not found"}}
                },
                "delete": {
                    "summary": "Remove a stopped sandbox profile",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Profile removed"}, "401": {"description": "Not authenticated"}, "404": {"description": "Profile not found"}, "409": {"description": "Profile is still running"}}
                }
            },
            "/api/applications/{id}/launch": {
                "post": {
                    "summary": "Launch or switch to a sandbox",
                    "description": "Requires an active interactive Windows session because the sandbox runs on a desktop in that session; the Husk GUI does not need to be open. Omit session_id, send null, or send 0 to use the first active session from GET /api/sessions.",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": false, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/LaunchRequest"}}}},
                    "responses": {"200": {"description": "Launch instance"}, "401": {"description": "Not authenticated"}, "409": {"description": "No active interactive session or profile conflict"}}
                }
            },
            "/api/applications/{id}/terminate": {
                "post": {
                    "summary": "Terminate a running sandbox",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Terminated"}, "401": {"description": "Not authenticated"}, "404": {"description": "No running instance"}}
                }
            },
            "/api/applications/{id}/lock": {
                "post": {
                    "summary": "Lock an isolated sandbox (AppLock)",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Locked"}, "401": {"description": "Not authenticated"}, "409": {"description": "Sandbox cannot be locked"}}
                }
            },
            "/api/applications/{id}/unlock": {
                "post": {
                    "summary": "Unlock a locked isolated sandbox",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Unlocked"}, "401": {"description": "Not authenticated"}, "409": {"description": "Sandbox is not locked"}}
                }
            },
            "/api/applications/{id}/switch": {
                "post": {
                    "summary": "Switch the active desktop to this sandbox",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Switched"}, "401": {"description": "Not authenticated"}, "404": {"description": "No running instance"}}
                }
            },
            "/api/applications/{id}/minimize": {
                "post": {
                    "summary": "Minimize this sandbox to the Husk launcher",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Minimized"}, "401": {"description": "Not authenticated"}}
                }
            },
            "/api/applications/{id}/reset": {
                "post": {
                    "summary": "Reset sandbox data while keeping the profile",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Reset complete"}, "401": {"description": "Not authenticated"}, "409": {"description": "Cleanup required"}}
                }
            },
            "/api/applications/{id}/delete": {
                "post": {
                    "summary": "Delete sandbox data and optionally its dedicated user",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": false, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/DeleteRequest"}}}},
                    "responses": {"200": {"description": "Deleted"}, "401": {"description": "Not authenticated"}}
                }
            },
            "/api/applications/{id}/permitted-paths": {
                "put": {
                    "summary": "Replace permitted host paths",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/PathsRequest"}}}},
                    "responses": {"200": {"description": "Updated profile"}, "400": {"description": "Invalid path"}, "401": {"description": "Not authenticated"}}
                }
            },
            "/api/applications/{id}/network": {
                "put": {
                    "summary": "Replace network policy and endpoints",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/NetworkRequest"}}}},
                    "responses": {"200": {"description": "Updated profile"}, "400": {"description": "Invalid network policy"}, "401": {"description": "Not authenticated"}}
                }
            },
            "/api/applications/{id}/identity": {
                "put": {
                    "summary": "Change identity mode for an isolated profile",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/IdentityRequest"}}}},
                    "responses": {"200": {"description": "Updated profile"}, "400": {"description": "Invalid identity change"}, "401": {"description": "Not authenticated"}}
                }
            },
            "/api/applications/{id}/backup": {
                "post": {
                    "summary": "Create a single-file VFS and identity backup",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": false, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/BackupRequest"}}}},
                    "responses": {"200": {"description": "Backup summary", "content": {"application/json": {"schema": {"type": "object", "properties": {"backup": {"$ref": "#/components/schemas/BackupSummary"}}}}}}, "401": {"description": "Not authenticated"}, "409": {"description": "Stop the sandbox before backup"}}
                }
            },
            "/api/restore": {
                "post": {
                    "summary": "Restore a sandbox from a .huskbackup file",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/RestoreRequest"}}}},
                    "responses": {"200": {"description": "Restored profile; VFS applies on next launch"}, "400": {"description": "Invalid backup"}, "401": {"description": "Not authenticated"}, "409": {"description": "Sandbox is running or GUID conflict"}}
                }
            },
            "/api/applications/{id}/vfs": {
                "get": {
                    "summary": "List a directory in the isolated sandbox virtual filesystem as JSON",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}, {"name": "path", "in": "query", "required": false, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Directory entries", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/VfsList"}}}}, "401": {"description": "Not authenticated"}, "403": {"description": "VFS denied or not an isolated profile"}}
                },
                "delete": {
                    "summary": "Delete a file or directory from the sandbox VFS",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}, {"name": "path", "in": "query", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Deleted"}, "401": {"description": "Not authenticated"}, "403": {"description": "VFS denied"}}
                }
            },
            "/api/applications/{id}/vfs/file": {
                "get": {
                    "summary": "Read a UTF-8 text file from the sandbox VFS",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}, {"name": "path", "in": "query", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Text content", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/VfsContent"}}}}, "401": {"description": "Not authenticated"}, "403": {"description": "VFS denied"}}
                },
                "put": {
                    "summary": "Write a UTF-8 text file to the sandbox VFS",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}, {"name": "path", "in": "query", "required": true, "schema": {"type": "string"}}],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/VfsWriteRequest"}}}},
                    "responses": {"200": {"description": "Saved"}, "401": {"description": "Not authenticated"}, "403": {"description": "VFS denied"}}
                }
            },
            "/api/applications/{id}/vfs/import": {
                "post": {
                    "summary": "Import a host file into the sandbox VFS",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/VfsImportRequest"}}}},
                    "responses": {"200": {"description": "Imported"}, "401": {"description": "Not authenticated"}, "403": {"description": "VFS denied"}}
                }
            },
            "/api/applications/{id}/vfs/browser": {
                "post": {
                    "summary": "Open the sandbox VFS directory in local Explorer++",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "requestBody": {"required": false, "content": {"application/json": {"schema": {"type": "object", "properties": {"path": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "Explorer++ launched"}, "401": {"description": "Not authenticated"}, "409": {"description": "No active interactive session"}}
                }
            },
            "/api/applications/{id}/remote/url": {
                "get": {
                    "summary": "Return the canonical copyable VNC remote URL",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Remote URL", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/RemoteUrl"}}}}, "401": {"description": "Not authenticated"}, "404": {"description": "Profile not found"}}
                }
            },
            "/api/applications/{id}/remote/start": {
                "post": {
                    "summary": "Start a per-container remote display session",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "responses": {"200": {"description": "Remote token, desktop, interval, and URL"}, "401": {"description": "Not authenticated"}, "409": {"description": "Sandbox is not running and unlocked"}}
                }
            },
            "/api/applications/{id}/remote/ws": {
                "get": {
                    "summary": "WebSocket RFB-style desktop stream",
                    "security": [],
                    "description": "Upgrade with ?token=<remote-token> (or Authorization: Bearer <remote-token>). Server sends binary FramebufferUpdate messages using custom encoding HUZ1 with zlib RGB24 tiles; client sends JSON input batches. The stream disconnects after 30 minutes without remote input.",
                    "parameters": [
                        {"$ref": "#/components/parameters/ProfileId"},
                        {"name": "token", "in": "query", "required": true, "schema": {"type": "string"}}
                    ],
                    "responses": {"101": {"description": "Switching Protocols"}, "401": {"description": "Invalid or expired remote token"}}
                }
            },
            "/api/applications/{id}/remote/clipboard": {
                "get": {
                    "summary": "Read the selected container's clipboard text",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "description": "Accepts either a husk session Bearer token or the remote display Bearer token.",
                    "responses": {"200": {"description": "Clipboard text"}, "401": {"description": "Invalid token"}}
                }
            },
            "/api/applications/{id}/remote/end": {
                "post": {
                    "summary": "End the selected container's remote display session",
                    "parameters": [{"$ref": "#/components/parameters/ProfileId"}],
                    "description": "Accepts either a husk session Bearer token or the remote display Bearer token.",
                    "responses": {"200": {"description": "Remote session ended"}, "401": {"description": "Invalid token"}}
                }
            }
        }
    })
}

fn remote_html(profile_id: &str) -> String {
    let id_json = serde_json::to_string(profile_id)
        .unwrap_or_else(|_| "\"\"".into())
        .replace('<', "\\u003c");
    let template = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Husk Remote</title>
<style>
*{box-sizing:border-box}
html,body{margin:0;width:100%;height:100%;overflow:hidden;background:#000;color:#eee;font:14px system-ui,sans-serif}
[hidden]{display:none!important}
#auth{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:#111}
#auth-card{width:min(360px,calc(100vw - 32px));display:flex;flex-direction:column;gap:10px;padding:24px;background:#1f2328;border:1px solid #333;border-radius:8px}
#auth-card h1{margin:0;font-size:20px}
#profile{color:#aaa;font-size:13px;word-break:break-all}
input{background:#2d333b;color:#eee;border:1px solid #555;border-radius:4px;padding:9px}
button{background:#2d333b;color:#eee;border:1px solid #555;border-radius:4px;padding:9px 12px;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
#status{min-height:18px;color:#f99;font-size:13px;white-space:pre-wrap}
#stage{position:fixed;inset:0;background:#000}
#screen{display:block;width:100%;height:100%;object-fit:contain;background:#000;outline:none}
#remote-status{position:fixed;top:10px;left:50%;transform:translateX(-50%);max-width:calc(100vw - 120px);padding:6px 12px;border-radius:4px;background:rgba(0,0,0,.75);color:#eee;font-size:13px;pointer-events:none}
#disconnect{position:fixed;top:8px;right:8px;opacity:.35;padding:6px 10px}
#disconnect:hover{opacity:1}
</style>
</head>
<body>
<div id="auth">
  <form id="auth-card">
    <h1>Husk Remote</h1>
    <div id="profile"></div>
    <input id="username" type="text" placeholder="Windows username" autocomplete="username">
    <input id="password" type="password" placeholder="Windows password" autocomplete="current-password">
    <button id="connect" type="submit">Connect</button>
    <div id="status"></div>
  </form>
</div>
<div id="stage" hidden>
  <canvas id="screen" tabindex="0" width="960" height="540"></canvas>
  <div id="remote-status" hidden></div>
  <button id="disconnect" type="button">Disconnect</button>
</div>
<script>
const profileId = __PROFILE__;
document.getElementById('profile').textContent = 'Application: ' + profileId;
let api = '/api/applications/' + encodeURIComponent(profileId) + '/remote';
const auth = document.getElementById('auth');
const form = document.getElementById('auth-card');
const canvas = document.getElementById('screen');
const ctx = canvas.getContext('2d');
const username = document.getElementById('username');
const password = document.getElementById('password');
const statusEl = document.getElementById('status');
const connectBtn = document.getElementById('connect');
const disconnectBtn = document.getElementById('disconnect');
const remoteStatus = document.getElementById('remote-status');
const stage = document.getElementById('stage');
let ws = null, token = '', sessionToken = '', running = false, connecting = false, flushing = false, pending = [], frames = 0;
let decoding = false, frameQueue = [], imageData = null;
const extended = new Set(['Insert','Delete','Home','End','PageUp','PageDown','ArrowLeft','ArrowRight','ArrowUp','ArrowDown','NumLock','NumpadEnter','NumpadDivide','NumpadMultiply','NumpadSubtract','NumpadAdd','ControlRight','AltRight']);
const vkMap = {Backspace:8,Tab:9,Enter:13,ShiftLeft:16,ShiftRight:16,ControlLeft:17,ControlRight:17,AltLeft:18,AltRight:18,Pause:19,CapsLock:20,Escape:27,Space:32,PageUp:33,PageDown:34,End:35,Home:36,ArrowLeft:37,ArrowUp:38,ArrowRight:39,ArrowDown:40,Insert:45,Delete:46,Digit0:48,Digit1:49,Digit2:50,Digit3:51,Digit4:52,Digit5:53,Digit6:54,Digit7:55,Digit8:56,Digit9:57,KeyA:65,KeyB:66,KeyC:67,KeyD:68,KeyE:69,KeyF:70,KeyG:71,KeyH:72,KeyI:73,KeyJ:74,KeyK:75,KeyL:76,KeyM:77,KeyN:78,KeyO:79,KeyP:80,KeyQ:81,KeyR:82,KeyS:83,KeyT:84,KeyU:85,KeyV:86,KeyW:87,KeyX:88,KeyY:89,KeyZ:90,MetaLeft:91,MetaRight:92,ContextMenu:93,Numpad0:96,Numpad1:97,Numpad2:98,Numpad3:99,Numpad4:100,Numpad5:101,Numpad6:102,Numpad7:103,Numpad8:104,Numpad9:105,NumpadMultiply:106,NumpadAdd:107,NumpadSubtract:109,NumpadDecimal:110,NumpadDivide:111,F1:112,F2:113,F3:114,F4:115,F5:116,F6:117,F7:118,F8:119,F9:120,F10:121,F11:122,F12:123,NumLock:144,ScrollLock:145,Semicolon:186,Equal:187,Comma:188,Minus:189,Period:190,Slash:191,Backquote:192,BracketLeft:219,Backslash:220,BracketRight:221,Quote:222};
function setStatus(text) {
  if (running) {
    remoteStatus.textContent = text;
    remoteStatus.hidden = text.startsWith('Connected');
  } else {
    statusEl.textContent = text;
  }
}
function showStage(visible) {
  auth.hidden = visible;
  stage.hidden = !visible;
}
function setRunning(value) {
  running = value;
  connectBtn.disabled = value;
  username.disabled = value;
  password.disabled = value;
  if (value) {
    showStage(true);
    setStatus('Connected');
    canvas.focus();
  } else {
    showStage(false);
    pending = [];
    remoteStatus.hidden = true;
  }
}
function setConnecting(value) {
  connecting = value;
  connectBtn.disabled = value;
  username.disabled = value;
  password.disabled = value;
}
function queueEvent(event) {
  if (!running || !ws || ws.readyState !== 1) return;
  pending.push(event);
  if (pending.length > 500) pending.splice(0, pending.length - 500);
  if (!flushing) { flushing = true; setTimeout(flushInput, 20); }
}
function flushInput() {
  if (!running || !ws || ws.readyState !== 1) { flushing = false; return; }
  if (pending.length === 0) { flushing = false; return; }
  const batch = pending.splice(0, pending.length);
  try { ws.send(JSON.stringify(batch)); } catch (error) { setStatus('Input error: ' + error); }
  flushing = false;
  if (pending.length) { flushing = true; setTimeout(flushInput, 20); }
}
function contentRect() {
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(1, canvas.width);
  const height = Math.max(1, canvas.height);
  const scale = Math.min(rect.width / width, rect.height / height);
  const contentWidth = width * scale;
  const contentHeight = height * scale;
  return {
    left: rect.left + (rect.width - contentWidth) / 2,
    top: rect.top + (rect.height - contentHeight) / 2,
    width: Math.max(1, contentWidth),
    height: Math.max(1, contentHeight)
  };
}
function norm(event) {
  const rect = contentRect();
  return {
    x: Math.min(1, Math.max(0, (event.clientX - rect.left) / rect.width)),
    y: Math.min(1, Math.max(0, (event.clientY - rect.top) / rect.height))
  };
}
async function drawFrame(buffer) {
  const view = new DataView(buffer);
  if (view.byteLength < 4 || view.getUint8(0) !== 0 || !imageData) return;
  const rects = view.getUint16(2);
  let offset = 4;
  for (let r = 0; r < rects; r++) {
    if (offset + 16 > view.byteLength) break;
    const x = view.getUint16(offset);
    const y = view.getUint16(offset + 2);
    const width = view.getUint16(offset + 4);
    const height = view.getUint16(offset + 6);
    const encoding = view.getUint32(offset + 8);
    const length = view.getUint32(offset + 12);
    offset += 16;
    if (offset + length > view.byteLength) break;
    const compressed = new Uint8Array(buffer, offset, length);
    offset += length;
    if (encoding !== 0x48555A31 || width === 0 || height === 0) continue;
    const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('deflate'));
    const rgb = new Uint8Array(await new Response(stream).arrayBuffer());
    if (rgb.length !== width * height * 3) continue;
    const pixels = imageData.data;
    for (let row = 0; row < height; row++) {
      for (let column = 0; column < width; column++) {
        const si = (row * width + column) * 3;
        const di = ((y + row) * imageData.width + (x + column)) * 4;
        pixels[di] = rgb[si];
        pixels[di + 1] = rgb[si + 1];
        pixels[di + 2] = rgb[si + 2];
        pixels[di + 3] = 255;
      }
    }
  }
  ctx.putImageData(imageData, 0, 0);
  frames++;
  if (frames % 10 === 1) setStatus('Connected · ' + canvas.width + 'x' + canvas.height);
}
async function decodeFrames() {
  if (decoding) return;
  decoding = true;
  try {
    while (frameQueue.length) {
      const buffer = frameQueue.shift();
      try { await drawFrame(buffer); } catch (error) { setStatus('Decode error: ' + error); }
    }
  } finally { decoding = false; }
}
function connectWebSocket() {
  const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const socket = new WebSocket(scheme + '//' + location.host + api + '/ws?token=' + encodeURIComponent(token));
  socket.binaryType = 'arraybuffer';
  ws = socket;
  socket.onopen = () => {
    setConnecting(false);
    setRunning(true);
  };
  socket.onmessage = event => {
    if (typeof event.data === 'string') {
      try {
        const message = JSON.parse(event.data);
        if (message.type === 'init') {
          canvas.width = message.width;
          canvas.height = message.height;
          imageData = ctx.createImageData(message.width, message.height);
          setStatus('Connected · ' + message.width + 'x' + message.height);
          return;
        }
        if (message.type === 'status') {
          setStatus(message.message || 'Connected');
          return;
        }
      } catch (error) {}
      setStatus(event.data);
      return;
    }
    if (event.data instanceof ArrayBuffer) {
      frameQueue.push(event.data);
      decodeFrames();
    }
  };
  socket.onclose = () => {
    if (ws !== socket) return;
    ws = null;
    token = '';
    setConnecting(false);
    if (running) {
      setRunning(false);
      statusEl.textContent = 'Disconnected';
    } else {
      statusEl.textContent = 'Connection failed';
    }
  };
  socket.onerror = () => { setStatus('WebSocket error'); };
}
async function start() {
  if (running || connecting) return;
  const user = username.value.trim();
  const secret = password.value;
  if (!user) { setStatus('Enter the Windows username'); return; }
  if (!secret) { setStatus('Enter the Windows password'); return; }
  setConnecting(true);
  setStatus('Connecting…');
  try {
    const loginResponse = await fetch('/api/auth/login', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({username:user, password:secret})});
    const login = await loginResponse.json();
    if (!loginResponse.ok || !login.ok) throw new Error((login.error && login.error.message) || ('HTTP ' + loginResponse.status));
    sessionToken = login.result.token;
    const response = await fetch(api + '/start', {method:'POST', headers:{'Authorization':'Bearer ' + sessionToken, 'Content-Type':'application/json'}, body:'{}'});
    const data = await response.json();
    if (!response.ok || !data.ok) throw new Error((data.error && data.error.message) || ('HTTP ' + response.status));
    token = data.result.token;
    if (data.result.profile_id) {
      api = '/api/applications/' + encodeURIComponent(data.result.profile_id) + '/remote';
    }
    connectWebSocket();
  } catch (error) {
    setConnecting(false);
    setStatus('Connect failed: ' + error.message);
  }
}
async function stop(sendEnd) {
  const oldToken = token;
  const oldSession = sessionToken;
  const oldSocket = ws;
  ws = null;
  token = '';
  sessionToken = '';
  setConnecting(false);
  if (running) setRunning(false);
  frameQueue = [];
  imageData = null;
  if (oldSocket) { try { oldSocket.close(); } catch (error) {} }
  if (sendEnd && oldToken) {
    try { await fetch(api + '/end', {method:'POST', headers:{'Authorization':'Bearer ' + oldToken}}); } catch (error) {}
  }
  if (oldSession) {
    try { await fetch('/api/auth/logout', {method:'POST', headers:{'Authorization':'Bearer ' + oldSession}}); } catch (error) {}
  }
  statusEl.textContent = 'Disconnected';
}
form.addEventListener('submit', event => { event.preventDefault(); start(); });
disconnectBtn.addEventListener('click', () => stop(true));
window.addEventListener('beforeunload', () => {
  if (ws && token) {
    fetch(api + '/end', {method:'POST', headers:{'Authorization':'Bearer ' + token}, keepalive:true});
  }
  if (sessionToken) {
    fetch('/api/auth/logout', {method:'POST', headers:{'Authorization':'Bearer ' + sessionToken}, keepalive:true});
  }
});
canvas.addEventListener('mousemove', event => { if (!running) return; const p = norm(event); queueEvent({type:'mousemove', x:p.x, y:p.y}); });
canvas.addEventListener('mousedown', event => {
  if (!running) return;
  canvas.focus();
  const p = norm(event);
  queueEvent({type:'mousemove', x:p.x, y:p.y});
  queueEvent({type:'mousedown', button:['left','middle','right'][event.button] || 'left'});
  event.preventDefault();
});
window.addEventListener('mouseup', event => {
  if (!running) return;
  queueEvent({type:'mouseup', button:['left','middle','right'][event.button] || 'left'});
});
canvas.addEventListener('wheel', event => {
  if (!running) return;
  event.preventDefault();
  queueEvent({type:'wheel', delta: -event.deltaY});
}, {passive:false});
canvas.addEventListener('contextmenu', event => event.preventDefault());
canvas.addEventListener('keydown', event => {
  if (!running) return;
  const printable = event.key.length === 1 && !event.ctrlKey && !event.altKey && !event.metaKey;
  if (printable) { event.preventDefault(); queueEvent({type:'text', text:event.key}); return; }
  const vk = vkMap[event.code];
  if (vk) { event.preventDefault(); queueEvent({type:'key', vk, down:true, extended:extended.has(event.code)}); }
});
canvas.addEventListener('keyup', event => {
  if (!running) return;
  if (event.key.length === 1 && !event.ctrlKey && !event.altKey && !event.metaKey) return;
  const vk = vkMap[event.code];
  if (vk) { event.preventDefault(); queueEvent({type:'key', vk, down:false, extended:extended.has(event.code)}); }
});
</script>
</body>
</html>"#;
    template.replace("__PROFILE__", &id_json)
}

fn handle_remote_route(
    core: &Arc<Mutex<ServiceCore>>,
    request: &HttpRequest,
    profile_id: &str,
    operation: &str,
) -> HttpResponse {
    if request.method == "GET" && operation == "url" {
        return call_rpc(
            core,
            request,
            "remote_url",
            json!({"profile_id": profile_id}),
            None,
        );
    }
    if request.method == "POST" && operation == "start" {
        return call_rpc(
            core,
            request,
            "remote_start",
            json!({"profile_id": profile_id}),
            None,
        );
    }
    if operation == "ws" {
        return error_response(
            400,
            "invalid",
            "remote WebSocket upgrades must use the GET /remote/ws endpoint",
        );
    }
    let is_clipboard = operation == "clipboard" && request.method == "GET";
    let is_end = operation == "end" && request.method == "POST";
    if is_clipboard || is_end {
        let Some(token) = bearer_token(request) else {
            return error_response(
                401,
                "auth_required",
                "Provide a session token or remote display token as a Bearer token.",
            );
        };
        let Ok(mut guard) = core.lock() else {
            return error_response(500, "internal", "service lock poisoned");
        };
        let remote_token = if guard.validate_api_session(token, now_ms()).is_ok() {
            let resolved = match guard.resolve_remote_profile_id(profile_id) {
                Ok(id) => id,
                Err(error) => {
                    return error_response(
                        status_for_error(error.code),
                        "remote_error",
                        &error.message,
                    );
                }
            };
            match guard
                .remote_sessions
                .iter()
                .find(|(_, session)| session.profile_id == resolved)
                .map(|(token, _)| token.clone())
            {
                Some(token) => token,
                None => {
                    return error_response(
                        409,
                        "conflict",
                        "no active remote session exists for this container",
                    );
                }
            }
        } else {
            token.to_string()
        };
        if is_clipboard {
            return match guard.remote_clipboard_request(profile_id, &remote_token) {
                Ok(text) => json_response(200, &json!({"ok": true, "text": text})),
                Err(error) => {
                    error_response(status_for_error(error.code), "remote_error", &error.message)
                }
            };
        }
        return match guard.remote_end_request(profile_id, &remote_token) {
            Ok(()) => json_response(200, &json!({"ok": true})),
            Err(error) => {
                error_response(status_for_error(error.code), "remote_error", &error.message)
            }
        };
    }
    error_response(
        405,
        "method_not_allowed",
        "unsupported remote endpoint method",
    )
}

fn remote_ws_profile_id(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/api/applications/")?;
    let id = rest.strip_suffix("/remote/ws")?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    Some(percent_decode(id))
}

fn websocket_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

fn write_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = [0u8; 10];
    header[0] = 0x80 | opcode;
    let length = payload.len();
    let header_length = if length < 126 {
        header[1] = length as u8;
        2
    } else if length <= u16::MAX as usize {
        header[1] = 126;
        header[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        4
    } else {
        header[1] = 127;
        header[2..10].copy_from_slice(&(length as u64).to_be_bytes());
        10
    };
    stream.write_all(&header[..header_length])?;
    stream.write_all(payload)?;
    stream.flush()
}

fn write_ws_shared(writer: &Arc<Mutex<TcpStream>>, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut stream = writer
        .lock()
        .map_err(|_| io::Error::other("websocket writer lock poisoned"))?;
    write_ws_frame(&mut stream, opcode, payload)
}

fn read_exact_ws(stream: &mut TcpStream, buffer: &mut [u8]) -> io::Result<()> {
    stream.read_exact(buffer)
}

fn read_ws_frame(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut accumulated = Vec::new();
    let mut message_opcode = 0u8;
    loop {
        let mut header = [0u8; 2];
        read_exact_ws(stream, &mut header)?;
        let fin = header[0] & 0x80 != 0;
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let mut length = (header[1] & 0x7f) as usize;
        if length == 126 {
            let mut bytes = [0u8; 2];
            read_exact_ws(stream, &mut bytes)?;
            length = u16::from_be_bytes(bytes) as usize;
        } else if length == 127 {
            let mut bytes = [0u8; 8];
            read_exact_ws(stream, &mut bytes)?;
            let large = u64::from_be_bytes(bytes);
            if large > 4 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket frame too large",
                ));
            }
            length = large as usize;
        }
        let mut mask = [0u8; 4];
        if masked {
            read_exact_ws(stream, &mut mask)?;
        }
        let mut payload = vec![0u8; length];
        if length > 0 {
            read_exact_ws(stream, &mut payload)?;
        }
        if masked {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        if opcode >= 8 {
            return Ok((opcode, payload));
        }
        if opcode == 0 {
            accumulated.extend_from_slice(&payload);
        } else {
            message_opcode = opcode;
            accumulated = payload;
        }
        if fin {
            return Ok((message_opcode, accumulated));
        }
    }
}

fn handle_remote_websocket(
    mut stream: TcpStream,
    request: &HttpRequest,
    core: &Arc<Mutex<ServiceCore>>,
    profile_id: &str,
) {
    if request.method != "GET" {
        let _ = write_response(
            &mut stream,
            &error_response(405, "method_not_allowed", "websocket requires GET"),
        );
        return;
    }
    let token =
        query_param(&request.query, "token").or_else(|| bearer_token(request).map(str::to_string));
    let Some(token) = token else {
        let _ = write_response(
            &mut stream,
            &error_response(401, "auth_required", "remote display token is required"),
        );
        return;
    };
    {
        let Ok(mut guard) = core.lock() else {
            let _ = write_response(
                &mut stream,
                &error_response(500, "internal", "service lock poisoned"),
            );
            return;
        };
        if let Err(error) = guard.remote_validate_request(profile_id, &token) {
            let _ = write_response(
                &mut stream,
                &error_response(status_for_error(error.code), "remote_error", &error.message),
            );
            return;
        }
    }
    let Some(upgrade) = header(request, "upgrade") else {
        let _ = write_response(
            &mut stream,
            &error_response(400, "invalid", "missing websocket upgrade header"),
        );
        return;
    };
    if !upgrade.eq_ignore_ascii_case("websocket") {
        let _ = write_response(
            &mut stream,
            &error_response(400, "invalid", "invalid websocket upgrade header"),
        );
        return;
    }
    let Some(key) = header(request, "sec-websocket-key") else {
        let _ = write_response(
            &mut stream,
            &error_response(400, "invalid", "missing Sec-WebSocket-Key"),
        );
        return;
    };
    let accept = websocket_accept_key(key.trim());
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(handshake.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(writer_stream));
    let stop = Arc::new(AtomicBool::new(false));
    let reader_core = Arc::clone(core);
    let reader_writer = Arc::clone(&writer);
    let reader_stop = Arc::clone(&stop);
    let reader_profile = profile_id.to_string();
    let reader_token = token.clone();
    let reader = std::thread::spawn(move || {
        while let Ok((opcode, payload)) = read_ws_frame(&mut stream) {
            match opcode {
                0x1 => {
                    let Ok(event) = serde_json::from_slice::<Value>(&payload) else {
                        continue;
                    };
                    let result = {
                        let Ok(mut guard) = reader_core.lock() else {
                            break;
                        };
                        guard.remote_input_request(&reader_profile, &reader_token, event)
                    };
                    if let Err(error) = result
                        && matches!(error.code, ErrorCode::AuthRequired | ErrorCode::Conflict)
                    {
                        break;
                    }
                }
                0x8 => break,
                0x9 => {
                    let _ = write_ws_shared(&reader_writer, 0xA, &payload);
                }
                _ => {}
            }
        }
        reader_stop.store(true, Ordering::Relaxed);
    });
    let mut initialized = false;
    let mut last_width = 0u32;
    let mut last_height = 0u32;
    let mut paused = false;
    let send_status = |message: &str| {
        let payload = json!({"type": "status", "message": message}).to_string();
        let _ = write_ws_shared(&writer, 0x1, payload.as_bytes());
    };
    while !stop.load(Ordering::Relaxed) {
        let frame = {
            let Ok(mut guard) = core.lock() else {
                break;
            };
            guard.remote_frame_request(profile_id, &token)
        };
        match frame {
            Ok(frame) if frame.changed => {
                if paused {
                    send_status("Connected");
                    paused = false;
                }
                if !initialized || frame.width != last_width || frame.height != last_height {
                    let init = json!({
                        "type": "init",
                        "width": frame.width,
                        "height": frame.height,
                    });
                    if write_ws_shared(&writer, 0x1, init.to_string().as_bytes()).is_err() {
                        break;
                    }
                    initialized = true;
                    last_width = frame.width;
                    last_height = frame.height;
                }
                if write_ws_shared(&writer, 0x2, &frame.data).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            Ok(_) => {
                if paused {
                    send_status("Connected");
                    paused = false;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            Err(error)
                if error.code == ErrorCode::Internal
                    && error.message.contains("not the active desktop") =>
            {
                if !paused {
                    send_status(
                        "Sandbox is minimized or another desktop is active; restore the sandbox to resume remote view.",
                    );
                    paused = true;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(_) => break,
        }
    }
    stop.store(true, Ordering::Relaxed);
    if let Ok(socket) = writer.lock() {
        let _ = socket.shutdown(Shutdown::Both);
    }
    let _ = reader.join();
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
<div style="font-family:sans-serif;padding:0 16px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
  <span>Login with a listed Windows local Administrator:</span>
  <input id="login-user" placeholder="Windows username">
  <input id="login-pass" type="password" placeholder="Windows password">
  <button id="login-btn" type="button">Login</button>
  <span id="login-status"></span>
</div>
<p style="font-family:sans-serif;padding:0 16px">Offline: the OpenAPI document is available at <a href="{OPENAPI_PATH}">{OPENAPI_PATH}</a>. Swagger UI assets load from unpkg when online. Login requires <code>allowed_windows_users</code> to be nonblank. Tokens expire after 5 minutes idle or 6 hours maximum.</p>
<div id="swagger-ui"></div>
<script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>
window.addEventListener('load', function () {{
  window.ui = SwaggerUIBundle({{ url: '{OPENAPI_PATH}', dom_id: '#swagger-ui', persistAuthorization: true }});
  document.getElementById('login-btn').addEventListener('click', async function () {{
    const status = document.getElementById('login-status');
    status.textContent = 'Logging in...';
    try {{
      const response = await fetch('/api/auth/login', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{
          username: document.getElementById('login-user').value.trim(),
          password: document.getElementById('login-pass').value
        }})
      }});
      const data = await response.json();
      if (!response.ok || !data.ok) throw new Error((data.error && data.error.message) || ('HTTP ' + response.status));
      window.ui.preauthorizeApiKey('sessionAuth', data.result.token);
      status.textContent = 'Logged in';
    }} catch (error) {{
      status.textContent = error.message;
    }}
  }});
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

fn openapi_server_url(request: &HttpRequest, bind_addr: &str) -> String {
    let scheme = header(request, "x-forwarded-proto")
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| value.eq_ignore_ascii_case("http") || value.eq_ignore_ascii_case("https"))
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "http".to_string());
    let host = header(request, "host")
        .map(str::trim)
        .filter(|value| {
            !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        })
        .map(str::to_string)
        .unwrap_or_else(|| normalize_bind_host(bind_addr));
    if host.starts_with("0.0.0.0") || host.starts_with("[::]") {
        return "/".to_string();
    }
    format!("{scheme}://{host}")
}

fn normalize_bind_host(bind_addr: &str) -> String {
    if let Ok(address) = bind_addr.parse::<std::net::SocketAddr>()
        && address.ip().is_unspecified()
    {
        let loopback = if address.is_ipv6() {
            "[::1]"
        } else {
            "127.0.0.1"
        };
        return format!("{loopback}:{}", address.port());
    }
    bind_addr.to_string()
}

fn account_name(account: &str, domain: &str) -> String {
    if domain.is_empty() || domain == "." {
        account.to_string()
    } else {
        format!("{domain}\\{account}")
    }
}

fn session_payload(token: Option<&str>, info: &ApiSessionInfo) -> Value {
    let mut value = json!({
        "account": info.account,
        "domain": info.domain,
        "username": account_name(&info.account, &info.domain),
        "idle_timeout_seconds": crate::service::API_SESSION_IDLE_MS / 1000,
        "max_lifetime_seconds": crate::service::API_SESSION_MAX_MS / 1000,
        "expires_at_ms": info.expires_at,
        "last_used_at_ms": info.last_used_at,
    });
    if let Some(token) = token {
        value["token"] = json!(token);
    }
    value
}

fn lock_authorized<'a>(
    core: &'a Arc<Mutex<ServiceCore>>,
    request: &HttpRequest,
) -> Result<
    (
        std::sync::MutexGuard<'a, ServiceCore>,
        String,
        ApiSessionInfo,
    ),
    HttpResponse,
> {
    let Some(token) = bearer_token(request) else {
        return Err(error_response(
            401,
            "auth_required",
            "Provide a session token as Bearer; login with POST /api/auth/login first.",
        ));
    };
    let Ok(mut guard) = core.lock() else {
        return Err(error_response(500, "internal", "service lock poisoned"));
    };
    match guard.validate_api_session(token, now_ms()) {
        Ok(info) => Ok((guard, token.to_string(), info)),
        Err(error) => Err(error_response(401, "session_expired", &error.message)),
    }
}

fn api_login(core: &Arc<Mutex<ServiceCore>>, request: &HttpRequest) -> HttpResponse {
    let body = match parse_json_body(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Some(username) = body
        .get("username")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return error_response(400, "invalid", "username is required");
    };
    let Some(password) = body.get("password").and_then(Value::as_str) else {
        return error_response(400, "invalid", "password is required");
    };
    let Ok(mut guard) = core.lock() else {
        return error_response(500, "internal", "service lock poisoned");
    };
    if guard.config.allowed_windows_users.is_empty() {
        return error_response(
            403,
            "not_configured",
            "No Windows users are configured for API access. Add at least one local Administrator account in Sandbox -> Allowed Windows users first.",
        );
    }
    let now = now_ms();
    if let Err(remaining) = guard.limiter.check(AuthPurpose::Management, now) {
        return json_response(
            429,
            &json!({"ok": false, "error": {"code": "rate_limited", "message": format!("Too many attempts. Try again in {remaining} seconds."), "retry_after_seconds": remaining}}),
        );
    }
    match guard.verify_api_credentials(username, password) {
        Ok(user) => {
            guard.limiter.record_success(AuthPurpose::Management);
            let (token, info) = match guard.create_api_session(&user, now) {
                Ok(session) => session,
                Err(error) => {
                    return error_response(
                        status_for_error(error.code),
                        "internal",
                        &error.message,
                    );
                }
            };
            let _ = guard.record_audit(
                crate::audit::AuditEvent::new(
                    crate::audit::AuditEventKind::AuthSuccess,
                    account_name(&user.account, &user.domain),
                    "ok",
                )
                .detail("HTTP API session login"),
            );
            json_response(
                200,
                &json!({"ok": true, "result": session_payload(Some(&token), &info)}),
            )
        }
        Err(auth::AuthError::InvalidCredentials | auth::AuthError::NotAuthorized) => {
            let cooldown = guard.limiter.record_failure(AuthPurpose::Management, now);
            let _ = guard.record_audit(
                crate::audit::AuditEvent::new(
                    crate::audit::AuditEventKind::AuthFailure,
                    guard.owner_sid.clone(),
                    "failed",
                )
                .detail("HTTP API session login failed"),
            );
            match cooldown {
                Err(remaining) => json_response(
                    429,
                    &json!({"ok": false, "error": {"code": "rate_limited", "message": format!("Too many attempts. Try again in {remaining} seconds."), "retry_after_seconds": remaining}}),
                ),
                Ok(()) => error_response(
                    401,
                    "auth_failed",
                    "Windows administrator credentials are incorrect or not authorized. Use an enabled local Administrator listed in Allowed Windows users with a Windows password; Windows Hello PIN and passwordless Microsoft account passwords cannot be verified remotely.",
                ),
            }
        }
        Err(error) => {
            let _ = guard.record_audit(
                crate::audit::AuditEvent::new(
                    crate::audit::AuditEventKind::AuthFailure,
                    guard.owner_sid.clone(),
                    "failed",
                )
                .detail(format!("HTTP API Windows credential error: {error}")),
            );
            error_response(500, "internal", "Windows credential validation failed")
        }
    }
}

fn api_logout(core: &Arc<Mutex<ServiceCore>>, request: &HttpRequest) -> HttpResponse {
    let (mut guard, token, info) = match lock_authorized(core, request) {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    guard.revoke_api_session(&token);
    let _ = guard.record_audit(
        crate::audit::AuditEvent::new(
            crate::audit::AuditEventKind::AuthSuccess,
            account_name(&info.account, &info.domain),
            "ok",
        )
        .detail("HTTP API session logout"),
    );
    json_response(200, &json!({"ok": true, "result": {"logged_out": true}}))
}

fn api_session(core: &Arc<Mutex<ServiceCore>>, request: &HttpRequest) -> HttpResponse {
    let (_guard, _token, info) = match lock_authorized(core, request) {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    json_response(
        200,
        &json!({"ok": true, "result": session_payload(None, &info)}),
    )
}

fn requested_session_id(session_id: Option<u32>, params: &Value) -> Option<u32> {
    session_id
        .or_else(|| {
            params
                .get("session_id")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
        })
        .filter(|value| *value != 0)
}

fn call_rpc(
    core: &Arc<Mutex<ServiceCore>>,
    request: &HttpRequest,
    method: &str,
    mut params: Value,
    session_id: Option<u32>,
) -> HttpResponse {
    let (mut guard, _token, api_session) = match lock_authorized(core, request) {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    let connection_id = NEXT_API_ID.fetch_add(1, Ordering::Relaxed);
    let active_sessions = crate::session::active_session_ids();
    let session = if let Some(requested) = requested_session_id(session_id, &params) {
        if method == "launch" && !active_sessions.contains(&requested) {
            return error_response(
                409,
                "session_unavailable",
                &format!(
                    "Requested session {requested} is not an active interactive session. Use /api/sessions or omit session_id."
                ),
            );
        }
        requested
    } else {
        active_sessions.first().copied().unwrap_or(0)
    };
    if method == "launch" {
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
            account: api_session.account,
            domain: api_session.domain,
            is_admin: true,
            is_elevated: false,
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
        let bind_addr = core
            .lock()
            .ok()
            .map(|guard| guard.config.api_bind.clone())
            .unwrap_or_else(|| API_BIND_ADDR.to_string());
        return json_response(200, &openapi_spec(&openapi_server_url(request, &bind_addr)));
    }
    if request.method == "GET" && request.path == DOCS_PATH {
        return HttpResponse {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: swagger_html().into_bytes(),
        };
    }
    if request.method == "GET"
        && let Some(profile_id) = request.path.strip_prefix("/remote/")
        && !profile_id.is_empty()
    {
        let profile_id = percent_decode(profile_id);
        return HttpResponse {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: remote_html(&profile_id).into_bytes(),
        };
    }
    if !request.path.starts_with("/api/") {
        return error_response(404, "not_found", "endpoint not found");
    }
    if request.method == "POST" && request.path == "/api/auth/login" {
        return api_login(core, request);
    }
    if request.method == "POST" && request.path == "/api/auth/logout" {
        return api_logout(core, request);
    }
    if request.method == "GET" && request.path == "/api/auth/session" {
        return api_session(core, request);
    }
    if request.method == "GET" && request.path == "/api/sessions" {
        return call_rpc(core, request, "sessions", json!({}), None);
    }
    if request.method == "GET" && request.path == "/api/settings" {
        return call_rpc(core, request, "get_settings", json!({}), None);
    }
    if request.path == "/api/settings/api-bind" {
        if request.method != "PUT" {
            return error_response(405, "method_not_allowed", "use PUT");
        }
        let body = match parse_json_body(&request.body) {
            Ok(body) => body,
            Err(response) => return response,
        };
        return call_rpc(core, request, "set_api_bind", body, None);
    }
    if request.path == "/api/settings/allowed-users" {
        return match request.method.as_str() {
            "GET" => call_rpc(core, request, "get_allowed_users", json!({}), None),
            "PUT" => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                call_rpc(core, request, "set_allowed_users", body, None)
            }
            _ => error_response(405, "method_not_allowed", "use GET or PUT"),
        };
    }
    if request.method == "POST" && request.path == "/api/restore" {
        let body = match parse_json_body(&request.body) {
            Ok(body) => body,
            Err(response) => return response,
        };
        return call_rpc(core, request, "restore_sandbox", body, None);
    }
    if request.path == "/api/applications" {
        return match request.method.as_str() {
            "GET" => call_rpc(core, request, "list", json!({}), None),
            "POST" => {
                let mut body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let Some(object) = body.as_object_mut() else {
                    return error_response(400, "invalid", "profile body must be a JSON object");
                };
                object.entry("id").or_insert_with(|| json!(""));
                call_rpc(core, request, "add_profile", body, None)
            }
            _ => error_response(405, "method_not_allowed", "use GET or POST"),
        };
    }
    if let Some(rest) = request.path.strip_prefix("/api/applications/") {
        let mut parts = rest.split('/');
        let raw_id = parts.next().unwrap_or("");
        if raw_id.is_empty() {
            return error_response(404, "not_found", "endpoint not found");
        }
        let id = percent_decode(raw_id);
        let segments: Vec<&str> = parts.collect();
        if segments.is_empty() {
            return match request.method.as_str() {
                "GET" => call_rpc(
                    core,
                    request,
                    "get_profile",
                    json!({"profile_id": id}),
                    None,
                ),
                "PUT" => {
                    let mut body = match parse_json_body(&request.body) {
                        Ok(body) => body,
                        Err(response) => return response,
                    };
                    let Some(object) = body.as_object_mut() else {
                        return error_response(
                            400,
                            "invalid",
                            "profile body must be a JSON object",
                        );
                    };
                    object.insert("id".into(), json!(id));
                    call_rpc(
                        core,
                        request,
                        "update_profile",
                        json!({"profile": body}),
                        None,
                    )
                }
                "DELETE" => call_rpc(
                    core,
                    request,
                    "remove_profile",
                    json!({"profile_id": id}),
                    None,
                ),
                _ => error_response(405, "method_not_allowed", "use GET, PUT, or DELETE"),
            };
        }
        match (request.method.as_str(), segments.as_slice()) {
            ("POST", ["launch"]) => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let session = body
                    .get("session_id")
                    .and_then(Value::as_u64)
                    .and_then(|value| u32::try_from(value).ok())
                    .filter(|value| *value != 0);
                call_rpc(core, request, "launch", json!({"profile_id": id}), session)
            }
            ("POST", ["terminate"]) => {
                call_rpc(core, request, "terminate", json!({"profile_id": id}), None)
            }
            ("POST", ["lock"]) => call_rpc(core, request, "lock", json!({"profile_id": id}), None),
            ("POST", ["unlock"]) => {
                call_rpc(core, request, "unlock", json!({"profile_id": id}), None)
            }
            ("POST", ["switch"]) => {
                call_rpc(core, request, "switch", json!({"profile_id": id}), None)
            }
            ("POST", ["minimize"]) => {
                call_rpc(core, request, "minimize", json!({"profile_id": id}), None)
            }
            ("POST", ["reset"]) => call_rpc(
                core,
                request,
                "reset_sandbox",
                json!({"profile_id": id}),
                None,
            ),
            ("POST", ["delete"]) => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let mut params = json!({"profile_id": id});
                if let Some(delete_user) = body.get("delete_user") {
                    params["delete_user"] = delete_user.clone();
                }
                call_rpc(core, request, "delete_sandbox", params, None)
            }
            ("PUT", ["permitted-paths"]) => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let Some(paths) = body.get("paths").filter(|value| value.is_array()) else {
                    return error_response(400, "invalid", "paths array is required");
                };
                call_rpc(
                    core,
                    request,
                    "set_permitted_paths",
                    json!({"profile_id": id, "paths": paths}),
                    None,
                )
            }
            ("PUT", ["network"]) => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let Some(object) = body.as_object() else {
                    return error_response(400, "invalid", "network body must be a JSON object");
                };
                let mut params = json!({"profile_id": id});
                for key in ["policy", "endpoints"] {
                    if let Some(value) = object.get(key) {
                        params[key] = value.clone();
                    }
                }
                call_rpc(core, request, "set_network", params, None)
            }
            ("PUT", ["identity"]) => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let Some(mode) = body.get("identity_mode") else {
                    return error_response(400, "invalid", "identity_mode is required");
                };
                call_rpc(
                    core,
                    request,
                    "change_identity",
                    json!({"profile_id": id, "identity_mode": mode}),
                    None,
                )
            }
            ("POST", ["backup"]) => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let mut params = json!({"profile_id": id});
                if let Some(destination) = body.get("destination_path") {
                    params["destination_path"] = destination.clone();
                }
                call_rpc(core, request, "backup_sandbox", params, None)
            }
            ("GET", ["vfs"]) => {
                let path = query_param(&request.query, "path").unwrap_or_default();
                call_rpc(
                    core,
                    request,
                    "vfs_list",
                    json!({"profile_id": id, "path": path}),
                    None,
                )
            }
            ("DELETE", ["vfs"]) => {
                let Some(path) =
                    query_param(&request.query, "path").filter(|path| !path.is_empty())
                else {
                    return error_response(400, "invalid", "path query parameter is required");
                };
                call_rpc(
                    core,
                    request,
                    "vfs_delete",
                    json!({"profile_id": id, "path": path}),
                    None,
                )
            }
            ("GET", ["vfs", "file"]) => {
                let Some(path) =
                    query_param(&request.query, "path").filter(|path| !path.is_empty())
                else {
                    return error_response(400, "invalid", "path query parameter is required");
                };
                call_rpc(
                    core,
                    request,
                    "vfs_read",
                    json!({"profile_id": id, "path": path}),
                    None,
                )
            }
            ("PUT", ["vfs", "file"]) => {
                let Some(path) =
                    query_param(&request.query, "path").filter(|path| !path.is_empty())
                else {
                    return error_response(400, "invalid", "path query parameter is required");
                };
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let Some(content) = body.get("content") else {
                    return error_response(400, "invalid", "content is required");
                };
                call_rpc(
                    core,
                    request,
                    "vfs_write",
                    json!({"profile_id": id, "path": path, "content": content}),
                    None,
                )
            }
            ("POST", ["vfs", "import"]) => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let (Some(path), Some(source_path)) = (
                    body.get("path").and_then(Value::as_str),
                    body.get("source_path").and_then(Value::as_str),
                ) else {
                    return error_response(400, "invalid", "path and source_path are required");
                };
                call_rpc(
                    core,
                    request,
                    "vfs_import",
                    json!({"profile_id": id, "path": path, "source_path": source_path}),
                    None,
                )
            }
            ("POST", ["vfs", "browser"]) => {
                let body = match parse_json_body(&request.body) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let mut params = json!({"profile_id": id});
                if let Some(path) = body.get("path") {
                    params["path"] = path.clone();
                }
                call_rpc(core, request, "open_vfs_browser", params, None)
            }
            ("GET", ["remote", operation]) | ("POST", ["remote", operation]) => {
                handle_remote_route(core, request, &id, operation)
            }
            _ => error_response(405, "method_not_allowed", "unsupported endpoint method"),
        }
    } else {
        error_response(404, "not_found", "endpoint not found")
    }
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
    if request.method == "GET"
        && let Some(profile_id) = remote_ws_profile_id(&request.path)
    {
        handle_remote_websocket(stream, &request, &core, &profile_id);
        return;
    }
    let response = handle_http(&core, &request);
    let _ = write_response(&mut stream, &response);
}

pub fn start_api_server(core: Arc<Mutex<ServiceCore>>) {
    let mut bind_addr = core
        .lock()
        .ok()
        .map(|guard| guard.config.api_bind.clone())
        .unwrap_or_else(|| API_BIND_ADDR.to_string());
    std::thread::spawn(move || {
        loop {
            let listener = match TcpListener::bind(&bind_addr) {
                Ok(listener) => listener,
                Err(error) => {
                    eprintln!("husk api: cannot bind {bind_addr}: {error}");
                    std::thread::sleep(Duration::from_secs(1));
                    if let Some(next) = take_pending_api_rebind() {
                        bind_addr = next;
                    }
                    continue;
                }
            };
            if listener.set_nonblocking(true).is_err() {
                eprintln!("husk api: cannot poll listener on {bind_addr}");
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let core = Arc::clone(&core);
                        std::thread::spawn(move || serve_connection(stream, core));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if let Some(next) = take_pending_api_rebind()
                            && next != bind_addr
                        {
                            bind_addr = next;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(error) => {
                        eprintln!("husk api: accept failed: {error}");
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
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
        let mut core = ServiceCore::new("S-1-5-21-1".into(), store).unwrap();
        core.config.allowed_windows_users = vec!["Admin".into()];
        core.use_test_credentials(&[
            ("Admin", "correct horse battery", true),
            ("Guest", "guest password", false),
        ]);
        (temp, Arc::new(Mutex::new(core)))
    }

    fn login(core: &Arc<Mutex<ServiceCore>>, username: &str, password: &str) -> HttpResponse {
        handle_http(
            core,
            &request(
                "POST",
                "/api/auth/login",
                &[("Content-Type", "application/json")],
                &format!(
                    "{{\"username\":{},\"password\":{}}}",
                    serde_json::to_string(username).unwrap(),
                    serde_json::to_string(password).unwrap()
                ),
            ),
        )
    }

    fn session_token(core: &Arc<Mutex<ServiceCore>>) -> String {
        let response = login(core, "Admin", "correct horse battery");
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        body["result"]["token"].as_str().unwrap().to_string()
    }

    fn bearer(token: &str) -> String {
        format!("Bearer {token}")
    }

    fn request(method: &str, target: &str, headers: &[(&str, &str)], body: &str) -> HttpRequest {
        let (path, query) = target
            .split_once('?')
            .map(|(path, query)| (path.to_string(), query.to_string()))
            .unwrap_or_else(|| (target.to_string(), String::new()));
        HttpRequest {
            method: method.into(),
            path,
            query,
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
        assert!(spec["components"]["securitySchemes"]["sessionAuth"].is_object());
        assert!(spec["components"]["parameters"]["ProfileId"].is_object());
        for path in [
            "/api/auth/login",
            "/api/auth/logout",
            "/api/auth/session",
            "/api/applications",
            "/api/applications/{id}",
            "/api/applications/{id}/launch",
            "/api/applications/{id}/terminate",
            "/api/applications/{id}/lock",
            "/api/applications/{id}/unlock",
            "/api/applications/{id}/switch",
            "/api/applications/{id}/minimize",
            "/api/applications/{id}/reset",
            "/api/applications/{id}/delete",
            "/api/applications/{id}/permitted-paths",
            "/api/applications/{id}/network",
            "/api/applications/{id}/identity",
            "/api/applications/{id}/backup",
            "/api/restore",
            "/api/applications/{id}/vfs",
            "/api/applications/{id}/vfs/file",
            "/api/applications/{id}/vfs/import",
            "/api/applications/{id}/vfs/browser",
            "/api/applications/{id}/remote/url",
            "/api/applications/{id}/remote/start",
            "/api/applications/{id}/remote/ws",
            "/api/applications/{id}/remote/clipboard",
            "/api/applications/{id}/remote/end",
            "/api/settings",
            "/api/settings/api-bind",
            "/api/settings/allowed-users",
            "/api/sessions",
        ] {
            assert!(
                spec["paths"][path].is_object(),
                "missing OpenAPI path {path}"
            );
        }
        assert!(spec["components"]["schemas"]["Profile"].is_object());
        let docs = handle_http(&core, &request("GET", DOCS_PATH, &[], ""));
        assert_eq!(docs.status, 200);
        let docs = String::from_utf8(docs.body).unwrap();
        assert!(docs.contains("SwaggerUIBundle"));
        assert!(docs.contains("/api/auth/login"));

        {
            let mut guard = core.lock().unwrap();
            guard.config.api_bind = "0.0.0.0:8765".into();
        }
        let spec_with_host = handle_http(
            &core,
            &request("GET", OPENAPI_PATH, &[("Host", "192.168.1.50:8765")], ""),
        );
        let spec_with_host: Value = serde_json::from_slice(&spec_with_host.body).unwrap();
        assert_eq!(
            spec_with_host["servers"][0]["url"],
            "http://192.168.1.50:8765"
        );
        let spec_without_host = handle_http(&core, &request("GET", OPENAPI_PATH, &[], ""));
        let spec_without_host: Value = serde_json::from_slice(&spec_without_host.body).unwrap();
        assert_eq!(
            spec_without_host["servers"][0]["url"],
            "http://127.0.0.1:8765"
        );
        let wildcard_host = handle_http(
            &core,
            &request("GET", OPENAPI_PATH, &[("Host", "0.0.0.0:8765")], ""),
        );
        let wildcard_host: Value = serde_json::from_slice(&wildcard_host.body).unwrap();
        assert_eq!(wildcard_host["servers"][0]["url"], "/");
    }

    #[test]
    fn remote_page_is_public_but_remote_data_requires_a_token() {
        let (_temp, core) = core("remote-auth");
        let page = handle_http(&core, &request("GET", "/remote/example", &[], ""));
        assert_eq!(page.status, 200);
        let html = String::from_utf8(page.body).unwrap();
        assert!(html.contains("Husk Remote"));
        assert!(html.contains("\"example\""));
        assert!(html.contains("id=\"username\""));
        assert!(html.contains("id=\"password\""));
        assert!(html.contains("/api/auth/login"));
        assert!(!html.contains("#token="));
        for (method, path) in [
            ("GET", "/api/applications/example/remote/url"),
            ("GET", "/api/applications/example/remote/clipboard"),
            ("POST", "/api/applications/example/remote/end"),
            ("POST", "/api/applications/example/remote/start"),
        ] {
            let response = handle_http(&core, &request(method, path, &[], "{}"));
            assert_eq!(response.status, 401, "{method} {path}");
        }
        assert_eq!(
            remote_ws_profile_id("/api/applications/example/remote/ws").as_deref(),
            Some("example")
        );
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn api_requires_allowed_list_and_session_token() {
        let (_temp, core) = core("auth");
        {
            let mut guard = core.lock().unwrap();
            guard.config.allowed_windows_users.clear();
        }
        let not_configured = login(&core, "Admin", "correct horse battery");
        assert_eq!(not_configured.status, 403);
        let body: Value = serde_json::from_slice(&not_configured.body).unwrap();
        assert_eq!(body["error"]["code"], "not_configured");

        {
            let mut guard = core.lock().unwrap();
            guard.config.allowed_windows_users = vec!["Admin".into()];
        }
        assert_eq!(
            handle_http(&core, &request("GET", "/api/applications", &[], "")).status,
            401
        );
        use base64::Engine as _;
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("Admin:correct horse battery")
        );
        assert_eq!(
            handle_http(
                &core,
                &request("GET", "/api/applications", &[("Authorization", &basic)], "")
            )
            .status,
            401
        );
        assert_eq!(login(&core, "Admin", "wrong password").status, 401);
        assert_eq!(login(&core, "Guest", "guest password").status, 401);

        let response = login(&core, "Admin", "correct horse battery");
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        let token = body["result"]["token"].as_str().unwrap().to_string();
        assert_eq!(body["result"]["idle_timeout_seconds"], 300);
        assert_eq!(body["result"]["max_lifetime_seconds"], 21600);
        assert_eq!(body["result"]["account"], "Admin");

        let authorization = bearer(&token);
        let list = handle_http(
            &core,
            &request(
                "GET",
                "/api/applications",
                &[("Authorization", &authorization)],
                "",
            ),
        );
        assert_eq!(list.status, 200);
        let body: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(body["ok"], true);
        assert!(body["result"]["profiles"].is_array());

        let session = handle_http(
            &core,
            &request(
                "GET",
                "/api/auth/session",
                &[("Authorization", &authorization)],
                "",
            ),
        );
        assert_eq!(session.status, 200);
        let body: Value = serde_json::from_slice(&session.body).unwrap();
        assert_eq!(body["result"]["account"], "Admin");
        assert!(body["result"].get("token").is_none());

        let logout = handle_http(
            &core,
            &request(
                "POST",
                "/api/auth/logout",
                &[("Authorization", &authorization)],
                "",
            ),
        );
        assert_eq!(logout.status, 200);
        assert_eq!(
            handle_http(
                &core,
                &request(
                    "GET",
                    "/api/applications",
                    &[("Authorization", &authorization)],
                    "",
                ),
            )
            .status,
            401
        );
    }

    #[test]
    fn zero_or_missing_launch_session_means_automatic_selection() {
        assert_eq!(requested_session_id(Some(0), &json!({})), None);
        assert_eq!(requested_session_id(None, &json!({"session_id": 0})), None);
        assert_eq!(requested_session_id(None, &json!({})), None);
        assert_eq!(
            requested_session_id(None, &json!({"session_id": 3})),
            Some(3)
        );
        assert_eq!(
            requested_session_id(Some(4), &json!({"session_id": 3})),
            Some(4)
        );
    }

    #[test]
    fn allowed_user_change_revokes_sessions_no_longer_allowed() {
        let (_temp, core) = core("allowed-session");
        let token = session_token(&core);
        let authorization = bearer(&token);
        let response = handle_http(
            &core,
            &request(
                "PUT",
                "/api/settings/allowed-users",
                &[("Authorization", &authorization)],
                r#"{"users":["OtherAdmin"]}"#,
            ),
        );
        assert_eq!(response.status, 200);
        assert_eq!(
            handle_http(
                &core,
                &request(
                    "GET",
                    "/api/applications",
                    &[("Authorization", &authorization)],
                    "",
                ),
            )
            .status,
            401
        );
        assert_eq!(login(&core, "Admin", "correct horse battery").status, 401);
    }

    #[test]
    fn api_exposes_settings_profile_crud_remote_url_and_vfs_json() {
        let (_temp, core) = core("routes");
        let token = session_token(&core);
        let authorization = bearer(&token);
        let settings = handle_http(
            &core,
            &request(
                "GET",
                "/api/settings",
                &[("Authorization", &authorization)],
                "",
            ),
        );
        assert_eq!(settings.status, 200);
        let body: Value = serde_json::from_slice(&settings.body).unwrap();
        assert_eq!(body["result"]["api_ready"], true);
        assert_eq!(body["result"]["allowed_windows_users"][0], "Admin");

        let profile = json!({
            "name": "API Test",
            "executable": r"C:\Windows\System32\cmd.exe",
            "app_id": "api.test",
            "process_names": ["cmd.exe"],
            "launch_mode": "isolated",
            "identity_mode": "existing_user",
            "network_policy": "block"
        });
        let created = handle_http(
            &core,
            &request(
                "POST",
                "/api/applications",
                &[("Authorization", &authorization)],
                &profile.to_string(),
            ),
        );
        assert_eq!(created.status, 200);
        let body: Value = serde_json::from_slice(&created.body).unwrap();
        let id = body["result"]["profile"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!id.is_empty());
        assert!(
            body["result"]["profile"]["remote_url"]
                .as_str()
                .unwrap()
                .ends_with(&format!("/remote/{id}"))
        );

        let detail = handle_http(
            &core,
            &request(
                "GET",
                &format!("/api/applications/{id}"),
                &[("Authorization", &authorization)],
                "",
            ),
        );
        assert_eq!(detail.status, 200);
        let url = handle_http(
            &core,
            &request(
                "GET",
                &format!("/api/applications/{id}/remote/url"),
                &[("Authorization", &authorization)],
                "",
            ),
        );
        assert_eq!(url.status, 200);
        let body: Value = serde_json::from_slice(&url.body).unwrap();
        assert_eq!(body["result"]["profile_id"], id);

        let vfs = handle_http(
            &core,
            &request(
                "GET",
                &format!("/api/applications/{id}/vfs?path="),
                &[("Authorization", &authorization)],
                "",
            ),
        );
        assert_eq!(vfs.status, 404);
        let vfs_write = handle_http(
            &core,
            &request(
                "PUT",
                &format!("/api/applications/{id}/vfs/file?path=notes.txt"),
                &[("Authorization", &authorization)],
                r#"{"content":"hello"}"#,
            ),
        );
        assert_eq!(vfs_write.status, 404);
        let missing_path = handle_http(
            &core,
            &request(
                "DELETE",
                &format!("/api/applications/{id}/vfs"),
                &[("Authorization", &authorization)],
                "",
            ),
        );
        assert_eq!(missing_path.status, 400);
    }

    #[test]
    fn remote_websocket_upgrades_with_a_valid_token() {
        use crate::model::{Instance, InstanceState, LaunchMode, LaunchRecord};
        let (_temp, core) = core("remote-ws-upgrade");
        let desktop = r"WinSta0\HuskSandbox-upgrade-1".to_string();
        let token = "a".repeat(64);
        {
            let mut guard = core.lock().unwrap();
            guard.instances.push(Instance {
                record: LaunchRecord {
                    instance_id: "instance-1".into(),
                    profile_id: "example".into(),
                    owner_sid: "S-1-5-21-1".into(),
                    session_id: 1,
                    pid: 1234,
                    start_time: "2026-01-01T00:00:00Z".into(),
                    launch_mode: LaunchMode::Isolated,
                    identity_mode: Some(crate::model::IdentityMode::ExistingUser),
                    identity_sid: None,
                    identity_name: None,
                    appcontainer_sid: None,
                    desktop_name: desktop.clone(),
                    applock_idle_timeout_ms: 0,
                    applock_enabled: false,
                    state: InstanceState::Running,
                    terminal_status: None,
                },
                instance_number: 1,
                restart_required: false,
            });
            guard.remote_sessions.insert(
                token.clone(),
                crate::service::RemoteSession {
                    profile_id: "example".into(),
                    session_id: 1,
                    desktop_name: desktop,
                    expires_at: u64::MAX,
                    last_activity_at: now_ms(),
                },
            );
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Some(stream) = listener.incoming().next().and_then(Result::ok) {
                serve_connection(stream, core);
            }
        });
        let mut client = TcpStream::connect(address).unwrap();
        let request = format!(
            "GET /api/applications/example/remote/ws?token={token} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        client.write_all(request.as_bytes()).unwrap();
        let mut buffer = [0u8; 512];
        let count = client.read(&mut buffer).unwrap();
        let response = String::from_utf8_lossy(&buffer[..count]);
        assert!(response.starts_with("HTTP/1.1 101 Switching Protocols"));
        assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        server.join().unwrap();
    }

    #[test]
    fn remote_websocket_rejects_invalid_token_before_upgrade() {
        let (_temp, core) = core("remote-ws-auth");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Some(stream) = listener.incoming().next().and_then(Result::ok) {
                serve_connection(stream, core);
            }
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .write_all(
                b"GET /api/applications/example/remote/ws?token=bad HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 401 Unauthorized"));
        server.join().unwrap();
    }

    #[test]
    fn websocket_frame_codec_round_trips_masked_input_and_binary_output() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (opcode, payload) = read_ws_frame(&mut stream).unwrap();
            assert_eq!(opcode, 0x1);
            assert_eq!(payload, b"[{}]");
            write_ws_frame(&mut stream, 0x2, b"pong").unwrap();
        });
        let mut client = TcpStream::connect(address).unwrap();
        let payload = b"[{}]";
        let mask = [1u8, 2, 3, 4];
        let mut frame = vec![0x81, 0x80 | payload.len() as u8];
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ mask[index % 4]),
        );
        client.write_all(&frame).unwrap();
        let (opcode, response) = read_ws_frame(&mut client).unwrap();
        assert_eq!(opcode, 0x2);
        assert_eq!(response, b"pong");
        server.join().unwrap();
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
