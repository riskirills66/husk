use std::fmt;
use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// 4-byte little-endian length prefix followed by UTF-8 JSON. Remote framebuffer updates need
/// room for a full-screen lossless initial frame encoded as base64.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

pub const EVENT_PROFILE_CHANGED: &str = "profile_changed";
pub const EVENT_INSTANCE_CHANGED: &str = "instance_changed";
pub const EVENT_LOCK_CHANGED: &str = "lock_changed";
pub const EVENT_UNAUTHORIZED_TERMINATION: &str = "unauthorized_termination";
pub const EVENT_AUDIT_UNAVAILABLE: &str = "audit_unavailable";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    AuthRequired,
    AuthFailed,
    RateLimited,
    Invalid,
    NotFound,
    Conflict,
    SessionUnavailable,
    IdentityFailed,
    PolicyFailed,
    VfsDenied,
    LockRequired,
    AuditUnavailable,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct Request {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl Request {
    pub fn new(id: u64, method: impl Into<String>, params: Value) -> Self {
        Self {
            id,
            method: method.into(),
            params,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct Response {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

impl Response {
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: u64, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(ErrorBody {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct Event {
    pub event: String,
    pub version: u64,
    pub payload: Value,
}

impl Event {
    pub fn new(event: impl Into<String>, version: u64, payload: Value) -> Self {
        Self {
            event: event.into(),
            version,
            payload,
        }
    }
}

#[derive(Debug)]
pub enum IpcError {
    Io(io::Error),
    Json(serde_json::Error),
    FrameTooLarge(usize),
    Truncated,
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcError::Io(error) => write!(f, "ipc io error: {error}"),
            IpcError::Json(error) => write!(f, "ipc json error: {error}"),
            IpcError::FrameTooLarge(size) => {
                write!(f, "ipc frame of {size} bytes exceeds {MAX_FRAME_BYTES}")
            }
            IpcError::Truncated => write!(f, "ipc frame is truncated"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<io::Error> for IpcError {
    fn from(value: io::Error) -> Self {
        IpcError::Io(value)
    }
}

impl From<serde_json::Error> for IpcError {
    fn from(value: serde_json::Error) -> Self {
        IpcError::Json(value)
    }
}

pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcError> {
    let payload = serde_json::to_vec(value)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(payload.len()));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes one frame and returns it with the number of bytes consumed.
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), IpcError> {
    if bytes.len() < 4 {
        return Err(IpcError::Truncated);
    }
    let length = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if length > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(length));
    }
    let end = 4 + length;
    if bytes.len() < end {
        return Err(IpcError::Truncated);
    }
    let value = serde_json::from_slice(&bytes[4..end])?;
    Ok((value, end))
}

pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), IpcError> {
    let frame = encode_frame(value)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Reads one frame; `Ok(None)` means the peer closed the stream cleanly.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, IpcError> {
    let mut header = [0u8; 4];
    match reader.read(&mut header[..1]) {
        Ok(0) => return Ok(None),
        Ok(1) => {}
        Ok(_) => unreachable!("one-byte read returns at most one byte"),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => return read_frame(reader),
        Err(error) => return Err(IpcError::Io(error)),
    }
    reader.read_exact(&mut header[1..])?;
    let length = u32::from_le_bytes(header) as usize;
    if length > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(length));
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload)?;
    let value = serde_json::from_slice(&payload)?;
    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_response_and_event_round_trip() {
        let request = Request::new(7, "launch", json!({"profile_id": "p1", "session_id": 1}));
        let frame = encode_frame(&request).unwrap();
        let length = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
        assert_eq!(length as usize, frame.len() - 4);
        let (decoded, consumed): (Request, usize) = decode_frame(&frame).unwrap();
        assert_eq!(decoded, request);
        assert_eq!(consumed, frame.len());

        let mut stream = Vec::new();
        write_frame(&mut stream, &request).unwrap();
        write_frame(&mut stream, &Response::ok(7, json!({"ok": true}))).unwrap();
        write_frame(
            &mut stream,
            &Event::new("profile_changed", 3, json!({"id": "p1"})),
        )
        .unwrap();
        let mut cursor = stream.as_slice();
        let first: Request = read_frame(&mut cursor).unwrap().unwrap();
        let second: Response = read_frame(&mut cursor).unwrap().unwrap();
        let third: Event = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(first, request);
        assert!(second.ok);
        assert_eq!(second.result, Some(json!({"ok": true})));
        assert!(second.error.is_none());
        assert_eq!(third.event, "profile_changed");
        assert_eq!(third.version, 3);
        let none: Option<Request> = read_frame(&mut cursor).unwrap();
        assert!(none.is_none());
    }

    #[test]
    fn error_envelope_shape() {
        let response = Response::error(9, ErrorCode::AuthFailed, "incorrect password");
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(value["id"], 9);
        assert_eq!(value["ok"], false);
        assert!(value.get("result").is_none());
        assert_eq!(value["error"]["code"], "auth_failed");
        assert_eq!(value["error"]["message"], "incorrect password");
        assert_eq!(
            serde_json::to_value(Response::error(1, ErrorCode::RateLimited, "wait")).unwrap()["error"]
                ["code"],
            "rate_limited"
        );
    }

    #[test]
    fn oversized_frame_is_rejected_without_allocation() {
        let big = Request::new(1, "hello", Value::String("x".repeat(MAX_FRAME_BYTES + 1)));
        assert!(matches!(
            encode_frame(&big),
            Err(IpcError::FrameTooLarge(size)) if size > MAX_FRAME_BYTES
        ));

        let mut header = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes().to_vec();
        header.extend_from_slice(b"{}");
        let result: Result<(Value, usize), _> = decode_frame(&header);
        assert!(matches!(result, Err(IpcError::FrameTooLarge(_))));

        let mut cursor = header.as_slice();
        let result: Result<Option<Value>, _> = read_frame(&mut cursor);
        assert!(matches!(result, Err(IpcError::FrameTooLarge(_))));
    }

    #[test]
    fn truncated_frames_are_rejected() {
        let frame = encode_frame(&json!({"a": 1})).unwrap();
        assert!(matches!(
            decode_frame::<Value>(&frame[..2]),
            Err(IpcError::Truncated)
        ));
        assert!(matches!(
            decode_frame::<Value>(&frame[..frame.len() - 1]),
            Err(IpcError::Truncated)
        ));
        let mut cursor = &frame[..frame.len() - 1];
        let result: Result<Option<Value>, _> = read_frame(&mut cursor);
        assert!(matches!(result, Err(IpcError::Io(_))));
        let empty: &[u8] = &[];
        let none: Option<Value> = read_frame(&mut &empty[..]).unwrap();
        assert!(none.is_none());
    }
}
