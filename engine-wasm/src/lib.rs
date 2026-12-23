#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::float_cmp_const
)]

pub mod sha256;

use std::cell::RefCell;

use osg_engine::{Engine, EngineError};
use serde::{Deserialize, Serialize};

use crate::sha256::Sha256;

pub const SUPPORTED_BUNDLE_FORMAT_VERSION: &str = "0.1";

const STATUS_OK: u8 = 0x00;
const STATUS_ERR: u8 = 0x01;

thread_local! {
    static ENGINES: RefCell<Vec<Option<Engine>>> = const { RefCell::new(Vec::new()) };
    static INPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmError {
    pub kind: String,
    pub message: String,
}

impl WasmError {
    pub fn new(kind: &str, message: impl Into<String>) -> Self {
        Self {
            kind: kind.to_string(),
            message: message.into(),
        }
    }

    pub fn from_engine_error(err: &EngineError) -> Self {
        Self::new(engine_error_kind(err), err.to_string())
    }
}

pub fn engine_error_kind(err: &EngineError) -> &'static str {
    match err {
        EngineError::NonIntegerJsonNumber(_) => "non_integer_json_number",
        EngineError::JsonParse(_) => "json_parse",
        EngineError::InvalidRule(_) => "invalid_rule",
        EngineError::InvalidData(_) => "invalid_data",
        EngineError::InvalidDate(_) => "invalid_date",
        EngineError::InvalidNumber(_) => "invalid_number",
        EngineError::InvalidInput(_) => "invalid_input",
        EngineError::InvalidOverride(_) => "invalid_override",
        EngineError::CyclicOrForwardBinding { .. } => "cyclic_or_forward_binding",
        EngineError::UnknownBinding(_) => "unknown_binding",
        EngineError::UnknownConstant(_) => "unknown_constant",
        EngineError::UnknownFork(_) => "unknown_fork",
        EngineError::UnknownBranch { .. } => "unknown_branch",
        EngineError::UnknownVersionTarget(_) => "unknown_version_target",
        EngineError::UnitMismatch { .. } => "unit_mismatch",
        EngineError::TypeMismatch(_) => "type_mismatch",
        EngineError::NonExactDivision { .. } => "non_exact_division",
        EngineError::ArithmeticOverflow(_) => "arithmetic_overflow",
        EngineError::LookupMiss(_) => "lookup_miss",
        EngineError::ScheduleMiss(_) => "schedule_miss",
        EngineError::Evaluation(_) => "evaluation",
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleVersionEntry {
    pub name: String,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFiles {
    pub jurisdiction_json: String,
    pub rule_json: String,
    pub constants_jsonl: String,
    pub forks_jsonl: String,
    pub evidence_jsonl: String,
    pub provisions_jsonl: String,
    pub versions: Vec<BundleVersionEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleDocument {
    pub bundle_format_version: String,
    pub sha256: String,
    pub files: BundleFiles,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadEngineResponse {
    pub handle: u32,
    pub bundle_sha256: String,
    pub bundle_format_version: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvalRequestEnvelope {
    facts_json: String,
    date: String,
    #[serde(default)]
    overrides_json: Option<String>,
}

pub fn compute_bundle_sha256(files: &BundleFiles) -> String {
    let mut h = Sha256::new();
    let mut feed = |name: &str, content: &str| {
        h.update(name.as_bytes());
        h.update(&[0u8]);
        h.update(content.as_bytes());
        h.update(&[0u8]);
    };
    feed("jurisdiction.json", &files.jurisdiction_json);
    feed("rule.json", &files.rule_json);
    feed("constants.jsonl", &files.constants_jsonl);
    feed("forks.jsonl", &files.forks_jsonl);
    feed("evidence.jsonl", &files.evidence_jsonl);
    feed("provisions.jsonl", &files.provisions_jsonl);
    for v in &files.versions {
        h.update(b"versions/");
        h.update(v.name.as_bytes());
        h.update(&[0u8]);
        h.update(v.content.as_bytes());
        h.update(&[0u8]);
    }
    h.finalize_hex()
}

pub fn load_engine_from_bundle_bytes(raw: &[u8]) -> Result<LoadEngineResponse, WasmError> {
    if raw.is_empty() {
        return Err(WasmError::new("invalid_bundle", "bundle payload is empty"));
    }
    let text = core::str::from_utf8(raw)
        .map_err(|e| WasmError::new("invalid_utf8", format!("bundle is not valid UTF-8: {e}")))?;
    let bundle: BundleDocument = serde_json::from_str(text)
        .map_err(|e| WasmError::new("invalid_bundle", format!("bundle JSON parse error: {e}")))?;

    if bundle.bundle_format_version != SUPPORTED_BUNDLE_FORMAT_VERSION {
        return Err(WasmError::new(
            "unsupported_bundle_version",
            format!(
                "unsupported bundle_format_version '{}', expected '{}'",
                bundle.bundle_format_version, SUPPORTED_BUNDLE_FORMAT_VERSION
            ),
        ));
    }
    if bundle.files.versions.windows(2).any(|w| w[0].name >= w[1].name) {
        return Err(WasmError::new(
            "invalid_bundle",
            "bundle versions entries must be strictly sorted by unique name",
        ));
    }

    let computed_hash = compute_bundle_sha256(&bundle.files);
    if !constant_time_eq_ascii(bundle.sha256.as_bytes(), computed_hash.as_bytes()) {
        return Err(WasmError::new(
            "bundle_hash_mismatch",
            format!(
                "bundle SHA-256 mismatch: declared '{}' != computed '{computed_hash}'",
                bundle.sha256
            ),
        ));
    }

    let version_refs: Vec<&str> = bundle.files.versions.iter().map(|v| v.content.as_str()).collect();
    let engine = Engine::from_texts(
        &bundle.files.rule_json,
        &bundle.files.jurisdiction_json,
        &bundle.files.provisions_jsonl,
        &bundle.files.constants_jsonl,
        &bundle.files.forks_jsonl,
        &bundle.files.evidence_jsonl,
        &version_refs,
    )
    .map_err(|e| WasmError::from_engine_error(&e))?;

    let handle = ENGINES.with(|cell| {
        let mut table = cell.borrow_mut();
        if let Some((idx, slot)) = table.iter_mut().enumerate().find(|(_, s)| s.is_none()) {
            *slot = Some(engine);
            (idx + 1) as u32
        } else {
            table.push(Some(engine));
            table.len() as u32
        }
    });

    Ok(LoadEngineResponse {
        handle,
        bundle_sha256: computed_hash,
        bundle_format_version: bundle.bundle_format_version,
    })
}

pub fn evaluate_request_bytes(handle: u32, raw: &[u8]) -> Result<String, WasmError> {
    if handle == 0 {
        return Err(WasmError::new("invalid_handle", "engine handle cannot be 0"));
    }
    if raw.is_empty() {
        return Err(WasmError::new(
            "invalid_request",
            "evaluation request payload is empty",
        ));
    }
    let text = core::str::from_utf8(raw).map_err(|e| {
        WasmError::new("invalid_utf8", format!("evaluation request is not valid UTF-8: {e}"))
    })?;
    let req: EvalRequestEnvelope = serde_json::from_str(text).map_err(|e| {
        WasmError::new(
            "invalid_request",
            format!("invalid evaluation request envelope: {e}"),
        )
    })?;

    ENGINES.with(|cell| {
        let table = cell.borrow();
        let Some(Some(engine)) = table.get((handle - 1) as usize) else {
            return Err(WasmError::new(
                "invalid_handle",
                format!("unknown or disposed engine handle: {handle}"),
            ));
        };
        let value = engine
            .evaluate_json_str(&req.facts_json, &req.date, req.overrides_json.as_deref())
            .map_err(|e| WasmError::from_engine_error(&e))?;
        serde_json::to_string(&value)
            .map_err(|e| WasmError::new("evaluation", format!("result serialization error: {e}")))
    })
}

pub fn free_engine_handle(handle: u32) -> bool {
    if handle == 0 {
        return false;
    }
    ENGINES.with(|cell| {
        let mut table = cell.borrow_mut();
        table
            .get_mut((handle - 1) as usize)
            .and_then(Option::take)
            .is_some()
    })
}

fn constant_time_eq_ascii(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn write_output(status: u8, payload: &[u8]) -> u32 {
    OUTPUT_BUF.with(|cell| {
        let mut out = cell.borrow_mut();
        out.clear();
        out.reserve(1 + payload.len());
        out.push(status);
        out.extend_from_slice(payload);
        out.as_ptr() as u32
    })
}

fn write_error_output(err: &WasmError) -> u32 {
    let json = serde_json::to_string(err)
        .unwrap_or_else(|_| r#"{"kind":"evaluation","message":"error serialization failed"}"#.into());
    write_output(STATUS_ERR, json.as_bytes())
}

fn with_checked_input_bytes<F, R>(ptr: u32, len: u32, f: F) -> Result<R, WasmError>
where
    F: FnOnce(&[u8]) -> R,
{
    if len == 0 {
        return Ok(f(&[]));
    }
    INPUT_BUF.with(|cell| {
        let buf = cell.borrow();
        let base = buf.as_ptr() as usize;
        let req_ptr = ptr as usize;
        let req_len = len as usize;
        let end = req_ptr
            .checked_add(req_len)
            .ok_or_else(|| WasmError::new("invalid_buffer", "input pointer overflow"))?;
        let buf_end = base
            .checked_add(buf.len())
            .ok_or_else(|| WasmError::new("invalid_buffer", "buffer bounds overflow"))?;
        if req_ptr < base || end > buf_end {
            return Err(WasmError::new(
                "invalid_buffer",
                "input slice falls outside allocated guest input buffer",
            ));
        }
        // SAFETY: `buf` is immutably borrowed for the slice lifetime and `req_ptr..end` lies within `[base..buf_end)`.
        let slice = unsafe { core::slice::from_raw_parts(req_ptr as *const u8, req_len) };
        Ok(f(slice))
    })
}

/// Reserves `len` bytes in guest `INPUT_BUF` and returns its linear-memory pointer.
#[no_mangle]
pub extern "C" fn alloc_input(len: u32) -> u32 {
    INPUT_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.resize(len as usize, 0);
        buf.as_mut_ptr() as u32
    })
}

/// Returns the byte length of the framed `OUTPUT_BUF` from the last call.
#[no_mangle]
pub extern "C" fn last_output_len() -> u32 {
    OUTPUT_BUF.with(|cell| cell.borrow().len() as u32)
}

/// Loads a bundle from `INPUT_BUF[ptr..ptr+len]` and writes a framed response to `OUTPUT_BUF`.
#[no_mangle]
pub extern "C" fn load_engine(ptr: u32, len: u32) -> u32 {
    let result = match with_checked_input_bytes(ptr, len, load_engine_from_bundle_bytes) {
        Ok(r) => r,
        Err(e) => return write_error_output(&e),
    };
    match result.and_then(|resp| {
        serde_json::to_string(&resp).map_err(|e| {
            WasmError::new("evaluation", format!("load response serialization error: {e}"))
        })
    }) {
        Ok(json) => write_output(STATUS_OK, json.as_bytes()),
        Err(e) => write_error_output(&e),
    }
}

/// Evaluates a request in `INPUT_BUF[ptr..ptr+len]` against `handle` and writes a framed response to `OUTPUT_BUF`.
#[no_mangle]
pub extern "C" fn evaluate(handle: u32, ptr: u32, len: u32) -> u32 {
    let result = match with_checked_input_bytes(ptr, len, |b| evaluate_request_bytes(handle, b)) {
        Ok(r) => r,
        Err(e) => return write_error_output(&e),
    };
    match result {
        Ok(raw_json) => write_output(STATUS_OK, raw_json.as_bytes()),
        Err(e) => write_error_output(&e),
    }
}

/// Releases `handle`; returns 1 if freed, 0 otherwise.
#[no_mangle]
pub extern "C" fn free_engine(handle: u32) -> u32 {
    u32::from(free_engine_handle(handle))
}
