use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;

use crate::error::EngineError;

/// Rejects any non-integer JSON number token before deserialization.
pub fn reject_non_integer_json_tokens(input: &str) -> Result<(), EngineError> {
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                i += 1;
                let mut non_int = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'0'..=b'9' => i += 1,
                        b'.' | b'e' | b'E' | b'+' | b'-' => {
                            non_int = true;
                            i += 1;
                        }
                        _ => break,
                    }
                }
                if non_int {
                    return Err(EngineError::NonIntegerJsonNumber(
                        input[start..i].to_string(),
                    ));
                }
            }
            _ => i += 1,
        }
    }
    Ok(())
}

pub fn parse_strict_json_value(input: &str) -> Result<JsonValue, EngineError> {
    reject_non_integer_json_tokens(input)?;
    let val: JsonValue =
        serde_json::from_str(input).map_err(|e| EngineError::JsonParse(e.to_string()))?;
    verify_integers_only(&val)?;
    Ok(val)
}

pub fn parse_strict_json<T: DeserializeOwned>(input: &str) -> Result<T, EngineError> {
    reject_non_integer_json_tokens(input)?;
    serde_json::from_str(input).map_err(|e| EngineError::JsonParse(e.to_string()))
}

pub fn parse_strict_jsonl<T: DeserializeOwned>(input: &str) -> Result<Vec<T>, EngineError> {
    let mut out = Vec::new();
    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        reject_non_integer_json_tokens(trimmed).map_err(|e| match e {
            EngineError::NonIntegerJsonNumber(tok) => {
                EngineError::NonIntegerJsonNumber(format!("line {line_no}: {tok}"))
            }
            other => other,
        })?;
        let item = serde_json::from_str(trimmed)
            .map_err(|e| EngineError::JsonParse(format!("line {line_no}: {e}")))?;
        out.push(item);
    }
    Ok(out)
}

fn verify_integers_only(val: &JsonValue) -> Result<(), EngineError> {
    match val {
        JsonValue::Number(n) if !(n.is_i64() || n.is_u64()) => {
            Err(EngineError::NonIntegerJsonNumber(n.to_string()))
        }
        JsonValue::Array(items) => items.iter().try_for_each(verify_integers_only),
        JsonValue::Object(map) => map.values().try_for_each(verify_integers_only),
        _ => Ok(()),
    }
}
