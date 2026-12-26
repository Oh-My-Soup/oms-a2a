//! Spec-compliant RFC 8785 JSON Canonicalization Scheme (JCS) and A2A Section 8.4.1 Agent Card
//! field presence filtering for deterministic JWS signing and verification.

use serde_json::{Map, Value};

use crate::{error::A2aError, model::AgentCard};

/// Maximum JSON recursion depth accepted during JCS canonicalization (`CS-37`).
pub const MAX_JCS_DEPTH: usize = 128;

/// Canonicalize an arbitrary [`serde_json::Value`] according to RFC 8785 (JCS).
///
/// Guarantees:
/// - Object properties sorted strictly by UTF-16 code units (RFC 8785 Section 3.2.3).
/// - IEEE-754 numbers serialized using ECMAScript `Number::toString(x, 10)` rules (Section 3.2.2.3)
///   with shortest round-trip round-to-even tie-breaking, rejecting non-finite numbers and mapping
///   `-0.0` to `"0"`.
/// - Minimal string escaping (Section 3.2.2.2): only `\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`,
///   and lowercase `\u00xx` for control characters `U+0000..=U+001F`.
/// - Zero insignificant whitespace.
pub fn canonicalize_json_value(value: &Value) -> Result<String, A2aError> {
    let mut output = String::new();
    write_canonical_value(value, &mut output, 0)?;
    Ok(output)
}

/// Canonicalize a JSON string according to RFC 8785 (JCS).
pub fn canonicalize_json_str(raw_json: &str) -> Result<String, A2aError> {
    let value: Value = serde_json::from_str(raw_json).map_err(|err| {
        A2aError::canonicalization(format!("invalid JSON input for RFC 8785 JCS: {err}"))
    })?;
    canonicalize_json_value(&value)
}

/// Prepare and RFC 8785 canonicalize a typed [`AgentCard`] according to A2A Section 8.4.1.
///
/// - Always excludes `signatures`.
/// - Preserves every `REQUIRED` field (even when empty) and every explicitly-set `optional` field
///   (`documentationUrl`, `iconUrl`, `capabilities.streaming`, `capabilities.pushNotifications`,
///   `capabilities.extendedAgentCard`, even when set to `false` or `""`).
/// - Omits non-required fields with default/empty values across all nested structures
///   (`capabilities`, `supportedInterfaces`, `skills`, `provider`, `securitySchemes`,
///   `securityRequirements`) using the exact same filter pass as [`canonicalize_agent_card_json`].
pub fn canonicalize_agent_card(card: &AgentCard) -> Result<String, A2aError> {
    let raw = serde_json::to_value(card).map_err(|err| {
        A2aError::canonicalization(format!("failed serializing AgentCard for JCS: {err}"))
    })?;
    canonicalize_agent_card_json(&raw)
}

/// Prepare and RFC 8785 canonicalize a raw JSON [`Value`] representing an Agent Card per A2A
/// Section 8.4.1 (useful when verifying received JSON cards that may carry forward-compatible
/// unknown fields).
pub fn canonicalize_agent_card_json(card_json: &Value) -> Result<String, A2aError> {
    let Some(obj) = card_json.as_object() else {
        return Err(A2aError::canonicalization(
            "AgentCard JSON must be a JSON object",
        ));
    };
    let mut out = Map::new();
    for (key, val) in obj {
        match key.as_str() {
            // Section 8.4.1 rule 3: always strip `signatures`.
            "signatures" => {}
            // REQUIRED top-level scalar/list fields: always preserve.
            "name" | "description" | "version" | "defaultInputModes" | "defaultOutputModes" => {
                out.insert(key.clone(), val.clone());
            }
            "supportedInterfaces" => {
                out.insert(key.clone(), filter_interfaces_json(val));
            }
            "skills" => {
                out.insert(key.clone(), filter_skills_json(val));
            }
            // REQUIRED capabilities object: apply child field-presence rules.
            "capabilities" => {
                out.insert(key.clone(), filter_capabilities_json(val));
            }
            // Non-required message/map/repeated fields: filter children and omit when empty/null.
            "provider" => {
                if !val.is_null() {
                    let filtered = filter_provider_json(val);
                    if !is_default_non_required(&filtered) {
                        out.insert(key.clone(), filtered);
                    }
                }
            }
            "securitySchemes" => {
                if !val.is_null() {
                    let filtered = filter_security_schemes_json(val);
                    if !is_default_non_required(&filtered) {
                        out.insert(key.clone(), filtered);
                    }
                }
            }
            "securityRequirements" => {
                if !val.is_null() {
                    let filtered = filter_security_requirements_json(val);
                    if !is_default_non_required(&filtered) {
                        out.insert(key.clone(), filtered);
                    }
                }
            }
            // Explicit proto3 `optional string` (`documentationUrl`, `iconUrl`) and unknown
            // forward-compatible fields: include whenever present and non-null (even `""`).
            _ => {
                if !val.is_null() {
                    out.insert(key.clone(), val.clone());
                }
            }
        }
    }
    canonicalize_json_value(&Value::Object(out))
}

fn filter_provider_json(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (key, item) in obj {
        // `url` and `organization` are REQUIRED in `AgentProvider`; keep all non-null fields.
        if !item.is_null() {
            out.insert(key.clone(), item.clone());
        }
    }
    Value::Object(out)
}

fn filter_capabilities_json(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (key, item) in obj {
        match key.as_str() {
            // Repeated non-required `extensions`: omit when empty array.
            "extensions" => {
                if let Some(arr) = item.as_array() {
                    if !arr.is_empty() {
                        let filtered = arr.iter().map(filter_extension_json).collect();
                        out.insert(key.clone(), Value::Array(filtered));
                    }
                }
            }
            // Explicit proto3 `optional bool` fields (`streaming`, `pushNotifications`,
            // `extendedAgentCard`) and unknown forward-compatible fields: keep whenever non-null
            // (including explicit `false`).
            _ => {
                if !item.is_null() {
                    out.insert(key.clone(), item.clone());
                }
            }
        }
    }
    Value::Object(out)
}

fn filter_extension_json(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (key, item) in obj {
        match key.as_str() {
            "required" => {
                if item.as_bool() == Some(true) {
                    out.insert(key.clone(), Value::Bool(true));
                }
            }
            "description" | "uri" => {
                if let Some(text) = item.as_str() {
                    if !text.is_empty() {
                        out.insert(key.clone(), Value::String(text.to_owned()));
                    }
                }
            }
            _ => {
                if !item.is_null() {
                    out.insert(key.clone(), item.clone());
                }
            }
        }
    }
    Value::Object(out)
}

fn filter_interfaces_json(val: &Value) -> Value {
    let Some(arr) = val.as_array() else {
        return val.clone();
    };
    let filtered = arr
        .iter()
        .map(|entry| {
            let Some(obj) = entry.as_object() else {
                return entry.clone();
            };
            let mut out = Map::new();
            for (key, item) in obj {
                if key == "tenant" && (item.is_null() || item.as_str().is_some_and(str::is_empty)) {
                    continue;
                }
                if !item.is_null() {
                    out.insert(key.clone(), item.clone());
                }
            }
            Value::Object(out)
        })
        .collect();
    Value::Array(filtered)
}

fn filter_skills_json(val: &Value) -> Value {
    let Some(arr) = val.as_array() else {
        return val.clone();
    };
    let filtered = arr
        .iter()
        .map(|entry| {
            let Some(obj) = entry.as_object() else {
                return entry.clone();
            };
            let mut out = Map::new();
            for (key, item) in obj {
                match key.as_str() {
                    "id" | "name" | "description" | "tags" => {
                        out.insert(key.clone(), item.clone());
                    }
                    "examples" | "inputModes" | "outputModes" => {
                        if !is_default_non_required(item) {
                            out.insert(key.clone(), item.clone());
                        }
                    }
                    "securityRequirements" => {
                        if !item.is_null() {
                            let filtered_reqs = filter_security_requirements_json(item);
                            if !is_default_non_required(&filtered_reqs) {
                                out.insert(key.clone(), filtered_reqs);
                            }
                        }
                    }
                    _ => {
                        if !item.is_null() {
                            out.insert(key.clone(), item.clone());
                        }
                    }
                }
            }
            Value::Object(out)
        })
        .collect();
    Value::Array(filtered)
}

fn filter_security_requirements_json(val: &Value) -> Value {
    let Some(arr) = val.as_array() else {
        return val.clone();
    };
    let filtered = arr
        .iter()
        .map(|entry| {
            let Some(obj) = entry.as_object() else {
                return entry.clone();
            };
            let mut out = Map::new();
            for (key, item) in obj {
                if key == "schemes" {
                    if let Some(schemes_obj) = item.as_object() {
                        if !schemes_obj.is_empty() {
                            let mut filtered_schemes = Map::new();
                            for (scheme_name, string_list_val) in schemes_obj {
                                filtered_schemes.insert(
                                    scheme_name.clone(),
                                    filter_string_list_json(string_list_val),
                                );
                            }
                            out.insert(key.clone(), Value::Object(filtered_schemes));
                        }
                    }
                } else if !item.is_null() {
                    out.insert(key.clone(), item.clone());
                }
            }
            Value::Object(out)
        })
        .collect();
    Value::Array(filtered)
}

fn filter_string_list_json(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (key, item) in obj {
        if key == "list" {
            // `StringList.list` is NOT required in proto3: omit empty array `[]`.
            if !is_default_non_required(item) {
                out.insert(key.clone(), item.clone());
            }
        } else if !item.is_null() {
            out.insert(key.clone(), item.clone());
        }
    }
    Value::Object(out)
}

fn filter_security_schemes_json(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (scheme_name, scheme_val) in obj {
        if !scheme_val.is_null() {
            out.insert(scheme_name.clone(), filter_security_scheme_json(scheme_val));
        }
    }
    Value::Object(out)
}

fn filter_security_scheme_json(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (key, item) in obj {
        if item.is_null() {
            continue;
        }
        let filtered = match key.as_str() {
            "apiKeySecurityScheme" => {
                filter_object_fields(item, &["location", "name"], &["description"])
            }
            "httpAuthSecurityScheme" => {
                filter_object_fields(item, &["scheme"], &["description", "bearerFormat"])
            }
            "oauth2SecurityScheme" => filter_oauth2_scheme_json(item),
            "openIdConnectSecurityScheme" => {
                filter_object_fields(item, &["openIdConnectUrl"], &["description"])
            }
            "mtlsSecurityScheme" => filter_object_fields(item, &[], &["description"]),
            _ => item.clone(),
        };
        out.insert(key.clone(), filtered);
    }
    Value::Object(out)
}

fn filter_oauth2_scheme_json(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (key, item) in obj {
        match key.as_str() {
            "flows" => {
                if !item.is_null() {
                    out.insert(key.clone(), filter_oauth_flows_json(item));
                }
            }
            "description" | "oauth2MetadataUrl" => {
                if !is_default_non_required(item) {
                    out.insert(key.clone(), item.clone());
                }
            }
            _ => {
                if !item.is_null() {
                    out.insert(key.clone(), item.clone());
                }
            }
        }
    }
    Value::Object(out)
}

fn filter_oauth_flows_json(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (key, item) in obj {
        if item.is_null() {
            continue;
        }
        let filtered = match key.as_str() {
            "authorizationCode" => filter_object_fields(
                item,
                &["authorizationUrl", "tokenUrl", "scopes"],
                &["refreshUrl", "pkceRequired"],
            ),
            "clientCredentials" => {
                filter_object_fields(item, &["tokenUrl", "scopes"], &["refreshUrl"])
            }
            "deviceCode" => filter_object_fields(
                item,
                &["deviceAuthorizationUrl", "tokenUrl", "scopes"],
                &["refreshUrl"],
            ),
            "implicit" => {
                filter_object_fields(item, &[], &["authorizationUrl", "refreshUrl", "scopes"])
            }
            "password" => filter_object_fields(item, &[], &["tokenUrl", "refreshUrl", "scopes"]),
            _ => item.clone(),
        };
        out.insert(key.clone(), filtered);
    }
    Value::Object(out)
}

fn filter_object_fields(val: &Value, required_fields: &[&str], omittable_fields: &[&str]) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = Map::new();
    for (key, item) in obj {
        let key_str = key.as_str();
        if required_fields.contains(&key_str) {
            if !item.is_null() {
                out.insert(key.clone(), item.clone());
            }
        } else if omittable_fields.contains(&key_str) {
            if !is_default_non_required(item) {
                out.insert(key.clone(), item.clone());
            }
        } else if !item.is_null() {
            out.insert(key.clone(), item.clone());
        }
    }
    Value::Object(out)
}

fn is_default_non_required(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::Bool(flag) => !*flag,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        Value::Number(_) => false,
    }
}

fn write_canonical_value(value: &Value, output: &mut String, depth: usize) -> Result<(), A2aError> {
    if depth >= MAX_JCS_DEPTH {
        return Err(A2aError::canonicalization(format!(
            "JSON nesting exceeds maximum RFC 8785 depth of {MAX_JCS_DEPTH}"
        )));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| A2aError::canonicalization("depth counter overflow"))?;
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(num) => write_canonical_number(num, output)?,
        Value::String(text) => write_canonical_string(text, output),
        Value::Array(items) => {
            output.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    output.push(',');
                }
                write_canonical_value(item, output, next_depth)?;
            }
            output.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 Section 3.2.3: sort object keys by UTF-16 code unit sequence.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|lhs, rhs| lhs.0.encode_utf16().cmp(rhs.0.encode_utf16()));

            output.push('{');
            for (idx, (key, item)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    output.push(',');
                }
                write_canonical_string(key, output);
                output.push(':');
                write_canonical_value(item, output, next_depth)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

/// Write a string per RFC 8785 Section 3.2.2.2 (minimal escaping, raw UTF-8).
fn write_canonical_string(text: &str, output: &mut String) {
    output.push('"');
    for ch in text.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{0009}' => output.push_str("\\t"),
            '\u{000A}' => output.push_str("\\n"),
            '\u{000C}' => output.push_str("\\f"),
            '\u{000D}' => output.push_str("\\r"),
            control if (control as u32) < 0x20 => {
                let code = control as u32;
                let hi = hex_nibble((code >> 4) & 0x0f);
                let lo = hex_nibble(code & 0x0f);
                output.push_str("\\u00");
                output.push(hi);
                output.push(lo);
            }
            regular => output.push(regular),
        }
    }
    output.push('"');
}

const fn hex_nibble(nibble: u32) -> char {
    match nibble {
        0 => '0',
        1 => '1',
        2 => '2',
        3 => '3',
        4 => '4',
        5 => '5',
        6 => '6',
        7 => '7',
        8 => '8',
        9 => '9',
        10 => 'a',
        11 => 'b',
        12 => 'c',
        13 => 'd',
        14 => 'e',
        _ => 'f',
    }
}

/// Format an IEEE-754 double according to RFC 8785 Section 3.2.2.3 (ECMAScript `Number::toString`).
///
/// Uses `serde_json` (`ryu`) to compute the exact shortest round-tripping decimal significand with
/// IEEE-754 round-to-even tie-breaking (avoiding Rust `flt2dec` half-up rounding on exact midpoint
/// ties such as `1125899906842624.25`), then applies the ECMAScript 262 §7.1.12.1 notation rules.
pub fn format_es6_f64(value: f64) -> Result<String, A2aError> {
    if !value.is_finite() {
        return Err(A2aError::canonicalization(
            "RFC 8785 forbids NaN and Infinity numbers",
        ));
    }
    if value == 0.0 {
        return Ok("0".to_owned());
    }
    let mut output = String::new();
    let positive = if value.is_sign_negative() {
        output.push('-');
        -value
    } else {
        value
    };

    // `serde_json::to_string` formats `f64` via `ryu`, which guarantees exact shortest round-trip
    // decimal digits with round-to-even tie-breaking matching ECMAScript 262 §7.1.12.1.
    let ryu_str = serde_json::to_string(&positive).map_err(|_err| {
        A2aError::canonicalization("failed formatting finite f64 via Ryu for RFC 8785")
    })?;
    let (digits, exponent) = parse_decimal_significand_and_exponent(&ryu_str)?;

    let digit_count = digits.len();
    let digit_count_i32 = i32::try_from(digit_count)
        .map_err(|_err| A2aError::canonicalization("digit count overflow"))?;
    let decimal_pos = exponent
        .checked_add(1)
        .ok_or_else(|| A2aError::canonicalization("decimal exponent overflow"))?;

    if digit_count_i32 <= decimal_pos && decimal_pos <= 21 {
        output.push_str(&digits);
        let trailing_zeros =
            usize::try_from(decimal_pos.saturating_sub(digit_count_i32)).unwrap_or(0);
        for _ in 0..trailing_zeros {
            output.push('0');
        }
    } else if 0 < decimal_pos && decimal_pos <= 21 {
        let split_at = usize::try_from(decimal_pos).unwrap_or(0);
        if let Some((int_part, frac_part)) = digits.split_at_checked(split_at) {
            output.push_str(int_part);
            output.push('.');
            output.push_str(frac_part);
        } else {
            return Err(A2aError::canonicalization(
                "decimal split position out of bounds",
            ));
        }
    } else if -6 < decimal_pos && decimal_pos <= 0 {
        output.push_str("0.");
        let leading_zeros = usize::try_from(decimal_pos.saturating_neg()).unwrap_or(0);
        for _ in 0..leading_zeros {
            output.push('0');
        }
        output.push_str(&digits);
    } else {
        if digit_count == 1 {
            output.push_str(&digits);
        } else if let Some((first_digit, rest_digits)) = digits.split_at_checked(1) {
            output.push_str(first_digit);
            output.push('.');
            output.push_str(rest_digits);
        } else {
            return Err(A2aError::canonicalization("empty decimal significand"));
        }
        output.push('e');
        if exponent >= 0 {
            output.push('+');
        } else {
            output.push('-');
        }
        output.push_str(&exponent.unsigned_abs().to_string());
    }

    Ok(output)
}

fn parse_decimal_significand_and_exponent(raw: &str) -> Result<(String, i32), A2aError> {
    let (mantissa, base_exp) = match raw.split_once(['e', 'E']) {
        Some((man, exp_str)) => {
            let parsed_exp: i32 = exp_str.parse().map_err(|_err| {
                A2aError::canonicalization("failed parsing Ryu exponent for RFC 8785")
            })?;
            (man, parsed_exp)
        }
        None => (raw, 0_i32),
    };

    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((int_p, frac_p)) => (int_p, frac_p),
        None => (mantissa, ""),
    };

    let int_len = i32::try_from(int_part.len())
        .map_err(|_err| A2aError::canonicalization("integer digit length overflow"))?;
    let mut combined = String::with_capacity(int_part.len().saturating_add(frac_part.len()));
    combined.push_str(int_part);
    combined.push_str(frac_part);

    let leading_zeros = combined.bytes().take_while(|byte| *byte == b'0').count();
    let leading_zeros_i32 = i32::try_from(leading_zeros)
        .map_err(|_err| A2aError::canonicalization("leading zero count overflow"))?;
    let trimmed = combined.trim_start_matches('0').trim_end_matches('0');
    if trimmed.is_empty() {
        return Ok(("0".to_owned(), 0));
    }

    let exponent = base_exp
        .checked_add(int_len)
        .and_then(|val| val.checked_sub(leading_zeros_i32))
        .and_then(|val| val.checked_sub(1))
        .ok_or_else(|| A2aError::canonicalization("exponent calculation overflow"))?;

    Ok((trimmed.to_owned(), exponent))
}

fn write_canonical_number(num: &serde_json::Number, output: &mut String) -> Result<(), A2aError> {
    let float = num.as_f64().ok_or_else(|| {
        A2aError::canonicalization("JSON number cannot be represented as finite IEEE-754 double")
    })?;
    let formatted = format_es6_f64(float)?;
    output.push_str(&formatted);
    Ok(())
}
