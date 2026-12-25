//! Spec-compliant RFC 8785 JSON Canonicalization Scheme (JCS) and A2A Section 8.4.1 Agent Card
//! field presence filtering for deterministic JWS signing and verification.

use serde_json::{Map, Value};

use crate::{
    error::A2aError,
    model::{AgentCapabilities, AgentCard, AgentExtension, AgentInterface, AgentSkill},
};

/// Maximum JSON recursion depth accepted during JCS canonicalization (`CS-37`).
pub const MAX_JCS_DEPTH: usize = 128;

/// Canonicalize an arbitrary [`serde_json::Value`] according to RFC 8785 (JCS).
///
/// Guarantees:
/// - Object properties sorted strictly by UTF-16 code units (RFC 8785 Section 3.2.3).
/// - IEEE-754 numbers serialized using ECMAScript `Number::toString(x, 10)` rules (Section 3.2.2.3),
///   rejecting non-finite numbers and mapping `-0.0` to `"0"`.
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
/// - Omits non-required fields with default/empty values.
pub fn canonicalize_agent_card(card: &AgentCard) -> Result<String, A2aError> {
    let filtered = filter_agent_card_value(card)?;
    canonicalize_json_value(&filtered)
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
            // REQUIRED top-level fields: always preserve.
            "name"
            | "description"
            | "version"
            | "supportedInterfaces"
            | "defaultInputModes"
            | "defaultOutputModes"
            | "skills" => {
                let processed = match key.as_str() {
                    "supportedInterfaces" => filter_interfaces_json(val),
                    "skills" => filter_skills_json(val),
                    _ => val.clone(),
                };
                out.insert(key.clone(), processed);
            }
            // REQUIRED capabilities object: apply child field-presence rules.
            "capabilities" => {
                out.insert(key.clone(), filter_capabilities_json(val));
            }
            // Non-required map/repeated/message fields: omit null, empty array, empty object, or
            // default scalar values.
            "securitySchemes" | "securityRequirements" | "provider" => {
                if !is_default_non_required(val) {
                    out.insert(key.clone(), val.clone());
                }
            }
            // Explicit proto3 `optional string` (`documentationUrl`, `iconUrl`) and unknown
            // forward-compatible fields: include whenever present and non-null.
            _ => {
                if !val.is_null() {
                    out.insert(key.clone(), val.clone());
                }
            }
        }
    }
    canonicalize_json_value(&Value::Object(out))
}

fn filter_agent_card_value(card: &AgentCard) -> Result<Value, A2aError> {
    let mut obj = Map::new();
    // REQUIRED fields (always present even when empty).
    obj.insert("name".to_owned(), Value::String(card.name.clone()));
    obj.insert(
        "description".to_owned(),
        Value::String(card.description.clone()),
    );
    obj.insert("version".to_owned(), Value::String(card.version.clone()));
    obj.insert(
        "supportedInterfaces".to_owned(),
        Value::Array(
            card.supported_interfaces
                .iter()
                .map(filter_interface)
                .collect(),
        ),
    );
    obj.insert(
        "capabilities".to_owned(),
        filter_capabilities(&card.capabilities),
    );
    obj.insert(
        "defaultInputModes".to_owned(),
        Value::Array(
            card.default_input_modes
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    obj.insert(
        "defaultOutputModes".to_owned(),
        Value::Array(
            card.default_output_modes
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    obj.insert(
        "skills".to_owned(),
        Value::Array(
            card.skills
                .iter()
                .map(filter_skill)
                .collect::<Result<_, _>>()?,
        ),
    );

    // Explicitly-present `optional` fields (keep even when empty string).
    if let Some(doc_url) = &card.documentation_url {
        obj.insert(
            "documentationUrl".to_owned(),
            Value::String(doc_url.clone()),
        );
    }
    if let Some(icon_url) = &card.icon_url {
        obj.insert("iconUrl".to_owned(), Value::String(icon_url.clone()));
    }

    // Optional message / repeated / map fields (omit when unset/empty).
    if let Some(provider) = &card.provider {
        let mut prov_map = Map::new();
        prov_map.insert("url".to_owned(), Value::String(provider.url.clone()));
        prov_map.insert(
            "organization".to_owned(),
            Value::String(provider.organization.clone()),
        );
        obj.insert("provider".to_owned(), Value::Object(prov_map));
    }
    if !card.security_schemes.is_empty() {
        let val = serde_json::to_value(&card.security_schemes).map_err(|err| {
            A2aError::canonicalization(format!("failed serializing securitySchemes: {err}"))
        })?;
        obj.insert("securitySchemes".to_owned(), val);
    }
    if !card.security_requirements.is_empty() {
        let val = serde_json::to_value(&card.security_requirements).map_err(|err| {
            A2aError::canonicalization(format!("failed serializing securityRequirements: {err}"))
        })?;
        obj.insert("securityRequirements".to_owned(), val);
    }
    // `signatures` is intentionally excluded per A2A Section 8.4.1 rule 3.
    Ok(Value::Object(obj))
}

fn filter_interface(iface: &AgentInterface) -> Value {
    let mut obj = Map::new();
    obj.insert("url".to_owned(), Value::String(iface.url.clone()));
    obj.insert(
        "protocolBinding".to_owned(),
        Value::String(iface.protocol_binding.clone()),
    );
    obj.insert(
        "protocolVersion".to_owned(),
        Value::String(iface.protocol_version.clone()),
    );
    if let Some(tenant) = &iface.tenant {
        if !tenant.as_str().is_empty() {
            obj.insert(
                "tenant".to_owned(),
                Value::String(tenant.as_str().to_owned()),
            );
        }
    }
    Value::Object(obj)
}

fn filter_capabilities(caps: &AgentCapabilities) -> Value {
    let mut obj = Map::new();
    // Explicit `optional bool` fields are preserved whenever `Some(...)`, including `Some(false)`.
    if let Some(streaming) = caps.streaming {
        obj.insert("streaming".to_owned(), Value::Bool(streaming));
    }
    if let Some(push) = caps.push_notifications {
        obj.insert("pushNotifications".to_owned(), Value::Bool(push));
    }
    if let Some(extended) = caps.extended_agent_card {
        obj.insert("extendedAgentCard".to_owned(), Value::Bool(extended));
    }
    // Repeated `extensions` is NOT required -> omit when empty.
    if !caps.extensions.is_empty() {
        obj.insert(
            "extensions".to_owned(),
            Value::Array(caps.extensions.iter().map(filter_extension).collect()),
        );
    }
    Value::Object(obj)
}

fn filter_extension(ext: &AgentExtension) -> Value {
    let mut obj = Map::new();
    if !ext.uri.as_str().is_empty() {
        obj.insert("uri".to_owned(), Value::String(ext.uri.as_str().to_owned()));
    }
    if let Some(desc) = &ext.description {
        if !desc.is_empty() {
            obj.insert("description".to_owned(), Value::String(desc.clone()));
        }
    }
    if ext.required {
        obj.insert("required".to_owned(), Value::Bool(true));
    }
    if let Some(params) = &ext.params {
        let map: Map<String, Value> = params
            .iter()
            .map(|(key, val)| (key.clone(), val.clone()))
            .collect();
        obj.insert("params".to_owned(), Value::Object(map));
    }
    Value::Object(obj)
}

fn filter_skill(skill: &AgentSkill) -> Result<Value, A2aError> {
    let mut obj = Map::new();
    obj.insert("id".to_owned(), Value::String(skill.id.clone()));
    obj.insert("name".to_owned(), Value::String(skill.name.clone()));
    obj.insert(
        "description".to_owned(),
        Value::String(skill.description.clone()),
    );
    obj.insert(
        "tags".to_owned(),
        Value::Array(skill.tags.iter().cloned().map(Value::String).collect()),
    );
    if !skill.examples.is_empty() {
        obj.insert(
            "examples".to_owned(),
            Value::Array(skill.examples.iter().cloned().map(Value::String).collect()),
        );
    }
    if !skill.input_modes.is_empty() {
        obj.insert(
            "inputModes".to_owned(),
            Value::Array(
                skill
                    .input_modes
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    if !skill.output_modes.is_empty() {
        obj.insert(
            "outputModes".to_owned(),
            Value::Array(
                skill
                    .output_modes
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    if !skill.security_requirements.is_empty() {
        let val = serde_json::to_value(&skill.security_requirements).map_err(|err| {
            A2aError::canonicalization(format!(
                "failed serializing skill securityRequirements: {err}"
            ))
        })?;
        obj.insert("securityRequirements".to_owned(), val);
    }
    Ok(Value::Object(obj))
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
                if key == "tenant" && item.as_str().is_some_and(str::is_empty) {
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
                    "examples" | "inputModes" | "outputModes" | "securityRequirements" => {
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
        })
        .collect();
    Value::Array(filtered)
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

    // Rust's `{:e}` computes the exact shortest round-tripping decimal representation with
    // IEEE-754 round-to-even tie-breaking, identical to ECMAScript 262 §7.1.12.1.
    let scientific = format!("{positive:e}");
    let Some((mantissa, exp_str)) = scientific.split_once('e') else {
        return Err(A2aError::canonicalization(
            "unexpected float scientific format",
        ));
    };
    let exponent: i32 = exp_str.parse().map_err(|_err| {
        A2aError::canonicalization("failed parsing scientific exponent for RFC 8785")
    })?;

    let digits: String = mantissa.chars().filter(|ch| *ch != '.').collect();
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

fn write_canonical_number(num: &serde_json::Number, output: &mut String) -> Result<(), A2aError> {
    let float = num.as_f64().ok_or_else(|| {
        A2aError::canonicalization("JSON number cannot be represented as finite IEEE-754 double")
    })?;
    let formatted = format_es6_f64(float)?;
    output.push_str(&formatted);
    Ok(())
}
