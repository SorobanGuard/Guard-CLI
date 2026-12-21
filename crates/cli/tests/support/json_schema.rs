//! A small JSON Schema (draft-04) validator covering exactly the keywords the
//! vendored SARIF 2.1.0 schema uses (#1185).
//!
//! This lives in the tests rather than as a `jsonschema` dev-dependency because
//! that crate needs a newer Rust than the workspace MSRV (1.74) and pulls in a
//! large dependency tree. [`assert_supported`] fails loudly if a schema update
//! starts using a keyword or `pattern` this validator doesn't implement, so it
//! can never silently skip a rule.

use serde_json::Value;

/// Keywords that constrain a value and are implemented below.
const VALIDATING: &[&str] = &[
    "$ref",
    "type",
    "enum",
    "properties",
    "additionalProperties",
    "required",
    "items",
    "minItems",
    "uniqueItems",
    "minimum",
    "maximum",
    "pattern",
    "anyOf",
    "oneOf",
];

/// Annotation-only keywords. `format` is optional to assert in draft-04 and is
/// not checked.
const ANNOTATIONS: &[&str] = &[
    "$schema",
    "id",
    "title",
    "description",
    "default",
    "definitions",
    "format",
];

/// The `pattern` values the vendored SARIF schema uses, each implemented by
/// hand so no regex engine is needed.
fn matches_pattern(pattern: &str, s: &str) -> bool {
    match pattern {
        // e.g. "1.2.3.4"
        r"[0-9]+(\.[0-9]+){3}" => contains_dotted_quad(s),
        // MIME type, e.g. "text/x-rust"
        "[^/]+/.+" => s
            .find('/')
            .is_some_and(|i| i > 0 && !s[..i].contains('/') && i + 1 < s.len()),
        // GUID, version nibble 1-5, variant 8/9/a/b
        "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$" => {
            is_guid(s)
        }
        // language, e.g. "en" or "en-US"
        "^[a-zA-Z]{2}(-[a-zA-Z]{2})?$" => {
            let b = s.as_bytes();
            (b.len() == 2 || (b.len() == 5 && b[2] == b'-'))
                && b.iter()
                    .enumerate()
                    .all(|(i, c)| i == 2 || c.is_ascii_alphabetic())
        }
        other => panic!("json_schema: unsupported pattern {other:?}; implement it in matches_pattern"),
    }
}

fn contains_dotted_quad(s: &str) -> bool {
    // Unanchored: any substring of the form N.N.N.N.
    let b = s.as_bytes();
    (0..b.len()).any(|start| {
        let mut i = start;
        for group in 0..4 {
            if group > 0 {
                if b.get(i) != Some(&b'.') {
                    return false;
                }
                i += 1;
            }
            let digits = b[i.min(b.len())..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
            if digits == 0 {
                return false;
            }
            i += digits;
        }
        true
    })
}

fn is_guid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    parts.len() == 5
        && parts
            .iter()
            .zip(lens)
            .all(|(p, n)| p.len() == n && p.bytes().all(|c| c.is_ascii_hexdigit()))
        && matches!(parts[2].as_bytes()[0], b'1'..=b'5')
        && matches!(
            parts[3].as_bytes()[0],
            b'8' | b'9' | b'a' | b'b' | b'A' | b'B'
        )
}

/// Panics if `schema` uses any keyword or pattern this validator doesn't know.
pub fn assert_supported(schema: &Value) {
    fn walk(v: &Value, keyword_position: bool) {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    if keyword_position {
                        assert!(
                            VALIDATING.contains(&k.as_str()) || ANNOTATIONS.contains(&k.as_str()),
                            "json_schema: unsupported keyword {k:?}"
                        );
                        match k.as_str() {
                            "properties" | "definitions" => {
                                for sub in child.as_object().expect("object").values() {
                                    walk(sub, true);
                                }
                            }
                            "pattern" => {
                                matches_pattern(child.as_str().expect("string pattern"), "");
                            }
                            "default" | "enum" => {}
                            _ => walk(child, true),
                        }
                    } else {
                        walk(child, true);
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|i| walk(i, true)),
            _ => {}
        }
    }
    walk(schema, true);
}

/// Validates `value` against `root` and returns every violation as
/// `"<json pointer>: <problem>"`. Empty means valid.
pub fn validate(root: &Value, value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    check(root, root, value, "", &mut errors);
    errors
}

fn resolve<'a>(root: &'a Value, reference: &str) -> &'a Value {
    let pointer = reference
        .strip_prefix('#')
        .unwrap_or_else(|| panic!("json_schema: only local $ref is supported, got {reference}"));
    root.pointer(pointer)
        .unwrap_or_else(|| panic!("json_schema: dangling $ref {reference}"))
}

fn type_matches(name: &str, v: &Value) -> bool {
    match name {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64() || v.as_f64().is_some_and(|f| f.fract() == 0.0),
        other => panic!("json_schema: unknown type {other:?}"),
    }
}

fn check(root: &Value, schema: &Value, v: &Value, at: &str, errors: &mut Vec<String>) {
    let Some(s) = schema.as_object() else { return };

    // Draft-04: siblings of $ref are ignored.
    if let Some(reference) = s.get("$ref").and_then(Value::as_str) {
        check(root, resolve(root, reference), v, at, errors);
        return;
    }

    if let Some(t) = s.get("type") {
        let ok = match t {
            Value::String(name) => type_matches(name, v),
            Value::Array(names) => names
                .iter()
                .any(|n| type_matches(n.as_str().unwrap_or(""), v)),
            _ => true,
        };
        if !ok {
            errors.push(format!("{at}: expected type {t}, got {v}"));
            return;
        }
    }

    if let Some(options) = s.get("enum").and_then(Value::as_array) {
        if !options.contains(v) {
            errors.push(format!(
                "{at}: {v} is not one of {}",
                Value::Array(options.clone())
            ));
        }
    }

    if let Some(n) = v.as_f64() {
        if let Some(min) = s.get("minimum").and_then(Value::as_f64) {
            if n < min {
                errors.push(format!("{at}: {n} is below the minimum {min}"));
            }
        }
        if let Some(max) = s.get("maximum").and_then(Value::as_f64) {
            if n > max {
                errors.push(format!("{at}: {n} is above the maximum {max}"));
            }
        }
    }

    if let (Some(text), Some(pattern)) = (v.as_str(), s.get("pattern").and_then(Value::as_str)) {
        if !matches_pattern(pattern, text) {
            errors.push(format!("{at}: {text:?} does not match {pattern:?}"));
        }
    }

    if let Some(items) = v.as_array() {
        if let Some(min) = s.get("minItems").and_then(Value::as_u64) {
            if (items.len() as u64) < min {
                errors.push(format!(
                    "{at}: {} items, at least {min} required",
                    items.len()
                ));
            }
        }
        if s.get("uniqueItems") == Some(&Value::Bool(true)) {
            for (i, a) in items.iter().enumerate() {
                if items[..i].contains(a) {
                    errors.push(format!("{at}/{i}: duplicate item in a uniqueItems array"));
                }
            }
        }
        if let Some(item_schema) = s.get("items") {
            for (i, item) in items.iter().enumerate() {
                check(root, item_schema, item, &format!("{at}/{i}"), errors);
            }
        }
    }

    if let Some(obj) = v.as_object() {
        let props = s.get("properties").and_then(Value::as_object);
        if let Some(required) = s.get("required").and_then(Value::as_array) {
            for name in required.iter().filter_map(Value::as_str) {
                if !obj.contains_key(name) {
                    errors.push(format!("{at}: missing required property {name:?}"));
                }
            }
        }
        for (key, child) in obj {
            let child_at = format!("{at}/{key}");
            if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                check(root, prop_schema, child, &child_at, errors);
            } else {
                match s.get("additionalProperties") {
                    Some(Value::Bool(false)) => {
                        errors.push(format!("{at}: property {key:?} is not allowed here"))
                    }
                    Some(extra @ Value::Object(_)) => check(root, extra, child, &child_at, errors),
                    _ => {}
                }
            }
        }
    }

    if let Some(options) = s.get("anyOf").and_then(Value::as_array) {
        if !options.iter().any(|o| validate_sub(root, o, v, at)) {
            errors.push(format!("{at}: matches none of the anyOf alternatives"));
        }
    }
    if let Some(options) = s.get("oneOf").and_then(Value::as_array) {
        let n = options
            .iter()
            .filter(|o| validate_sub(root, o, v, at))
            .count();
        if n != 1 {
            errors.push(format!(
                "{at}: matches {n} oneOf alternatives, expected exactly 1"
            ));
        }
    }
}

fn validate_sub(root: &Value, schema: &Value, v: &Value, at: &str) -> bool {
    let mut errs = Vec::new();
    check(root, schema, v, at, &mut errs);
    errs.is_empty()
}
