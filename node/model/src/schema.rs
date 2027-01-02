//! A chip's JSON schema, bounded before anything compiles it.

use serde_json::Value;

/// The most bytes of a schema.
pub const SCHEMA: usize = 16 << 10;
/// How deep a schema's objects and lists may nest.
pub const DEPTH: usize = 32;
/// The most a schema may count to: `minLength`, `maxItems` and their like.
pub const COUNT: u64 = 1_000;

/// The keywords that count. A grammar holds a state or more for each step
/// of a count, so one alone could ask for any amount of memory.
const COUNTS: [&str; 8] = [
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "minProperties",
    "maxProperties",
    "minContains",
    "maxContains",
];

/// `text` as a schema within the bounds, or none.
pub(crate) fn read(text: &str) -> Option<Value> {
    if text.len() > SCHEMA {
        return None;
    }
    let schema: Value = serde_json::from_str(text).ok()?;
    // `x-guidance` sets the compiler's own options, which are not a chip's.
    let root = schema.as_object()?;
    (!root.contains_key("x-guidance") && bounded(&schema, DEPTH)).then_some(schema)
}

/// The keywords whose cost the compiler does not hold to its limits. Of
/// regular expressions that are to hold together it takes the product of what
/// each may go on with, before it looks at a limit: three hundred short ones
/// take all the memory there is. Ten multiples of numbers of five digits take
/// minutes.
fn is_boundless(key: &str, value: &Value) -> bool {
    match key {
        "patternProperties" => true,
        // A property may be called so, and is then a schema.
        "pattern" => value.is_string(),
        "multipleOf" => value.is_number(),
        _ => false,
    }
}

fn bounded(value: &Value, depth: usize) -> bool {
    let Some(depth) = depth.checked_sub(1) else {
        return !matches!(value, Value::Array(_) | Value::Object(_));
    };
    match value {
        Value::Array(values) => values.iter().all(|value| bounded(value, depth)),
        Value::Object(fields) => fields.iter().all(|(key, value)| {
            let counts = COUNTS.contains(&key.as_str()) && value.is_number();
            (!counts || value.as_f64().is_some_and(|count| count <= COUNT as f64))
                && !is_boundless(key, value)
                && bounded(value, depth)
        }),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_schema_is_a_bounded_object() {
        for right in [
            "{}",
            r#"{"type": "string", "maxLength": 1000}"#,
            r#"{"properties": {"maxItems": {"type": "boolean"}}}"#,
            r#"{"properties": {"pattern": {"type": "boolean"}}}"#,
        ] {
            assert!(read(right).is_some(), "{right}");
        }
        for wrong in [
            "",
            "{",
            "true",
            "[]",
            r#"{"x-guidance": {}}"#,
            r#"{"maxLength": 1001}"#,
            r#"{"maxLength": 1e300}"#,
            r#"{"items": {"minItems": 18446744073709551615}}"#,
            r#"{"anyOf": [{"minProperties": 1e9}]}"#,
            r#"{"items": {"type": "string", "pattern": "a"}}"#,
            r#"{"patternProperties": {"a": {}}}"#,
            r#"{"anyOf": [{"type": "integer", "multipleOf": 3}]}"#,
        ] {
            assert!(read(wrong).is_none(), "{wrong}");
        }
        let long = format!(r#"{{"title": "{}"}}"#, "a".repeat(SCHEMA));
        assert!(read(&long).is_none());
        let nested = |depth| format!("{}{}", r#"{"not":"#.repeat(depth), "0") + &"}".repeat(depth);
        assert!(read(&nested(DEPTH)).is_some());
        assert!(read(&nested(DEPTH + 1)).is_none());
        // Past what the parser itself recurses.
        assert!(read(&nested(2_000)).is_none());
    }
}
