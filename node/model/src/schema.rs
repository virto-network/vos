//! A chip's JSON schema, held to what is known to cost little before
//! anything compiles it.

use serde_json::{Map, Value};

/// The most bytes of a schema.
pub const SCHEMA: usize = 16 << 10;
/// How deep a schema nests, each reference followed.
pub const DEPTH: usize = 32;
/// How many schemas a schema is made of, each reference followed.
pub const PARTS: usize = 2_000;
/// The most a schema may count to: `minLength`, `maxItems` and their like.
pub const COUNT: u64 = 1_000;

/// Where a schema's named parts are.
const NAMED: &str = "#/$defs/";
/// What says nothing of an answer.
const ASIDE: [&str; 3] = ["title", "description", "$defs"];
const TYPES: [&str; 7] = [
    "object", "array", "string", "number", "integer", "boolean", "null",
];

/// `text` as a schema, if it says only what is known here, within the
/// bounds.
pub(crate) fn read(text: &str) -> Option<Value> {
    if text.len() > SCHEMA {
        return None;
    }
    let schema: Value = serde_json::from_str(text).ok()?;
    let empty = Map::new();
    let named = match schema.as_object()?.get("$defs") {
        Some(named) => named.as_object()?,
        None => &empty,
    };
    let mut walk = Walk { named, left: PARTS };
    // Those nothing refers to are read by the compiler too.
    let sound = named.values().all(|part| walk.is_sound(part, DEPTH, false));
    (sound && walk.is_sound(&schema, DEPTH, true)).then_some(schema)
}

struct Walk<'a> {
    named: &'a Map<String, Value>,
    /// How many schemas may still come.
    left: usize,
}

impl Walk<'_> {
    /// Whether `schema` and all it refers to is known, `depth` deep at the
    /// most. One that refers to itself is deeper than any.
    fn is_sound(&mut self, schema: &Value, depth: usize, root: bool) -> bool {
        let (Some(depth), Some(left)) = (depth.checked_sub(1), self.left.checked_sub(1)) else {
            return false;
        };
        self.left = left;
        let Some(fields) = schema.as_object() else {
            return false;
        };
        // What stands beside these would have to hold together with each.
        let beside = |others: &[&str]| {
            let known = |key: &String| others.contains(&key.as_str());
            let aside = |key: &String| ASIDE.contains(&key.as_str());
            fields.keys().all(|key| known(key) || aside(key))
        };
        fields.iter().all(|(key, value)| match key.as_str() {
            "title" | "description" => value.is_string(),
            "$defs" => root,
            "$ref" => {
                let name = value.as_str().and_then(|to| to.strip_prefix(NAMED));
                // A name with these is one written otherwise.
                let name = name.filter(|name| !name.contains(['/', '~', '%']));
                let part = name.and_then(|name| self.named.get(name));
                beside(&["$ref"]) && part.is_some_and(|part| self.is_sound(part, depth, false))
            }
            "anyOf" => beside(&["anyOf"]) && some(value, |one| self.is_sound(one, depth, false)),
            "enum" => beside(&["enum", "type"]) && some(value, is_plain),
            "const" => beside(&["const", "type"]) && is_plain(value),
            "type" => is_type(value) || some(value, is_type),
            "properties" => value.as_object().is_some_and(|properties| {
                let mut parts = properties.values();
                parts.all(|part| self.is_sound(part, depth, false))
            }),
            "required" => value
                .as_array()
                .is_some_and(|names| names.iter().all(Value::is_string)),
            "additionalProperties" => value.is_boolean() || self.is_sound(value, depth, false),
            "items" => self.is_sound(value, depth, false),
            "minLength" | "maxLength" | "minItems" | "maxItems" => {
                value.as_u64().is_some_and(|count| count <= COUNT)
            }
            "minimum" | "maximum" => is_moderate(value),
            _ => false,
        })
    }
}

/// Whether `value` is a list, not empty, of what `is` holds for.
fn some(value: &Value, mut is: impl FnMut(&Value) -> bool) -> bool {
    let list = value.as_array().filter(|list| !list.is_empty());
    list.is_some_and(|list| list.iter().all(&mut is))
}

fn is_type(value: &Value) -> bool {
    value.as_str().is_some_and(|name| TYPES.contains(&name))
}

/// Whether `value` holds no others, and is no number of many digits.
fn is_plain(value: &Value) -> bool {
    match value {
        Value::Array(_) | Value::Object(_) => false,
        Value::Number(_) => is_moderate(value),
        _ => true,
    }
}

/// Whether `value` is a number that is written in few digits: 0, or from a
/// millionth to what a float still counts by ones.
fn is_moderate(value: &Value) -> bool {
    let moderate = |size: f64| size == 0.0 || (1e-6..=9e15).contains(&size);
    value.as_f64().is_some_and(|number| moderate(number.abs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_schema_says_what_is_known() {
        for right in [
            "{}",
            r#"{"type": "string", "minLength": 1, "maxLength": 1000, "title": "a"}"#,
            r#"{"type": ["integer", "null"], "minimum": -5, "maximum": 0.25}"#,
            r#"{"type": "string", "enum": ["a", "b"]}"#,
            r#"{"const": 7, "description": "seven"}"#,
            r#"{"anyOf": [{"type": "null"}, {"type": "array", "items": {"type": "boolean"}}]}"#,
            // Names are the chip's.
            r#"{"type": "object", "required": ["pattern"], "additionalProperties": false,
                "properties": {"pattern": {"type": "boolean"}, "$ref": {"type": "null"}}}"#,
            r##"{"$defs": {"a": {"type": "null"}, "b": {"$ref": "#/$defs/a"}},
                "properties": {"a": {"$ref": "#/$defs/a"}, "b": {"$ref": "#/$defs/b"}}}"##,
        ] {
            assert!(read(right).is_some(), "{right}");
        }
        for wrong in [
            "",
            "{",
            "true",
            "[]",
            r#"{"maxLength": 1001}"#,
            r#"{"maxLength": 1e300}"#,
            r#"{"maxLength": "2"}"#,
            r#"{"minItems": -1}"#,
            r#"{"maximum": 1e16}"#,
            r#"{"minimum": 1e-300}"#,
            r#"{"enum": []}"#,
            r#"{"enum": [["a"]]}"#,
            r#"{"enum": ["a"], "maxLength": 3}"#,
            r#"{"type": "text"}"#,
            r#"{"type": []}"#,
            r#"{"items": true}"#,
            r#"{"properties": {"a": 1}}"#,
            r#"{"anyOf": [{}], "type": "null"}"#,
            r#"{"properties": {"a": {"$defs": {}}}}"#,
            r##"{"$ref": "#"}"##,
            r##"{"$ref": "#/$defs/a"}"##,
            r##"{"$ref": "#/$defs/a%62", "$defs": {"a%62": {}}}"##,
            r##"{"$ref": "#/$defs/a", "type": "null", "$defs": {"a": {}}}"##,
            r#"{"$ref": "https://example.com/schema.json"}"#,
        ] {
            assert!(read(wrong).is_none(), "{wrong}");
        }
        for unknown in [
            r#""pattern": "a""#,
            r#""patternProperties": {"a": {}}"#,
            r#""multipleOf": 3"#,
            r#""format": "date""#,
            r#""allOf": [{}]"#,
            r#""oneOf": [{}]"#,
            r#""prefixItems": [{}]"#,
            r#""x-guidance": {}"#,
            r#""other": 1"#,
        ] {
            assert!(read(&format!("{{{unknown}}}")).is_none(), "{unknown}");
            for inner in [
                format!(r#"{{"items": {{{unknown}}}}}"#),
                format!(r#"{{"additionalProperties": {{{unknown}}}}}"#),
                format!(r#"{{"$defs": {{"a": {{{unknown}}}}}}}"#),
            ] {
                assert!(read(&inner).is_none(), "{inner}");
            }
        }
    }

    #[test]
    fn a_schema_is_bounded() {
        let long = format!(r#"{{"title": "{}"}}"#, "a".repeat(SCHEMA));
        assert!(read(&long).is_none());
        let nested = |depth| r#"{"items":"#.repeat(depth - 1) + "{}" + &"}".repeat(depth - 1);
        assert!(read(&nested(DEPTH)).is_some());
        assert!(read(&nested(DEPTH + 1)).is_none());
        // Past what the parser itself recurses.
        assert!(read(&nested(2_000)).is_none());
        // By reference, each part deeper, and the last of them `end`.
        let chain = |parts: usize, end: &str| {
            let part = |at| format!(r##""a{at}": {{"$ref": "#/$defs/a{}"}}"##, at + 1);
            let parts: Vec<_> = (1..parts).map(part).chain([end.to_string()]).collect();
            format!(
                r##"{{"$ref": "#/$defs/a1", "$defs": {{{}}}}}"##,
                parts.join(", ")
            )
        };
        assert!(read(&chain(DEPTH - 1, r#""a31": {}"#)).is_some());
        assert!(read(&chain(DEPTH, r#""a32": {}"#)).is_none());
        // Back to where it came from.
        assert!(read(&chain(3, r##""a3": {"$ref": "#/$defs/a1"}"##)).is_none());
        // Twice as many parts at each step.
        let pair = |at: usize| {
            let next = format!(r##"{{"$ref": "#/$defs/a{}"}}"##, at + 1);
            format!(r#""a{at}": {{"anyOf": [{next}, {next}]}}"#)
        };
        let pairs = |steps: usize| {
            let steps: Vec<_> = (1..steps).map(pair).collect();
            format!(
                r##"{{"$ref": "#/$defs/a1", "$defs": {{{}, "a{}": {{}}}}}}"##,
                steps.join(", "),
                steps.len() + 1
            )
        };
        assert!(read(&pairs(6)).is_some());
        assert!(read(&pairs(12)).is_none());
    }
}
