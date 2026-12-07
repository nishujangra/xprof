// Copyright (C) 2026 Nishant <ndjangra1027@gmail.com>

//! Minimal JSON object rendering.
//!
//! Flat objects with string-valued fields, written by hand: xprof has no
//! `serde` dependency, and a label/value report does not need one.

/// Render `fields` as a single flat JSON object, in the given order.
pub fn write_object(fields: &[(&str, &str)]) -> String {
    format!("{}\n", object(fields))
}

/// Render `rows` as a JSON array of flat objects, one per row, each with the
/// same `keys` in the given order. No rows renders as `[]`.
pub fn write_array(keys: &[&str], rows: &[Vec<String>]) -> String {
    let objects: Vec<String> = rows
        .iter()
        .map(|row| {
            let fields: Vec<(&str, &str)> = keys
                .iter()
                .zip(row)
                .map(|(key, value)| (*key, value.as_str()))
                .collect();
            object(&fields)
        })
        .collect();

    format!("[{}]\n", objects.join(","))
}

fn object(fields: &[(&str, &str)]) -> String {
    let body: Vec<String> = fields
        .iter()
        .map(|(key, value)| format!("\"{}\":\"{}\"", escape(key), escape(value)))
        .collect();

    format!("{{{}}}", body.join(","))
}

/// Escape the characters that would otherwise break a JSON string: quotes,
/// backslashes, and control characters (program names come straight from the
/// kernel and are not guaranteed to be printable).
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_fields_in_order() {
        let out = write_object(&[("mode", "native"), ("id", "142")]);
        assert_eq!(out, "{\"mode\":\"native\",\"id\":\"142\"}\n");
    }

    #[test]
    fn escapes_quotes_and_backslashes() {
        let out = write_object(&[("name", "weird\"name\\here")]);
        assert_eq!(out, "{\"name\":\"weird\\\"name\\\\here\"}\n");
    }

    #[test]
    fn renders_rows_as_array_of_objects() {
        let rows = vec![
            vec!["eth0".to_string(), "142".to_string()],
            vec!["eth1".to_string(), "143".to_string()],
        ];
        let out = write_array(&["interface", "id"], &rows);
        assert_eq!(
            out,
            "[{\"interface\":\"eth0\",\"id\":\"142\"},{\"interface\":\"eth1\",\"id\":\"143\"}]\n"
        );
    }

    #[test]
    fn renders_no_rows_as_empty_array() {
        assert_eq!(write_array(&["interface"], &[]), "[]\n");
    }
}
