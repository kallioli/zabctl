//! Compact rendering. Zabbix text is untrusted: control characters are neutralized and long
//! fields truncated so one bad value cannot flood the agent's context.

use serde_json::{Map, Value};

pub const MAX_FIELD: usize = 160;

pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    let mut n = 0;
    for c in s.chars() {
        if n >= max {
            out.push('…');
            break;
        }
        match c {
            '\t' | '\n' | '\r' => out.push(' '),
            c if c.is_control() => continue,
            c => out.push(c),
        }
        n += 1;
    }
    out.trim().to_string()
}

/// String view of a JSON scalar as Zabbix returns it (numbers are usually strings).
pub fn s(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

pub struct Table {
    pub headers: Vec<&'static str>,
    pub rows: Vec<Vec<String>>,
}

impl Table {
    pub fn new(headers: &[&'static str]) -> Self {
        Table {
            headers: headers.to_vec(),
            rows: Vec::new(),
        }
    }

    pub fn push(&mut self, row: Vec<String>) {
        self.rows
            .push(row.into_iter().map(|c| clean(&c, MAX_FIELD)).collect());
    }

    pub fn print(&self, json: bool) {
        if json {
            for r in &self.rows {
                let mut m = Map::new();
                for (h, c) in self.headers.iter().zip(r) {
                    m.insert((*h).to_string(), Value::String(c.clone()));
                }
                println!("{}", Value::Object(m));
            }
        } else {
            println!("{}", self.headers.join("\t"));
            for r in &self.rows {
                println!("{}", r.join("\t"));
            }
        }
    }
}

/// Key/value block for a single object.
pub fn print_kv(pairs: &[(&str, String)], json: bool) {
    if json {
        let mut m = Map::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), Value::String(clean(v, 1000)));
        }
        println!("{}", Value::Object(m));
    } else {
        for (k, v) in pairs {
            println!("{k}\t{}", clean(v, 1000));
        }
    }
}

/// Tells the agent on stderr that a list hit its limit.
pub fn warn_truncated(len: usize, limit: usize) {
    if limit > 0 && len >= limit {
        eprintln!("zabctl: output limited to {limit} rows, raise --limit to see more");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_neutralizes_and_truncates() {
        assert_eq!(clean("a\tb\nc\u{1b}[31m", 100), "a b c[31m");
        assert_eq!(clean("abcdef", 3), "abc…");
    }
}
