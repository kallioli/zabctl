//! Shared helpers for all subcommands: name resolution, list parsing, secret input, dry runs.

pub mod config;
pub mod group;
pub mod host;
pub mod macros;
pub mod maint;
pub mod monitor;
pub mod proxy;
pub mod template;
pub mod user;

use crate::client::{Client, Error, Result};
use serde_json::{json, Value};
use std::io::Read;

pub use crate::output::s;

pub fn arr(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

pub fn field<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    arr(v.get(key).unwrap_or(&Value::Null))
}

pub fn names_of(v: &Value, list: &str, key: &str) -> String {
    field(v, list)
        .iter()
        .map(|x| s(x, key))
        .collect::<Vec<_>>()
        .join(",")
}

/// Comma-separated argument to a clean list.
pub fn split(v: &str) -> Vec<String> {
    v.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

pub fn split_opt(v: &Option<String>) -> Vec<String> {
    v.as_deref().map(split).unwrap_or_default()
}

/// A Zabbix object type that can be named on the command line.
pub struct Kind {
    pub method: &'static str,
    pub id: &'static str,
    /// Exact-match fields tried in order; the first one is the display name.
    pub fields: &'static [&'static str],
    pub label: &'static str,
}

pub const HOST: Kind = Kind {
    method: "host.get",
    id: "hostid",
    fields: &["host", "name"],
    label: "host",
};
pub const TEMPLATE: Kind = Kind {
    method: "template.get",
    id: "templateid",
    fields: &["host", "name"],
    label: "template",
};
pub const HOSTGROUP: Kind = Kind {
    method: "hostgroup.get",
    id: "groupid",
    fields: &["name"],
    label: "host group",
};
pub const TEMPLATEGROUP: Kind = Kind {
    method: "templategroup.get",
    id: "groupid",
    fields: &["name"],
    label: "template group",
};
pub const USERGROUP: Kind = Kind {
    method: "usergroup.get",
    id: "usrgrpid",
    fields: &["name"],
    label: "user group",
};
pub const USER: Kind = Kind {
    method: "user.get",
    id: "userid",
    fields: &["username"],
    label: "user",
};
pub const PROXY: Kind = Kind {
    method: "proxy.get",
    id: "proxyid",
    fields: &["name"],
    label: "proxy",
};
pub const PROXYGROUP: Kind = Kind {
    method: "proxygroup.get",
    id: "proxy_groupid",
    fields: &["name"],
    label: "proxy group",
};
pub const MEDIATYPE: Kind = Kind {
    method: "mediatype.get",
    id: "mediatypeid",
    fields: &["name"],
    label: "media type",
};
pub const ROLE: Kind = Kind {
    method: "role.get",
    id: "roleid",
    fields: &["name"],
    label: "role",
};

#[derive(Clone, Debug, PartialEq)]
pub struct Obj {
    pub id: String,
    pub name: String,
}

fn is_id(t: &str) -> bool {
    !t.is_empty() && t.chars().all(|c| c.is_ascii_digit())
}

/// Resolves names, numeric IDs and `*` wildcards. Every token must match at least one object.
pub fn resolve(c: &Client, k: &Kind, tokens: &[String]) -> Result<Vec<Obj>> {
    let name_f = k.fields[0];
    let mut out: Vec<Obj> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let push = |out: &mut Vec<Obj>, v: &Value| {
        let o = Obj {
            id: s(v, k.id),
            name: s(v, name_f),
        };
        if !out.contains(&o) {
            out.push(o);
        }
    };
    let output = json!([k.id, name_f]);

    let ids: Vec<&String> = tokens.iter().filter(|t| is_id(t)).collect();
    let mut by_id: Vec<Value> = Vec::new();
    if !ids.is_empty() {
        let r = c.call(
            k.method,
            json!({"output": output, format!("{}s", k.id): ids}),
        )?;
        by_id = arr(&r).to_vec();
    }

    for t in tokens {
        // A numeric token is an ID when one exists; otherwise it is tried as a name.
        if let Some(v) = by_id.iter().find(|v| s(v, k.id) == *t) {
            push(&mut out, v);
            continue;
        }
        if t.contains('*') {
            let r = c.call(
                k.method,
                json!({"output": output, "search": {name_f: t}, "searchWildcardsEnabled": true}),
            )?;
            if arr(&r).is_empty() {
                missing.push(t.clone());
            }
            arr(&r).iter().for_each(|v| push(&mut out, v));
            continue;
        }
        let mut hit = false;
        for f in k.fields {
            let r = c.call(k.method, json!({"output": output, "filter": {*f: [t]}}))?;
            if !arr(&r).is_empty() {
                arr(&r).iter().for_each(|v| push(&mut out, v));
                hit = true;
                break;
            }
        }
        if !hit {
            missing.push(t.clone());
        }
    }
    if !missing.is_empty() {
        return Err(Error::NotFound(format!(
            "{} {}",
            k.label,
            missing.join(",")
        )));
    }
    Ok(out)
}

/// Exactly one object.
pub fn resolve_one(c: &Client, k: &Kind, token: &str) -> Result<Obj> {
    let mut v = resolve(c, k, &[token.to_string()])?;
    if v.len() != 1 {
        return Err(Error::Config(format!(
            "'{token}' matches {} {}s, give one exact name",
            v.len(),
            k.label
        )));
    }
    Ok(v.remove(0))
}

pub fn resolve_list(c: &Client, k: &Kind, list: &str) -> Result<Vec<Obj>> {
    resolve(c, k, &split(list))
}

pub fn ids(objs: &[Obj]) -> Vec<String> {
    objs.iter().map(|o| o.id.clone()).collect()
}

pub fn names(objs: &[Obj]) -> String {
    objs.iter()
        .map(|o| o.name.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// `[{"hostid": "1"}, ...]` as many mass* methods expect.
pub fn id_objs(key: &str, objs: &[Obj]) -> Value {
    Value::Array(objs.iter().map(|o| json!({ key: o.id })).collect())
}

/// Same change on many hosts. host.massupdate is gone in Zabbix 8.0; host.update with an
/// array works on every supported version.
pub fn hosts_update(c: &Client, hosts: &[Obj], extra: &Value) -> Result<()> {
    let list: Vec<Value> = hosts
        .iter()
        .map(|h| {
            let mut o = json!({"hostid": h.id});
            if let (Some(om), Some(em)) = (o.as_object_mut(), extra.as_object()) {
                om.extend(em.clone());
            }
            o
        })
        .collect();
    c.call("host.update", Value::Array(list))?;
    Ok(())
}

/// Secret input without putting the value on the command line:
/// `-` reads one line from stdin, `env:NAME` reads a variable, anything else is literal.
pub fn secret_value(v: &str) -> Result<String> {
    if v == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| Error::Config(format!("cannot read stdin: {e}")))?;
        let line = buf.strip_suffix('\n').unwrap_or(&buf);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            return Err(Error::Config("empty value on stdin".into()));
        }
        return Ok(line.to_string());
    }
    if let Some(var) = v.strip_prefix("env:") {
        return std::env::var(var)
            .ok()
            .filter(|x| !x.is_empty())
            .ok_or_else(|| Error::Config(format!("{var} is not set")));
    }
    Ok(v.to_string())
}

/// Random password with lower, upper, digit and symbol characters, never printed.
pub fn random_password() -> Result<String> {
    let mut buf = [0u8; 32];
    // OS random source on Linux, macOS and Windows.
    getrandom::fill(&mut buf).map_err(|e| Error::Config(format!("no random source: {e}")))?;
    const SETS: [&[u8]; 4] = [
        b"abcdefghijkmnpqrstuvwxyz",
        b"ABCDEFGHJKLMNPQRSTUVWXYZ",
        b"23456789",
        b"#%+=@^_",
    ];
    let all: Vec<u8> = SETS.concat();
    let mut p: Vec<u8> = buf[..24]
        .iter()
        .map(|b| all[*b as usize % all.len()])
        .collect();
    for (i, set) in SETS.iter().enumerate() {
        p[i * 5] = set[buf[24 + i] as usize % set.len()];
    }
    Ok(String::from_utf8(p).unwrap_or_default())
}

/// Prints what a write would do and tells the caller to stop.
pub fn dry(dry_run: bool, what: &str) -> bool {
    if dry_run {
        println!("dry-run\t{what}");
    }
    dry_run
}

pub fn ok(parts: &[(&str, String)]) {
    let mut line = String::from("ok");
    for (k, v) in parts {
        line.push('\t');
        line.push_str(k);
        line.push('=');
        line.push_str(&crate::output::clean(v, 400));
    }
    println!("{line}");
}

/// Clap value parser built from a checking function, so that a bad value is a usage error
/// (exit 2, before any API call) with the same message. The value stays a string.
pub fn valid<T: 'static>(
    f: fn(&str) -> Result<T>,
) -> impl Fn(&str) -> std::result::Result<String, String> + Clone + Send + Sync + 'static {
    move |v: &str| {
        f(v).map(|_| v.to_string())
            .map_err(|e| e.detail().to_string())
    }
}

pub fn on_off(v: &str) -> Result<bool> {
    match v.to_ascii_lowercase().as_str() {
        "on" | "1" | "yes" | "true" | "enabled" => Ok(true),
        "off" | "0" | "no" | "false" | "disabled" => Ok(false),
        _ => Err(Error::Config(format!("expected on or off, got '{v}'"))),
    }
}

/// Merges rights `{id, permission}` into an existing list. `None` removes the group.
pub fn merge_rights(existing: &[Value], group_ids: &[String], perm: Option<u8>) -> Value {
    let mut out: Vec<Value> = existing
        .iter()
        .filter(|r| !group_ids.contains(&s(r, "id")))
        .map(|r| json!({"id": s(r, "id"), "permission": s(r, "permission").parse::<u8>().unwrap_or(0)}))
        .collect();
    if let Some(p) = perm {
        out.extend(group_ids.iter().map(|g| json!({"id": g, "permission": p})));
    }
    Value::Array(out)
}

/// deny, ro, rw, none (remove).
pub fn permission(v: &str) -> Result<Option<u8>> {
    match v.to_ascii_lowercase().as_str() {
        "deny" | "0" => Ok(Some(0)),
        "ro" | "read" | "2" => Ok(Some(2)),
        "rw" | "write" | "3" => Ok(Some(3)),
        "none" | "remove" => Ok(None),
        _ => Err(Error::Config(format!(
            "permission '{v}' must be deny, ro, rw or none"
        ))),
    }
}

pub fn perm_label(v: &str) -> &'static str {
    match v {
        "0" => "deny",
        "2" => "ro",
        "3" => "rw",
        _ => "?",
    }
}

/// Gives user groups a permission on host or template groups, keeping their other rights.
pub fn grant(
    c: &Client,
    usergroups: &[Obj],
    rights_key: &str,
    group_ids: &[String],
    perm: Option<u8>,
) -> Result<()> {
    let select = if rights_key == "hostgroup_rights" {
        "selectHostGroupRights"
    } else {
        "selectTemplateGroupRights"
    };
    for ug in usergroups {
        let r = c.call(
            "usergroup.get",
            json!({"usrgrpids": [ug.id], "output": ["usrgrpid"], select: ["id", "permission"]}),
        )?;
        let cur = arr(&r)
            .first()
            .map(|g| field(g, rights_key).to_vec())
            .unwrap_or_default();
        c.call(
            "usergroup.update",
            json!({"usrgrpid": ug.id, rights_key: merge_rights(&cur, group_ids, perm)}),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_merge_keeps_others() {
        let cur = vec![
            json!({"id": "1", "permission": "2"}),
            json!({"id": "5", "permission": "3"}),
        ];
        assert_eq!(
            merge_rights(&cur, &["5".into(), "9".into()], Some(2)),
            json!([{"id": "1", "permission": 2}, {"id": "5", "permission": 2}, {"id": "9", "permission": 2}])
        );
        assert_eq!(
            merge_rights(&cur, &["1".into()], None),
            json!([{"id": "5", "permission": 3}])
        );
    }

    #[test]
    fn passwords_have_all_classes() {
        let p = random_password().unwrap();
        assert_eq!(p.len(), 24);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| "#%+=@^_".contains(c)));
    }

    #[test]
    fn splitting() {
        assert_eq!(split(" a, b,,c "), vec!["a", "b", "c"]);
        assert!(on_off("on").unwrap());
        assert!(permission("bogus").is_err());
    }
}
