//! User macros on hosts, templates and globally.

use super::{arr, names_of, ok, resolve_one, s, secret_value, HOST, TEMPLATE};
use crate::client::{Client, Error, Result};
use crate::output::{warn_truncated, Table};
use clap::{Args, Subcommand};
use serde_json::{json, Value};

#[derive(Args, Clone)]
#[group(required = true, multiple = false)]
pub struct Scope {
    /// Host macro.
    #[arg(long)]
    pub host: Option<String>,
    /// Template macro.
    #[arg(long)]
    pub template: Option<String>,
    /// Global macro.
    #[arg(long)]
    pub global: bool,
}

#[derive(Subcommand)]
pub enum MacroCommand {
    /// Macros of a host, a template, or global ones. Secret values are never returned.
    List {
        #[command(flatten)]
        scope: Scope,
    },
    /// Create or update a macro.
    Set {
        /// Macro name: {$NAME} or just NAME.
        name: String,
        /// Value; `-` reads it from stdin and `env:VAR` from a variable (use them for secrets).
        value: String,
        #[command(flatten)]
        scope: Scope,
        /// Store as a secret text macro (value hidden in Zabbix).
        #[arg(long, conflicts_with = "vault")]
        secret: bool,
        /// Store as a vault secret (the value is a vault path).
        #[arg(long)]
        vault: bool,
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete a macro.
    Delete {
        name: String,
        #[command(flatten)]
        scope: Scope,
    },
    /// Hosts (or templates with --templates) that define a macro, with its value.
    Find {
        name: String,
        #[arg(long)]
        templates: bool,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
    },
}

/// `NAME` or `$NAME` or `{$NAME}` to `{$NAME}`, upper-cased outside a context part.
pub fn normalize(name: &str) -> String {
    let n = name.trim();
    let inner = n
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim_start_matches('$');
    let (base, ctx) = match inner.split_once(':') {
        Some((b, c)) => (b.to_ascii_uppercase(), format!(":{c}")),
        None => (inner.to_ascii_uppercase(), String::new()),
    };
    format!("{{${base}{ctx}}}")
}

fn type_label(t: &str) -> &'static str {
    match t {
        "1" => "secret",
        "2" => "vault",
        _ => "text",
    }
}

fn owner(c: &Client, sc: &Scope) -> Result<Option<String>> {
    if let Some(h) = &sc.host {
        return Ok(Some(resolve_one(c, &HOST, h)?.id));
    }
    if let Some(t) = &sc.template {
        return Ok(Some(resolve_one(c, &TEMPLATE, t)?.id));
    }
    Ok(None)
}

fn existing(c: &Client, hostid: &Option<String>, macro_name: &str) -> Result<Option<Value>> {
    let r = match hostid {
        Some(id) => c.call("usermacro.get", json!({"hostids": [id], "filter": {"macro": macro_name}, "output": ["hostmacroid"]}))?,
        None => c.call("usermacro.get", json!({"globalmacro": true, "filter": {"macro": macro_name}, "output": ["globalmacroid"]}))?,
    };
    Ok(arr(&r).first().cloned())
}

pub fn run(c: &Client, cmd: &MacroCommand, json: bool) -> Result<()> {
    match cmd {
        MacroCommand::List { scope } => {
            let hostid = owner(c, scope)?;
            let p = match &hostid {
                Some(id) => {
                    json!({"hostids": [id], "output": ["macro", "value", "type", "description"]})
                }
                None => {
                    json!({"globalmacro": true, "output": ["macro", "value", "type", "description"]})
                }
            };
            let r = c.call("usermacro.get", p)?;
            let mut t = Table::new(&["macro", "value", "type", "description"]);
            for m in arr(&r) {
                t.push(vec![
                    s(m, "macro"),
                    s(m, "value"),
                    type_label(&s(m, "type")).into(),
                    s(m, "description"),
                ]);
            }
            t.print(json);
            Ok(())
        }
        MacroCommand::Set {
            name,
            value,
            scope,
            secret,
            vault,
            description,
        } => {
            let m = normalize(name);
            let hostid = owner(c, scope)?;
            let v = secret_value(value)?;
            let ty = if *secret {
                1
            } else if *vault {
                2
            } else {
                0
            };
            let mut fields = json!({"value": v, "type": ty});
            if let Some(d) = description {
                fields["description"] = json!(d);
            }
            let found = existing(c, &hostid, &m)?;
            let (method, mut p) = match (&hostid, &found) {
                (Some(_), Some(x)) => (
                    "usermacro.update",
                    json!({"hostmacroid": s(x, "hostmacroid")}),
                ),
                (Some(id), None) => ("usermacro.create", json!({"hostid": id, "macro": m})),
                (None, Some(x)) => (
                    "usermacro.updateglobal",
                    json!({"globalmacroid": s(x, "globalmacroid")}),
                ),
                (None, None) => ("usermacro.createglobal", json!({"macro": m})),
            };
            if let (Some(pm), Some(fm)) = (p.as_object_mut(), fields.as_object()) {
                pm.extend(fm.clone());
            }
            c.call(method, p)?;
            ok(&[
                ("macro", m),
                (
                    "action",
                    if found.is_some() {
                        "updated"
                    } else {
                        "created"
                    }
                    .into(),
                ),
            ]);
            Ok(())
        }
        MacroCommand::Delete { name, scope } => {
            let m = normalize(name);
            let hostid = owner(c, scope)?;
            let found =
                existing(c, &hostid, &m)?.ok_or_else(|| Error::NotFound(format!("macro {m}")))?;
            match &hostid {
                Some(_) => c.call("usermacro.delete", json!([s(&found, "hostmacroid")]))?,
                None => c.call(
                    "usermacro.deleteglobal",
                    json!([s(&found, "globalmacroid")]),
                )?,
            };
            ok(&[("deleted", m)]);
            Ok(())
        }
        MacroCommand::Find {
            name,
            templates,
            limit,
        } => {
            let m = normalize(name);
            let (select, key) = if *templates {
                ("selectTemplates", "templates")
            } else {
                ("selectHosts", "hosts")
            };
            let r = c.call(
                "usermacro.get",
                json!({"filter": {"macro": m}, "output": ["macro", "value", "type"], select: ["host"],
                       "templated": *templates, "limit": limit}),
            )?;
            let mut t = Table::new(&[
                if *templates { "template" } else { "host" },
                "macro",
                "value",
                "type",
            ]);
            for x in arr(&r) {
                t.push(vec![
                    names_of(x, key, "host"),
                    s(x, "macro"),
                    s(x, "value"),
                    type_label(&s(x, "type")).into(),
                ]);
            }
            t.print(json);
            warn_truncated(arr(&r).len(), *limit);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn macro_names() {
        assert_eq!(normalize("db_pass"), "{$DB_PASS}");
        assert_eq!(normalize("{$DB_PASS}"), "{$DB_PASS}");
        assert_eq!(normalize("$x:\"ctx\""), "{$X:\"ctx\"}");
    }
}
