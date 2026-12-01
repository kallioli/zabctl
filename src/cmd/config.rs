//! Configuration export/import, media types, batch mode.

use super::{
    arr, ok, resolve, s, split_opt, Kind, HOST, HOSTGROUP, MEDIATYPE, TEMPLATE, TEMPLATEGROUP,
};
use crate::client::{Client, Error, Result};
use crate::output::{warn_truncated, Table};
use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

const MAP: Kind = Kind {
    method: "map.get",
    id: "sysmapid",
    fields: &["name"],
    label: "map",
};
const IMAGE: Kind = Kind {
    method: "image.get",
    id: "imageid",
    fields: &["name"],
    label: "image",
};

/// (cli name, export option key, kind)
const TYPES: [(&str, &str, &Kind); 7] = [
    ("host_groups", "host_groups", &HOSTGROUP),
    ("template_groups", "template_groups", &TEMPLATEGROUP),
    ("hosts", "hosts", &HOST),
    ("templates", "templates", &TEMPLATE),
    ("maps", "maps", &MAP),
    ("images", "images", &IMAGE),
    ("media_types", "mediaTypes", &MEDIATYPE),
];

#[derive(Args)]
pub struct ExportArgs {
    /// Object type(s), repeatable: host_groups, template_groups, hosts, templates, maps, images, media_types.
    /// Default: all of them.
    #[arg(long = "type", value_parser = super::valid(export_type))]
    pub types: Vec<String>,
    /// Only these names, comma-separated (`*` allowed); requires exactly one --type.
    #[arg(long)]
    pub name: Option<String>,
    /// yaml, json or xml.
    #[arg(long, default_value = "yaml", value_parser = ["yaml", "json", "xml"])]
    pub format: String,
    /// Output directory; one file per object, under one folder per type.
    #[arg(long, default_value = "zabbix_export")]
    pub dir: PathBuf,
    /// Pretty-print JSON and XML.
    #[arg(long)]
    pub pretty: bool,
}

#[derive(Args)]
pub struct ImportArgs {
    /// Files or directories (searched recursively for .yaml, .yml, .json, .xml).
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Show what would change (configuration.importcompare), write nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Do not create objects that are missing.
    #[arg(long)]
    pub no_create_missing: bool,
    /// Do not update objects that exist.
    #[arg(long)]
    pub no_update_existing: bool,
    /// Delete items, triggers, graphs and other children absent from the file.
    #[arg(long)]
    pub delete_missing: bool,
    /// Keep going after a failed file.
    #[arg(long)]
    pub keep_going: bool,
}

#[derive(Subcommand)]
pub enum MediaCommand {
    /// List media types, sorted by name.
    List {
        #[arg(short = 'n', long, default_value_t = 100)]
        limit: usize,
    },
}

fn safe_name(n: &str) -> String {
    let s: String = n
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    s.trim_matches('_').chars().take(120).collect()
}

fn ext_format(p: &Path) -> Option<&'static str> {
    match p.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "yaml" | "yml" => Some("yaml"),
        "json" => Some("json"),
        "xml" => Some("xml"),
        _ => None,
    }
}

fn collect(p: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if p.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(p)
            .map_err(|e| Error::Config(format!("{}: {e}", p.display())))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        entries.sort();
        for e in entries {
            collect(&e, out)?;
        }
    } else if ext_format(p).is_some() {
        out.push(p.to_path_buf());
    } else if !p.exists() {
        return Err(Error::Config(format!("{} does not exist", p.display())));
    }
    Ok(())
}

/// Index in TYPES of an export type name (`host_groups`, `hostgroups`, `host-groups`).
fn export_type(t: &str) -> Result<usize> {
    TYPES
        .iter()
        .position(|(n, _, _)| *n == t || n.replace('_', "") == t.replace(['_', '-'], ""))
        .ok_or_else(|| Error::Config(format!("unknown --type '{t}'")))
}

pub fn export(c: &Client, a: &ExportArgs) -> Result<()> {
    let ext = match a.format.as_str() {
        "yaml" | "json" | "xml" => a.format.as_str(),
        _ => return Err(Error::Config("--format must be yaml, json or xml".into())),
    };
    let wanted: Vec<&(&str, &str, &Kind)> = if a.types.is_empty() {
        TYPES.iter().collect()
    } else {
        a.types
            .iter()
            .map(|t| export_type(t).map(|i| &TYPES[i]))
            .collect::<Result<_>>()?
    };
    if a.name.is_some() && wanted.len() != 1 {
        return Err(Error::Config("--name needs exactly one --type".into()));
    }
    let mut t = Table::new(&["type", "files", "dir"]);
    for (cli, key, kind) in wanted {
        let objs: Vec<(String, String)> = match &a.name {
            Some(n) => resolve(c, kind, &split_opt(&Some(n.clone())))?
                .into_iter()
                .map(|o| (o.id, o.name))
                .collect(),
            None => {
                let r = c.call(kind.method, json!({"output": [kind.id, kind.fields[0]]}))?;
                arr(&r)
                    .iter()
                    .map(|x| (s(x, kind.id), s(x, kind.fields[0])))
                    .collect()
            }
        };
        let dir = a.dir.join(cli);
        if !objs.is_empty() {
            std::fs::create_dir_all(&dir)
                .map_err(|e| Error::Config(format!("{}: {e}", dir.display())))?;
        }
        for (id, name) in &objs {
            let mut p = json!({"options": {*key: [id]}, "format": ext});
            if a.pretty && ext != "yaml" {
                p["prettyprint"] = json!(true);
            }
            let r = c.call("configuration.export", p)?;
            let body = r.as_str().unwrap_or("");
            let file = dir.join(format!("{}.{ext}", safe_name(name)));
            std::fs::write(&file, body)
                .map_err(|e| Error::Config(format!("{}: {e}", file.display())))?;
        }
        t.push(vec![
            cli.to_string(),
            objs.len().to_string(),
            dir.display().to_string(),
        ]);
    }
    t.print(false);
    Ok(())
}

fn rule(create: bool, update: Option<bool>, delete: Option<bool>) -> Value {
    let mut m = Map::new();
    m.insert("createMissing".into(), json!(create));
    if let Some(u) = update {
        m.insert("updateExisting".into(), json!(u));
    }
    if let Some(d) = delete {
        m.insert("deleteMissing".into(), json!(d));
    }
    Value::Object(m)
}

pub fn rules(create: bool, update: bool, delete: bool) -> Value {
    let cu = rule(create, Some(update), None);
    let cud = rule(create, Some(update), Some(delete));
    json!({
        "host_groups": cu, "template_groups": cu, "hosts": cu, "templates": cu,
        "maps": cu, "images": cu, "mediaTypes": cu,
        "templateLinkage": rule(create, None, Some(delete)),
        "templateDashboards": cud, "items": cud, "discoveryRules": cud, "triggers": cud,
        "graphs": cud, "httptests": cud, "valueMaps": cud,
    })
}

/// Counts of added, removed, updated objects per entity in an importcompare result.
fn summarize(v: &Value, prefix: &str, out: &mut Vec<Vec<String>>) {
    if let Some(m) = v.as_object() {
        for (k, x) in m {
            let added = x
                .get("added")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            let removed = x
                .get("removed")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            let updated = x.get("updated").and_then(Value::as_array);
            if added + removed + updated.map(Vec::len).unwrap_or(0) > 0 {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                out.push(vec![
                    path.clone(),
                    added.to_string(),
                    removed.to_string(),
                    updated.map(Vec::len).unwrap_or(0).to_string(),
                ]);
                for u in updated.into_iter().flatten() {
                    if let Some(after) = u.get("after") {
                        let name = after
                            .get("name")
                            .or_else(|| after.get("template"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let nested: Map<String, Value> = u
                            .as_object()
                            .map(|o| {
                                o.iter()
                                    .filter(|(k, _)| *k != "before" && *k != "after")
                                    .map(|(k, v)| (k.clone(), v.clone()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        summarize(&Value::Object(nested), &format!("{path}[{name}]"), out);
                    }
                }
            }
        }
    }
}

pub fn import(c: &Client, a: &ImportArgs) -> Result<()> {
    let mut files = Vec::new();
    for p in &a.paths {
        collect(p, &mut files)?;
    }
    if files.is_empty() {
        return Err(Error::Config(
            "no .yaml, .yml, .json or .xml file found".into(),
        ));
    }
    let r = rules(
        !a.no_create_missing,
        !a.no_update_existing,
        a.delete_missing,
    );
    let mut failed = 0;
    for f in &files {
        let source = std::fs::read_to_string(f)
            .map_err(|e| Error::Config(format!("{}: {e}", f.display())))?;
        let format = ext_format(f).unwrap_or("yaml");
        let method = if a.dry_run {
            "configuration.importcompare"
        } else {
            "configuration.import"
        };
        match c.call(
            method,
            json!({"format": format, "source": source, "rules": r}),
        ) {
            Ok(res) if a.dry_run => {
                let mut rows = Vec::new();
                summarize(&res, "", &mut rows);
                if rows.is_empty() {
                    println!("dry-run\t{}\tno change", f.display());
                }
                for row in rows {
                    println!(
                        "dry-run\t{}\t{}\tadded={}\tremoved={}\tupdated={}",
                        f.display(),
                        row[0],
                        row[1],
                        row[2],
                        row[3]
                    );
                }
            }
            Ok(_) => ok(&[("imported", f.display().to_string())]),
            Err(e) => {
                failed += 1;
                eprintln!("zabctl: {}: {e}", f.display());
                if !a.keep_going {
                    return Err(e);
                }
            }
        }
    }
    if failed > 0 {
        return Err(Error::Api(format!(
            "{failed} of {} files failed",
            files.len()
        )));
    }
    Ok(())
}

pub fn media(c: &Client, cmd: &MediaCommand, json: bool) -> Result<()> {
    match cmd {
        MediaCommand::List { limit } => {
            // Zabbix 8.0 only accepts sortfield "mediatypeid", so fetch everything (media
            // types are few) and sort by name here; limiting server side would cut the
            // wrong rows.
            let r = c.call(
                "mediatype.get",
                json!({"output": ["mediatypeid", "name", "type", "status"]}),
            )?;
            let mut list: Vec<&Value> = arr(&r).iter().collect();
            list.sort_by_cached_key(|m| (s(m, "name").to_lowercase(), s(m, "mediatypeid")));
            let total = list.len();
            let mut t = Table::new(&["id", "name", "type", "status"]);
            for m in list.into_iter().take(*limit) {
                let ty = match s(m, "type").as_str() {
                    "0" => "email".to_string(),
                    "1" => "script".to_string(),
                    "2" => "sms".to_string(),
                    "4" => "webhook".to_string(),
                    // Zabbix 8.0+
                    "5" => "push".to_string(),
                    o => format!("type {o}"),
                };
                t.push(vec![
                    s(m, "mediatypeid"),
                    s(m, "name"),
                    ty,
                    if s(m, "status") == "0" {
                        "enabled"
                    } else {
                        "disabled"
                    }
                    .into(),
                ]);
            }
            t.print(json);
            warn_truncated(total.min(*limit), if total > *limit { *limit } else { 0 });
            Ok(())
        }
    }
}

/// Shell-like split: spaces separate, single and double quotes group, backslash escapes.
pub fn shell_split(line: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut chars = line.chars();
    let mut quote: Option<char> = None;
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => cur.push(c),
            (Some(_), '\\') => cur.push(chars.next().unwrap_or('\\')),
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(ch);
                has = true;
            }
            (None, '\\') => {
                cur.push(chars.next().unwrap_or('\\'));
                has = true;
            }
            (None, c) if c.is_whitespace() => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, c) => {
                cur.push(c);
                has = true;
            }
        }
    }
    if quote.is_some() {
        return Err(Error::Config(format!("unclosed quote in: {line}")));
    }
    if has {
        out.push(cur);
    }
    Ok(out)
}

/// Runs each line of FILE as a zabctl command (without the leading `zabctl`), in order.
pub fn batch(file: &Path, keep_going: bool, global: &[String]) -> Result<()> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| Error::Config(format!("{}: {e}", file.display())))?;
    let exe = std::env::current_exe().map_err(|e| Error::Config(e.to_string()))?;
    let mut failed = 0;
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut args = shell_split(l)?;
        if args.first().map(|a| a == "zabctl").unwrap_or(false) {
            args.remove(0);
        }
        if args.first().map(|a| a == "batch").unwrap_or(false) {
            return Err(Error::Config(format!(
                "line {}: nested batch is not allowed",
                n + 1
            )));
        }
        let status = std::process::Command::new(&exe)
            .args(global)
            .args(&args)
            .status()
            .map_err(|e| Error::Config(e.to_string()))?;
        if !status.success() {
            failed += 1;
            eprintln!(
                "zabctl: line {} failed (exit {})",
                n + 1,
                status.code().unwrap_or(-1)
            );
            if !keep_going {
                return Err(Error::Api(format!("batch stopped at line {}", n + 1)));
            }
        }
    }
    if failed > 0 {
        return Err(Error::Api(format!("{failed} line(s) failed")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_like_a_shell() {
        assert_eq!(
            shell_split(r#"ack 12 -m "it's ok" --x 'a b'"#).unwrap(),
            vec!["ack", "12", "-m", "it's ok", "--x", "a b"]
        );
        assert_eq!(shell_split("a ''").unwrap(), vec!["a", ""]);
        assert!(shell_split("a 'b").is_err());
    }

    #[test]
    fn import_rules_shape() {
        let r = rules(true, true, false);
        assert_eq!(
            r["templateLinkage"],
            json!({"createMissing": true, "deleteMissing": false})
        );
        assert_eq!(
            r["hosts"],
            json!({"createMissing": true, "updateExisting": true})
        );
        assert_eq!(r["items"]["deleteMissing"], json!(false));
    }

    #[test]
    fn file_names() {
        assert_eq!(safe_name("Linux by Zabbix agent"), "Linux_by_Zabbix_agent");
        assert_eq!(safe_name("a/b"), "a_b");
    }
}
