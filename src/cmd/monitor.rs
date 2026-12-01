//! Monitoring: check, problems, events, items, history, acknowledge, raw API calls.

use super::{arr, field, names_of, resolve, resolve_one, s, split_opt, HOST, HOSTGROUP, TEMPLATE};
use crate::client::{Client, Error, Result};
use crate::output::{clean, print_kv, warn_truncated, Table};
use crate::time::{fmt_ts_str, now, parse_duration, parse_since};
use clap::Args;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;

const SEV: [&str; 6] = ["nc", "info", "warn", "avg", "high", "disaster"];

pub fn severity(s: &str) -> Result<u8> {
    let s = s.trim().to_ascii_lowercase();
    let n = match s.as_str() {
        "0" | "nc" | "not_classified" | "unclassified" => 0,
        "1" | "info" | "information" => 1,
        "2" | "warn" | "warning" => 2,
        "3" | "avg" | "average" => 3,
        "4" | "high" => 4,
        "5" | "disaster" => 5,
        _ => {
            return Err(Error::Config(format!(
                "unknown severity '{s}' (nc, info, warn, avg, high, disaster)"
            )))
        }
    };
    Ok(n)
}

/// `forever` (0) or a duration from now.
fn suppress_until(d: &str) -> Result<i64> {
    if d == "forever" {
        Ok(0)
    } else {
        Ok(now() + parse_duration(d)?)
    }
}

pub fn sev_label(v: &str) -> String {
    v.parse::<usize>()
        .ok()
        .and_then(|i| SEV.get(i))
        .map(|x| x.to_string())
        .unwrap_or_else(|| v.to_string())
}

fn ids_of(c: &Client, k: &super::Kind, list: &Option<String>) -> Result<Vec<String>> {
    let v = split_opt(list);
    if v.is_empty() {
        return Ok(vec![]);
    }
    Ok(super::ids(&resolve(c, k, &v)?))
}

#[derive(Args)]
pub struct ProblemsArgs {
    /// Host name(s), comma-separated; `*` wildcards allowed.
    #[arg(long)]
    pub host: Option<String>,
    /// Host group name(s), comma-separated.
    #[arg(long)]
    pub group: Option<String>,
    /// Minimum severity: nc, info, warn, avg, high, disaster (or 0 to 5).
    #[arg(long, value_parser = super::valid(severity))]
    pub severity: Option<String>,
    /// Only problems started within this window (30m, 6h, 2d) or after a time.
    #[arg(long, value_parser = super::valid(parse_since))]
    pub since: Option<String>,
    /// Text contained in the problem name.
    #[arg(short, long)]
    pub search: Option<String>,
    /// Only unacknowledged problems.
    #[arg(long, conflicts_with = "ack")]
    pub unack: bool,
    /// Only acknowledged problems.
    #[arg(long)]
    pub ack: bool,
    /// Include suppressed problems (hidden by default, as in the frontend).
    #[arg(long)]
    pub suppressed: bool,
    #[arg(short = 'n', long, default_value_t = 20)]
    pub limit: usize,
}

#[derive(Args)]
pub struct EventsArgs {
    /// Trigger ID(s), comma-separated.
    #[arg(long)]
    pub trigger: Option<String>,
    /// Host name(s), comma-separated.
    #[arg(long)]
    pub host: Option<String>,
    /// Host group name(s), comma-separated.
    #[arg(long)]
    pub group: Option<String>,
    /// Only events within this window (30m, 6h, 2d) or after a time.
    #[arg(long, value_parser = super::valid(parse_since))]
    pub since: Option<String>,
    #[arg(short = 'n', long, default_value_t = 10)]
    pub limit: usize,
}

#[derive(Args)]
pub struct ItemsArgs {
    /// Host name. Omit it to search all monitored hosts (then --search is required).
    #[arg(value_name = "HOST")]
    pub host_pos: Option<String>,
    /// Host name, same as the positional argument (as in `problems` and `events`).
    #[arg(long, conflicts_with = "host_pos")]
    pub host: Option<String>,
    /// Items of a template instead of a host.
    #[arg(long, conflicts_with_all = ["host", "host_pos"])]
    pub template: Option<String>,
    /// Search in item name and key; plain text means "contains", `*` makes it a whole-value pattern.
    #[arg(short, long)]
    pub search: Option<String>,
    /// Count hosts per distinct last value instead of listing items.
    #[arg(long)]
    pub group_values: bool,
    #[arg(short = 'n', long, default_value_t = 50)]
    pub limit: usize,
}

#[derive(Args)]
pub struct HistoryArgs {
    /// Item ID, or HOST:KEY (for example 'web01:system.cpu.load[all,avg1]').
    pub item: String,
    /// Window start: 30m, 6h, 2d, a Unix timestamp, or YYYY-MM-DDTHH:MMZ.
    #[arg(long, default_value = "1h", value_parser = super::valid(parse_since))]
    pub since: String,
    /// Print count, min, avg, max, first, last instead of the values.
    #[arg(long)]
    pub summary: bool,
    /// Use hourly trends (min, avg, max per hour) instead of raw history.
    #[arg(long)]
    pub trends: bool,
    #[arg(short = 'n', long, default_value_t = 50)]
    pub limit: usize,
}

#[derive(Args)]
pub struct AckArgs {
    /// Event ID(s) as shown by `zabctl problems` (trigger IDs with --trigger).
    #[arg(required = true)]
    pub ids: Vec<String>,
    /// The IDs are trigger IDs: act on the last problem event of each trigger.
    #[arg(long)]
    pub trigger: bool,
    /// Comment added to the event.
    #[arg(short, long)]
    pub message: Option<String>,
    /// Close the problem (the trigger must allow manual close).
    #[arg(long)]
    pub close: bool,
    /// New severity: nc, info, warn, avg, high, disaster.
    #[arg(long, value_parser = super::valid(severity))]
    pub severity: Option<String>,
    /// Suppress for a duration (2h, 1d) or `forever`.
    #[arg(long, conflicts_with = "unsuppress", value_parser = super::valid(suppress_until))]
    pub suppress: Option<String>,
    #[arg(long)]
    pub unsuppress: bool,
    /// Remove the acknowledgement instead of adding one.
    #[arg(long, conflicts_with = "no_ack")]
    pub unack: bool,
    /// Do not acknowledge, only apply the other changes.
    #[arg(long)]
    pub no_ack: bool,
}

#[derive(Args)]
pub struct CallArgs {
    /// API method, for example host.get or template.massadd.
    pub method: String,
    /// JSON params, or `-` to read them from stdin. Default `{}`.
    pub params: Option<String>,
    /// Do not add `limit: 100` to *.get calls.
    #[arg(long)]
    pub no_limit: bool,
}

pub fn check(c: &Client) -> Result<()> {
    let version = c.call("apiinfo.version", json!({}))?;
    let hosts = c.call("host.get", json!({"countOutput": true}))?;
    println!(
        "ok\tserver={}\tapi={}\thosts={}",
        c.host(),
        version.as_str().unwrap_or("?"),
        hosts
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| hosts.to_string())
    );
    Ok(())
}

/// Host names per trigger ID.
fn trigger_hosts(c: &Client, trigger_ids: BTreeSet<String>) -> Result<HashMap<String, String>> {
    let mut m = HashMap::new();
    if trigger_ids.is_empty() {
        return Ok(m);
    }
    let t = c.call(
        "trigger.get",
        json!({"triggerids": trigger_ids, "output": ["triggerid"], "selectHosts": ["host"]}),
    )?;
    for tr in arr(&t) {
        m.insert(s(tr, "triggerid"), names_of(tr, "hosts", "host"));
    }
    Ok(m)
}

pub fn problems(c: &Client, a: &ProblemsArgs, json: bool) -> Result<()> {
    let mut p = json!({
        "output": ["eventid", "objectid", "clock", "severity", "name", "acknowledged", "suppressed"],
        "sortfield": ["eventid"],
        "sortorder": "DESC",
        "limit": a.limit,
    });
    if let Some(sv) = &a.severity {
        let min = severity(sv)?;
        p["severities"] = json!((min..=5).collect::<Vec<u8>>());
    }
    if let Some(since) = &a.since {
        p["time_from"] = json!(parse_since(since)?);
    }
    if let Some(q) = &a.search {
        p["search"] = json!({"name": q});
        p["searchWildcardsEnabled"] = json!(q.contains('*'));
    }
    if a.unack {
        p["acknowledged"] = json!(false);
    }
    if a.ack {
        p["acknowledged"] = json!(true);
    }
    if !a.suppressed {
        p["suppressed"] = json!(false);
    }
    let hostids = ids_of(c, &HOST, &a.host)?;
    if !hostids.is_empty() {
        p["hostids"] = json!(hostids);
    }
    let groupids = ids_of(c, &HOSTGROUP, &a.group)?;
    if !groupids.is_empty() {
        p["groupids"] = json!(groupids);
    }
    let probs = c.call("problem.get", p)?;
    let list = arr(&probs);
    let hosts = trigger_hosts(c, list.iter().map(|x| s(x, "objectid")).collect())?;

    let mut t = Table::new(&["eventid", "time", "sev", "ack", "host", "problem"]);
    for x in list {
        let mut ack = if s(x, "acknowledged") == "1" {
            "yes"
        } else {
            "no"
        }
        .to_string();
        if s(x, "suppressed") == "1" {
            ack.push_str(",supp");
        }
        t.push(vec![
            s(x, "eventid"),
            fmt_ts_str(&s(x, "clock")),
            sev_label(&s(x, "severity")),
            ack,
            hosts.get(&s(x, "objectid")).cloned().unwrap_or_default(),
            s(x, "name"),
        ]);
    }
    t.print(json);
    warn_truncated(list.len(), a.limit);
    Ok(())
}

pub fn events(c: &Client, a: &EventsArgs, json: bool) -> Result<()> {
    let mut p = json!({
        "output": ["eventid", "clock", "value", "severity", "name", "acknowledged", "r_eventid"],
        "selectHosts": ["host"],
        "source": 0,
        "object": 0,
        "sortfield": ["clock", "eventid"],
        "sortorder": "DESC",
        "limit": a.limit,
    });
    let triggers = split_opt(&a.trigger);
    if !triggers.is_empty() {
        p["objectids"] = json!(triggers);
    }
    let hostids = ids_of(c, &HOST, &a.host)?;
    if !hostids.is_empty() {
        p["hostids"] = json!(hostids);
    }
    let groupids = ids_of(c, &HOSTGROUP, &a.group)?;
    if !groupids.is_empty() {
        p["groupids"] = json!(groupids);
    }
    if let Some(since) = &a.since {
        p["time_from"] = json!(parse_since(since)?);
    }
    let r = c.call("event.get", p)?;
    let mut t = Table::new(&["eventid", "time", "status", "sev", "ack", "host", "name"]);
    for e in arr(&r) {
        let status = if s(e, "value") == "1" {
            if s(e, "r_eventid") != "0" && !s(e, "r_eventid").is_empty() {
                "resolved"
            } else {
                "problem"
            }
        } else {
            "ok"
        };
        t.push(vec![
            s(e, "eventid"),
            fmt_ts_str(&s(e, "clock")),
            status.into(),
            sev_label(&s(e, "severity")),
            if s(e, "acknowledged") == "1" {
                "yes"
            } else {
                "no"
            }
            .into(),
            names_of(e, "hosts", "host"),
            s(e, "name"),
        ]);
    }
    t.print(json);
    warn_truncated(arr(&r).len(), a.limit);
    Ok(())
}

pub fn items(c: &Client, a: &ItemsArgs, json: bool) -> Result<()> {
    let mut p = json!({
        "output": ["itemid", "name", "key_", "lastvalue", "units", "lastclock"],
        "sortfield": "name",
        "limit": a.limit,
    });
    let host = a.host.as_ref().or(a.host_pos.as_ref());
    let all_hosts = host.is_none() && a.template.is_none();
    if let Some(h) = host {
        p["hostids"] = json!([resolve_one(c, &HOST, h)?.id]);
        p["filter"] = json!({"status": 0});
    } else if let Some(tp) = &a.template {
        p["templateids"] = json!([resolve_one(c, &TEMPLATE, tp)?.id]);
    } else {
        if a.search.is_none() {
            return Err(Error::Config(
                "give a host, --template, or --search to look across all hosts".into(),
            ));
        }
        p["monitored"] = json!(true);
        p["selectHosts"] = json!(["host"]);
    }
    if let Some(q) = &a.search {
        p["search"] = json!({"name": q, "key_": q});
        p["searchByAny"] = json!(true);
        p["searchWildcardsEnabled"] = json!(q.contains('*'));
    }
    if a.group_values {
        p["limit"] = json!(10_000);
    }
    let r = c.call("item.get", p)?;
    let list = arr(&r);
    if a.group_values {
        let mut by: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for i in list {
            let who = if all_hosts {
                names_of(i, "hosts", "host")
            } else {
                s(i, "key_")
            };
            by.entry(clean(&s(i, "lastvalue"), 60))
                .or_default()
                .push(who);
        }
        let mut rows: Vec<(String, Vec<String>)> = by.into_iter().collect();
        rows.sort_by_key(|x| std::cmp::Reverse(x.1.len()));
        let mut t = Table::new(&["value", "count", "examples"]);
        for (v, w) in rows.iter().take(a.limit) {
            t.push(vec![
                v.clone(),
                w.len().to_string(),
                w.iter().take(5).cloned().collect::<Vec<_>>().join(","),
            ]);
        }
        t.print(json);
        warn_truncated(
            rows.len().min(a.limit),
            if rows.len() > a.limit { a.limit } else { 0 },
        );
        return Ok(());
    }
    let mut t = if all_hosts {
        Table::new(&["itemid", "host", "key", "name", "last", "units", "time"])
    } else {
        Table::new(&["itemid", "key", "name", "last", "units", "time"])
    };
    for i in list {
        let mut row = vec![s(i, "itemid")];
        if all_hosts {
            row.push(names_of(i, "hosts", "host"));
        }
        row.extend([
            s(i, "key_"),
            s(i, "name"),
            clean(&s(i, "lastvalue"), 60),
            s(i, "units"),
            fmt_ts_str(&s(i, "lastclock")),
        ]);
        t.push(row);
    }
    t.print(json);
    warn_truncated(list.len(), a.limit);
    Ok(())
}

fn find_item(c: &Client, spec: &str) -> Result<Value> {
    let fields = json!(["itemid", "name", "key_", "value_type", "units"]);
    let r = if spec.chars().all(|ch| ch.is_ascii_digit()) {
        c.call("item.get", json!({"itemids": [spec], "output": fields}))?
    } else {
        let (host, key) = spec.split_once(':').ok_or_else(|| {
            Error::Config(format!("item '{spec}' must be an item ID or HOST:KEY"))
        })?;
        let hid = resolve_one(c, &HOST, host)?.id;
        c.call(
            "item.get",
            json!({"hostids": [hid], "filter": {"key_": key}, "output": fields}),
        )?
    };
    arr(&r)
        .first()
        .cloned()
        .ok_or_else(|| Error::NotFound(format!("item {spec}")))
}

fn fmt_num(x: f64) -> String {
    if x.fract() == 0.0 && x.abs() < 1e15 {
        format!("{}", x as i64)
    } else {
        let s = format!("{x:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn num_str(v: &str) -> String {
    v.parse::<f64>()
        .map(fmt_num)
        .unwrap_or_else(|_| v.to_string())
}

pub fn history(c: &Client, a: &HistoryArgs, json: bool) -> Result<()> {
    let item = find_item(c, &a.item)?;
    let vt = s(&item, "value_type");
    let numeric = vt == "0" || vt == "3";
    let from = parse_since(&a.since)?;
    let label = format!("{} ({})", s(&item, "name"), s(&item, "key_"));

    if a.trends {
        if !numeric {
            return Err(Error::Config("trends exist only for numeric items".into()));
        }
        let r = c.call(
            "trend.get",
            json!({"itemids": [s(&item, "itemid")], "time_from": from,
                   "output": ["clock", "num", "value_min", "value_avg", "value_max"]}),
        )?;
        let mut rows: Vec<&Value> = arr(&r).iter().collect();
        rows.sort_by_key(|x| std::cmp::Reverse(s(x, "clock").parse::<i64>().unwrap_or(0)));
        if a.summary {
            let (mut n, mut sum, mut mn, mut mx) = (0f64, 0f64, f64::INFINITY, f64::NEG_INFINITY);
            for x in &rows {
                let k: f64 = s(x, "num").parse().unwrap_or(0.0);
                n += k;
                sum += k * s(x, "value_avg").parse::<f64>().unwrap_or(0.0);
                mn = mn.min(s(x, "value_min").parse().unwrap_or(f64::INFINITY));
                mx = mx.max(s(x, "value_max").parse().unwrap_or(f64::NEG_INFINITY));
            }
            if rows.is_empty() {
                print_kv(&[("item", label), ("count", "0".into())], json);
                return Ok(());
            }
            print_kv(
                &[
                    ("item", label),
                    ("units", s(&item, "units")),
                    ("from", fmt_ts_str(&s(rows[rows.len() - 1], "clock"))),
                    ("to", fmt_ts_str(&s(rows[0], "clock"))),
                    ("hours", rows.len().to_string()),
                    ("count", fmt_num(n)),
                    ("min", fmt_num(mn)),
                    ("avg", fmt_num(if n > 0.0 { sum / n } else { 0.0 })),
                    ("max", fmt_num(mx)),
                ],
                json,
            );
            return Ok(());
        }
        let shown = rows.len().min(a.limit);
        let mut t = Table::new(&["time", "min", "avg", "max", "num"]);
        for x in &rows[..shown] {
            t.push(vec![
                fmt_ts_str(&s(x, "clock")),
                num_str(&s(x, "value_min")),
                num_str(&s(x, "value_avg")),
                num_str(&s(x, "value_max")),
                s(x, "num"),
            ]);
        }
        t.print(json);
        warn_truncated(shown, if rows.len() > a.limit { a.limit } else { 0 });
        return Ok(());
    }

    let vt_num: u8 = vt.parse().unwrap_or(0);
    if a.summary {
        if !numeric {
            return Err(Error::Config("--summary needs a numeric item".into()));
        }
        const CAP: usize = 100_000;
        let r = c.call(
            "history.get",
            json!({"history": vt_num, "itemids": [s(&item, "itemid")], "time_from": from,
                   "output": ["clock", "value"], "sortfield": "clock", "sortorder": "DESC", "limit": CAP}),
        )?;
        let rows = arr(&r);
        if rows.is_empty() {
            print_kv(&[("item", label), ("count", "0".into())], json);
            return Ok(());
        }
        let vals: Vec<f64> = rows
            .iter()
            .filter_map(|x| s(x, "value").parse().ok())
            .collect();
        let sum: f64 = vals.iter().sum();
        print_kv(
            &[
                ("item", label),
                ("units", s(&item, "units")),
                ("from", fmt_ts_str(&s(&rows[rows.len() - 1], "clock"))),
                ("to", fmt_ts_str(&s(&rows[0], "clock"))),
                ("count", vals.len().to_string()),
                (
                    "min",
                    fmt_num(vals.iter().cloned().fold(f64::INFINITY, f64::min)),
                ),
                ("avg", fmt_num(sum / vals.len() as f64)),
                (
                    "max",
                    fmt_num(vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max)),
                ),
                ("first", s(&rows[rows.len() - 1], "value")),
                ("last", s(&rows[0], "value")),
            ],
            json,
        );
        if rows.len() >= CAP {
            eprintln!("zabctl: summary computed on the latest {CAP} values only, narrow --since");
        }
        return Ok(());
    }

    let r = c.call(
        "history.get",
        json!({"history": vt_num, "itemids": [s(&item, "itemid")], "time_from": from,
               "output": ["clock", "value"], "sortfield": "clock", "sortorder": "DESC", "limit": a.limit}),
    )?;
    let mut t = Table::new(&["time", "value"]);
    for x in arr(&r) {
        t.push(vec![fmt_ts_str(&s(x, "clock")), clean(&s(x, "value"), 120)]);
    }
    t.print(json);
    warn_truncated(arr(&r).len(), a.limit);
    Ok(())
}

pub fn ack(c: &Client, a: &AckArgs) -> Result<()> {
    let mut action = 0u32;
    let eventids: Vec<String> = if a.trigger {
        let mut ev = Vec::new();
        for t in &a.ids {
            let r = c.call(
                "event.get",
                json!({"objectids": [t], "source": 0, "object": 0, "value": 1, "output": ["eventid"],
                       "sortfield": ["clock", "eventid"], "sortorder": "DESC", "limit": 1}),
            )?;
            let id = arr(&r)
                .first()
                .map(|e| s(e, "eventid"))
                .ok_or_else(|| Error::NotFound(format!("problem event for trigger {t}")))?;
            ev.push(id);
        }
        ev
    } else {
        a.ids.clone()
    };
    let mut p = json!({"eventids": eventids});
    if !a.no_ack {
        action |= if a.unack { 16 } else { 2 };
    }
    if let Some(m) = &a.message {
        action |= 4;
        p["message"] = json!(m);
    }
    if a.close {
        action |= 1;
    }
    if let Some(sv) = &a.severity {
        action |= 8;
        p["severity"] = json!(severity(sv)?);
    }
    if let Some(d) = &a.suppress {
        action |= 32;
        p["suppress_until"] = json!(suppress_until(d)?);
    }
    if a.unsuppress {
        action |= 64;
    }
    if action == 0 {
        return Err(Error::Config(
            "nothing to do: --no-ack needs another change".into(),
        ));
    }
    p["action"] = json!(action);
    let r = c.call("event.acknowledge", p)?;
    let ids: Vec<String> = field(&r, "eventids")
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string())
        })
        .collect();
    println!("ok\tevents={}", ids.join(","));
    Ok(())
}

pub fn call(c: &Client, a: &CallArgs) -> Result<()> {
    let raw = match a.params.as_deref() {
        None => "{}".to_string(),
        Some("-") => {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| Error::Config(format!("cannot read stdin: {e}")))?;
            buf
        }
        Some(p) => p.to_string(),
    };
    let mut params: Value = serde_json::from_str(&raw)
        .map_err(|e| Error::Config(format!("params are not valid JSON: {e}")))?;
    let mut added_limit = false;
    if a.method.ends_with(".get") && !a.no_limit {
        if let Some(obj) = params.as_object_mut() {
            let counting = obj
                .get("countOutput")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !obj.contains_key("limit") && !counting {
                obj.insert("limit".into(), json!(100));
                added_limit = true;
            }
        }
    }
    let r = c.call(&a.method, params)?;
    match &r {
        Value::Array(items) => {
            for x in items {
                println!("{x}");
            }
            if added_limit {
                warn_truncated(items.len(), 100);
            }
        }
        Value::Object(o) if o.is_empty() => println!("{}", Value::Object(Map::new())),
        other => println!("{other}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities() {
        assert_eq!(severity("avg").unwrap(), 3);
        assert_eq!(severity("Disaster").unwrap(), 5);
        assert_eq!(severity("2").unwrap(), 2);
        assert!(severity("critical").is_err());
        assert_eq!(sev_label("4"), "high");
    }

    #[test]
    fn numbers() {
        assert_eq!(fmt_num(3.0), "3");
        assert_eq!(fmt_num(0.123456), "0.1235");
        assert_eq!(fmt_num(2.5), "2.5");
    }
}
