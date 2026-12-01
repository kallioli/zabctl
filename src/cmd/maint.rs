//! Maintenance periods.

use super::{arr, field, id_objs, names, names_of, ok, resolve, s, split_opt, HOST, HOSTGROUP};
use crate::client::{Client, Error, Result};
use crate::output::{warn_truncated, Table};
use crate::time::{fmt_ts, now, parse_duration, parse_start};
use clap::Subcommand;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub enum MaintCommand {
    /// List maintenances, newest first.
    List {
        /// Only those active now.
        #[arg(long)]
        active: bool,
        /// Only those covering these hosts, comma-separated.
        #[arg(long)]
        host: Option<String>,
        /// Only those covering these host groups, comma-separated.
        #[arg(long)]
        group: Option<String>,
        /// Only these maintenance IDs, comma-separated.
        #[arg(long)]
        id: Option<String>,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Time periods of maintenance(s).
    Periods {
        /// Maintenance ID(s), comma-separated; all when omitted.
        ids: Option<String>,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Create a one-time maintenance.
    Create {
        name: String,
        /// Host name(s), comma-separated.
        #[arg(long)]
        host: Option<String>,
        /// Host group name(s), comma-separated.
        #[arg(long)]
        group: Option<String>,
        /// Length: 30m, 2h, 1d.
        #[arg(long, value_parser = super::valid(parse_duration))]
        duration: String,
        /// now, +30m, Unix timestamp, or YYYY-MM-DDTHH:MMZ (UTC).
        #[arg(long, default_value = "now", value_parser = super::valid(parse_start))]
        start: String,
        /// Stop data collection during the maintenance.
        #[arg(long)]
        no_data: bool,
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete maintenance(s) by ID.
    Delete {
        #[arg(required = true)]
        ids: Vec<String>,
    },
}

fn period_label(p: &Value) -> String {
    let every = s(p, "every");
    let start = s(p, "start_time").parse::<i64>().unwrap_or(0);
    let at = format!("{:02}:{:02}", start / 3600, start % 3600 / 60);
    let len = s(p, "period").parse::<i64>().unwrap_or(0);
    let dur = if len % 3600 == 0 {
        format!("{}h", len / 3600)
    } else {
        format!("{}m", len / 60)
    };
    match s(p, "timeperiod_type").as_str() {
        "0" => format!(
            "once {} for {dur}",
            fmt_ts(s(p, "start_date").parse().unwrap_or(0))
        ),
        "2" => format!("every {every} day(s) at {at}Z for {dur}"),
        "3" => format!(
            "weekly (days mask {}) every {every} week(s) at {at}Z for {dur}",
            s(p, "dayofweek")
        ),
        "4" => format!(
            "monthly (months mask {}, day {}) at {at}Z for {dur}",
            s(p, "month"),
            s(p, "day")
        ),
        t => format!("type {t}"),
    }
}

pub fn run(c: &Client, m: &MaintCommand, json: bool) -> Result<()> {
    match m {
        MaintCommand::List {
            active,
            host,
            group,
            id,
            limit,
        } => {
            let mut p = json!({
                "output": ["maintenanceid", "name", "active_since", "active_till", "maintenance_type"],
                "selectHosts": ["host"],
                "selectHostGroups": ["name"],
                "sortfield": "maintenanceid",
                "sortorder": "DESC",
            });
            let hs = split_opt(host);
            if !hs.is_empty() {
                p["hostids"] = json!(super::ids(&resolve(c, &HOST, &hs)?));
            }
            let gs = split_opt(group);
            if !gs.is_empty() {
                p["groupids"] = json!(super::ids(&resolve(c, &HOSTGROUP, &gs)?));
            }
            let idl = split_opt(id);
            if !idl.is_empty() {
                p["maintenanceids"] = json!(idl);
            }
            if !active {
                p["limit"] = json!(limit);
            }
            let r = c.call("maintenance.get", p)?;
            let t_now = now();
            let mut t = Table::new(&["id", "name", "state", "since", "till", "data", "targets"]);
            let mut n = 0;
            for x in arr(&r) {
                let since: i64 = s(x, "active_since").parse().unwrap_or(0);
                let till: i64 = s(x, "active_till").parse().unwrap_or(0);
                let state = if t_now < since {
                    "future"
                } else if t_now > till {
                    "expired"
                } else {
                    "active"
                };
                if *active && state != "active" {
                    continue;
                }
                if n >= *limit {
                    break;
                }
                n += 1;
                let mut targets = names_of(x, "hosts", "host");
                let groups: Vec<String> = field(x, "hostgroups")
                    .iter()
                    .map(|g| format!("group:{}", s(g, "name")))
                    .collect();
                if !groups.is_empty() {
                    if !targets.is_empty() {
                        targets.push(',');
                    }
                    targets.push_str(&groups.join(","));
                }
                t.push(vec![
                    s(x, "maintenanceid"),
                    s(x, "name"),
                    state.into(),
                    fmt_ts(since),
                    fmt_ts(till),
                    if s(x, "maintenance_type") == "1" {
                        "off"
                    } else {
                        "on"
                    }
                    .into(),
                    targets,
                ]);
            }
            t.print(json);
            warn_truncated(n, *limit);
            Ok(())
        }
        MaintCommand::Periods { ids, limit } => {
            let mut p = json!({"output": ["maintenanceid", "name"], "selectTimeperiods": "extend",
                               "sortfield": "maintenanceid", "sortorder": "DESC", "limit": limit});
            let idl = split_opt(ids);
            if !idl.is_empty() {
                p["maintenanceids"] = json!(idl);
            }
            let r = c.call("maintenance.get", p)?;
            let mut t = Table::new(&["id", "name", "period"]);
            for x in arr(&r) {
                for tp in field(x, "timeperiods") {
                    t.push(vec![s(x, "maintenanceid"), s(x, "name"), period_label(tp)]);
                }
            }
            t.print(json);
            warn_truncated(arr(&r).len(), *limit);
            Ok(())
        }
        MaintCommand::Create {
            name,
            host,
            group,
            duration,
            start,
            no_data,
            description,
        } => {
            let hs = split_opt(host);
            let gs = split_opt(group);
            if hs.is_empty() && gs.is_empty() {
                return Err(Error::Config("give --host or --group".into()));
            }
            let hosts = if hs.is_empty() {
                vec![]
            } else {
                resolve(c, &HOST, &hs)?
            };
            let groups = if gs.is_empty() {
                vec![]
            } else {
                resolve(c, &HOSTGROUP, &gs)?
            };
            let from = parse_start(start)?;
            let dur = parse_duration(duration)?;
            let mut p = json!({
                "name": name,
                "active_since": from,
                "active_till": from + dur,
                "maintenance_type": if *no_data { 1 } else { 0 },
                "timeperiods": [{"timeperiod_type": 0, "start_date": from, "period": dur}],
            });
            if !hosts.is_empty() {
                p["hosts"] = id_objs("hostid", &hosts);
            }
            if !groups.is_empty() {
                p["groups"] = id_objs("groupid", &groups);
            }
            if let Some(d) = description {
                p["description"] = json!(d);
            }
            let r = c.call("maintenance.create", p)?;
            let id = field(&r, "maintenanceids")
                .first()
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            let mut targets = names(&hosts);
            if !groups.is_empty() {
                targets = [targets, names(&groups)]
                    .iter()
                    .filter(|x| !x.is_empty())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(",");
            }
            println!(
                "ok\tid={id}\tfrom={}\ttill={}\ttargets={targets}",
                fmt_ts(from),
                fmt_ts(from + dur)
            );
            Ok(())
        }
        MaintCommand::Delete { ids } => {
            c.call("maintenance.delete", json!(ids))?;
            ok(&[("deleted", ids.join(","))]);
            Ok(())
        }
    }
}
