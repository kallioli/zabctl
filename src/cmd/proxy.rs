//! Proxies and proxy groups (Zabbix 7.0+ API).

use super::{
    arr, dry, id_objs, names_of, ok, resolve, resolve_list, resolve_one, s, split, Obj, PROXY,
    PROXYGROUP,
};
use crate::client::{Client, Error, Result};
use crate::output::{warn_truncated, Table};
use crate::time::fmt_ts_str;
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum ProxyCommand {
    /// List proxies with state, group and number of hosts.
    List {
        /// Name filter; plain text means "contains", `*` a whole-name pattern.
        pattern: Option<String>,
        /// Show host names instead of a count.
        #[arg(long)]
        hosts: bool,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
    },
    /// Hosts monitored by a proxy.
    Hosts {
        proxy: String,
        #[arg(short = 'n', long, default_value_t = 200)]
        limit: usize,
    },
    /// Move hosts from one proxy to another.
    MoveHosts {
        src: String,
        dest: String,
        /// Only hosts whose technical name matches this regular expression.
        #[arg(long)]
        filter: Option<String>,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Spread the hosts of several proxies across them, moving as few hosts as possible.
    Balance {
        /// Proxy names, comma-separated (at least two).
        proxies: String,
        /// Relative weights, comma-separated, same order (default: equal).
        #[arg(long)]
        weights: Option<String>,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// List proxy groups with their proxies.
    Groups {
        pattern: Option<String>,
        /// Only groups containing these proxies, comma-separated.
        #[arg(long)]
        proxy: Option<String>,
    },
    /// Hosts monitored by a proxy group.
    GroupHosts {
        proxy_group: String,
        #[arg(short = 'n', long, default_value_t = 200)]
        limit: usize,
    },
    /// Put a proxy in a proxy group.
    Join {
        proxy: String,
        proxy_group: String,
        /// Address the group uses to reach this proxy (default: the proxy's current local address).
        #[arg(long)]
        local_address: Option<String>,
        #[arg(long, default_value = "10051")]
        local_port: String,
    },
    /// Take a proxy out of its proxy group.
    Leave { proxy: String },
}

fn state(v: &str) -> &'static str {
    match v {
        "1" => "offline",
        "2" => "online",
        _ => "unknown",
    }
}

fn group_state(v: &str) -> &'static str {
    match v {
        "1" => "offline",
        "2" => "recovering",
        "3" => "online",
        "4" => "degrading",
        _ => "unknown",
    }
}

fn proxy_hosts(c: &Client, proxy_ids: &[String]) -> Result<Vec<(Obj, String)>> {
    let r = c.call(
        "host.get",
        json!({"proxyids": proxy_ids, "filter": {"monitored_by": 1}, "output": ["hostid", "host", "proxyid"], "sortfield": "hostid"}),
    )?;
    Ok(arr(&r)
        .iter()
        .map(|h| {
            (
                Obj {
                    id: s(h, "hostid"),
                    name: s(h, "host"),
                },
                s(h, "proxyid"),
            )
        })
        .collect())
}

/// Target host count per proxy, proportional to weights, remainder to the largest fractions.
pub fn quotas(total: usize, weights: &[u64]) -> Vec<usize> {
    let sum: u64 = weights.iter().sum::<u64>().max(1);
    let mut q: Vec<usize> = weights
        .iter()
        .map(|w| (total as u64 * w / sum) as usize)
        .collect();
    let mut rest: Vec<(u64, usize)> = weights
        .iter()
        .enumerate()
        .map(|(i, w)| ((total as u64 * w) % sum, i))
        .collect();
    rest.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut left = total - q.iter().sum::<usize>();
    for (_, i) in rest {
        if left == 0 {
            break;
        }
        q[i] += 1;
        left -= 1;
    }
    q
}

pub fn run(c: &Client, cmd: &ProxyCommand, json: bool) -> Result<()> {
    match cmd {
        ProxyCommand::List {
            pattern,
            hosts,
            limit,
        } => {
            let mut p = json!({"output": ["proxyid", "name", "operating_mode", "proxy_groupid", "state", "lastaccess", "version"],
                               "selectHosts": if *hosts { json!(["host"]) } else { json!("count") },
                               "sortfield": "name", "limit": limit});
            if let Some(pat) = pattern {
                p["search"] = json!({"name": pat});
                p["searchWildcardsEnabled"] = json!(pat.contains('*'));
            }
            let r = c.call("proxy.get", p)?;
            let groups = c.call(
                "proxygroup.get",
                json!({"output": ["proxy_groupid", "name"]}),
            )?;
            let gname = |id: &str| {
                arr(&groups)
                    .iter()
                    .find(|g| s(g, "proxy_groupid") == id)
                    .map(|g| s(g, "name"))
                    .unwrap_or_default()
            };
            let mut t = Table::new(&[
                "proxyid", "name", "mode", "state", "group", "lastseen", "hosts",
            ]);
            for x in arr(&r) {
                t.push(vec![
                    s(x, "proxyid"),
                    s(x, "name"),
                    if s(x, "operating_mode") == "1" {
                        "passive"
                    } else {
                        "active"
                    }
                    .into(),
                    state(&s(x, "state")).into(),
                    gname(&s(x, "proxy_groupid")),
                    fmt_ts_str(&s(x, "lastaccess")),
                    if *hosts {
                        names_of(x, "hosts", "host")
                    } else {
                        s(x, "hosts")
                    },
                ]);
            }
            t.print(json);
            warn_truncated(arr(&r).len(), *limit);
            Ok(())
        }
        ProxyCommand::Hosts { proxy, limit } => {
            let px = resolve_one(c, &PROXY, proxy)?;
            let r = c.call(
                "host.get",
                json!({"proxyids": [px.id], "filter": {"monitored_by": 1}, "output": ["hostid", "host", "status"],
                       "sortfield": "host", "limit": limit}),
            )?;
            let mut t = Table::new(&["hostid", "host", "status"]);
            for h in arr(&r) {
                t.push(vec![
                    s(h, "hostid"),
                    s(h, "host"),
                    if s(h, "status") == "0" { "on" } else { "off" }.into(),
                ]);
            }
            t.print(json);
            warn_truncated(arr(&r).len(), *limit);
            Ok(())
        }
        ProxyCommand::MoveHosts {
            src,
            dest,
            filter,
            dry_run,
        } => {
            let s_p = resolve_one(c, &PROXY, src)?;
            let d_p = resolve_one(c, &PROXY, dest)?;
            let re = match filter {
                Some(f) => Some(
                    regex_lite::Regex::new(f)
                        .map_err(|e| Error::Config(format!("bad --filter: {e}")))?,
                ),
                None => None,
            };
            let hs: Vec<Obj> = proxy_hosts(c, std::slice::from_ref(&s_p.id))?
                .into_iter()
                .map(|(h, _)| h)
                .filter(|h| re.as_ref().map(|r| r.is_match(&h.name)).unwrap_or(true))
                .collect();
            if hs.is_empty() {
                return Err(Error::NotFound(format!(
                    "matching hosts on proxy {}",
                    s_p.name
                )));
            }
            if dry(
                *dry_run,
                &format!("move {} hosts from {} to {}", hs.len(), s_p.name, d_p.name),
            ) {
                println!("{}", super::names(&hs));
                return Ok(());
            }
            c.call(
                "host.massupdate",
                json!({"hosts": id_objs("hostid", &hs), "monitored_by": 1, "proxyid": d_p.id}),
            )?;
            ok(&[
                ("moved", hs.len().to_string()),
                ("from", s_p.name),
                ("to", d_p.name),
            ]);
            Ok(())
        }
        ProxyCommand::Balance {
            proxies,
            weights,
            dry_run,
        } => {
            let ps = resolve(c, &PROXY, &split(proxies))?;
            if ps.len() < 2 {
                return Err(Error::Config("give at least two proxies".into()));
            }
            let w: Vec<u64> = match weights {
                Some(wl) => split(wl)
                    .iter()
                    .map(|x| {
                        x.parse::<u64>()
                            .map_err(|_| Error::Config(format!("bad weight '{x}'")))
                    })
                    .collect::<Result<_>>()?,
                None => vec![1; ps.len()],
            };
            if w.len() != ps.len() || w.iter().all(|x| *x == 0) {
                return Err(Error::Config(
                    "--weights needs one positive number per proxy".into(),
                ));
            }
            let pids: Vec<String> = ps.iter().map(|p| p.id.clone()).collect();
            let hosts = proxy_hosts(c, &pids)?;
            let q = quotas(hosts.len(), &w);
            let mut keep: Vec<Vec<Obj>> = vec![Vec::new(); ps.len()];
            let mut pool: Vec<Obj> = Vec::new();
            for (h, pid) in hosts {
                let i = pids.iter().position(|x| *x == pid).unwrap_or(0);
                if keep[i].len() < q[i] {
                    keep[i].push(h);
                } else {
                    pool.push(h);
                }
            }
            let mut moves: Vec<Vec<Obj>> = vec![Vec::new(); ps.len()];
            for (i, quota) in q.iter().enumerate() {
                while keep[i].len() + moves[i].len() < *quota {
                    match pool.pop() {
                        Some(h) => moves[i].push(h),
                        None => break,
                    }
                }
            }
            let mut t = Table::new(&["proxy", "target", "moved_in"]);
            for (i, p) in ps.iter().enumerate() {
                t.push(vec![
                    p.name.clone(),
                    q[i].to_string(),
                    moves[i].len().to_string(),
                ]);
            }
            if *dry_run {
                println!("dry-run\tbalance {} hosts", q.iter().sum::<usize>());
                t.print(json);
                return Ok(());
            }
            for (i, p) in ps.iter().enumerate() {
                if !moves[i].is_empty() {
                    c.call("host.massupdate", json!({"hosts": id_objs("hostid", &moves[i]), "monitored_by": 1, "proxyid": p.id}))?;
                }
            }
            t.print(json);
            Ok(())
        }
        ProxyCommand::Groups { pattern, proxy } => {
            let mut p = json!({"output": ["proxy_groupid", "name", "failover_delay", "min_online", "state"],
                               "selectProxies": ["name"], "sortfield": "name"});
            if let Some(pat) = pattern {
                p["search"] = json!({"name": pat});
                p["searchWildcardsEnabled"] = json!(pat.contains('*'));
            }
            if let Some(px) = proxy {
                p["proxyids"] = json!(super::ids(&resolve_list(c, &PROXY, px)?));
            }
            let r = c.call("proxygroup.get", p)?;
            let mut t = Table::new(&["id", "name", "state", "min_online", "failover", "proxies"]);
            for g in arr(&r) {
                t.push(vec![
                    s(g, "proxy_groupid"),
                    s(g, "name"),
                    group_state(&s(g, "state")).into(),
                    s(g, "min_online"),
                    s(g, "failover_delay"),
                    names_of(g, "proxies", "name"),
                ]);
            }
            t.print(json);
            Ok(())
        }
        ProxyCommand::GroupHosts { proxy_group, limit } => {
            let pg = resolve_one(c, &PROXYGROUP, proxy_group)?;
            let r = c.call(
                "host.get",
                json!({"filter": {"monitored_by": 2, "proxy_groupid": pg.id}, "output": ["hostid", "host", "proxyid"],
                       "sortfield": "host", "limit": limit}),
            )?;
            let proxies = c.call(
                "proxy.get",
                json!({"output": ["proxyid", "name"], "proxy_groupids": [pg.id]}),
            )?;
            let pname = |id: &str| {
                arr(&proxies)
                    .iter()
                    .find(|p| s(p, "proxyid") == id)
                    .map(|p| s(p, "name"))
                    .unwrap_or_default()
            };
            let mut t = Table::new(&["hostid", "host", "current_proxy"]);
            for h in arr(&r) {
                t.push(vec![s(h, "hostid"), s(h, "host"), pname(&s(h, "proxyid"))]);
            }
            t.print(json);
            warn_truncated(arr(&r).len(), *limit);
            Ok(())
        }
        ProxyCommand::Join {
            proxy,
            proxy_group,
            local_address,
            local_port,
        } => {
            let px = resolve_one(c, &PROXY, proxy)?;
            let pg = resolve_one(c, &PROXYGROUP, proxy_group)?;
            let cur = c.call(
                "proxy.get",
                json!({"proxyids": [px.id], "output": ["local_address"]}),
            )?;
            let addr = local_address
                .clone()
                .or_else(|| {
                    arr(&cur)
                        .first()
                        .map(|x| s(x, "local_address"))
                        .filter(|a| !a.is_empty())
                })
                .ok_or_else(|| {
                    Error::Config("this proxy has no local address: give --local-address".into())
                })?;
            c.call(
                "proxy.update",
                json!({"proxyid": px.id, "proxy_groupid": pg.id, "local_address": addr, "local_port": local_port}),
            )?;
            ok(&[
                ("proxy", px.name),
                ("group", pg.name),
                ("local", format!("{addr}:{local_port}")),
            ]);
            Ok(())
        }
        ProxyCommand::Leave { proxy } => {
            let px = resolve_one(c, &PROXY, proxy)?;
            c.call(
                "proxy.update",
                json!({"proxyid": px.id, "proxy_groupid": 0}),
            )?;
            ok(&[("proxy", px.name), ("group", "none".into())]);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::quotas;

    #[test]
    fn quota_split() {
        assert_eq!(quotas(10, &[1, 1]), vec![5, 5]);
        assert_eq!(quotas(10, &[1, 2]), vec![3, 7]);
        assert_eq!(quotas(7, &[1, 1, 1]), vec![3, 2, 2]);
        assert_eq!(quotas(0, &[1, 1]), vec![0, 0]);
    }
}
