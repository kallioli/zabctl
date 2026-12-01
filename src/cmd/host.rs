//! Hosts, their interfaces, inventory and proxy assignment.

use super::{
    arr, dry, field, hosts_update, id_objs, ids, names, names_of, ok, on_off, resolve,
    resolve_list, resolve_one, s, secret_value, split_opt, valid, HOST, HOSTGROUP, PROXY,
    PROXYGROUP,
};
use crate::client::{Client, Error, Result};
use crate::output::{clean, print_kv, warn_truncated, Table};
use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};

#[derive(Args)]
pub struct ListArgs {
    /// Search in technical and visible names; plain text means "contains", `*` a whole-name pattern.
    pub pattern: Option<String>,
    /// Host group name(s), comma-separated.
    #[arg(long)]
    pub group: Option<String>,
    /// Monitoring status: on or off.
    #[arg(long, value_parser = valid(on_off))]
    pub status: Option<String>,
    /// Maintenance status: on or off.
    #[arg(long, value_parser = valid(on_off))]
    pub maintenance: Option<String>,
    /// Active agent availability: ok, down, unknown.
    #[arg(long, value_parser = valid(active_code))]
    pub active: Option<String>,
    #[arg(short = 'n', long, default_value_t = 50)]
    pub limit: usize,
}

#[derive(Subcommand)]
pub enum HostCommand {
    /// List hosts (same as `zabctl hosts`).
    List(ListArgs),
    /// One host in detail: groups, templates, interfaces, proxy, tags, active problem count.
    Show { host: String },
    /// Create a host, with an agent interface on 10050 unless --no-interface.
    Create {
        /// Technical name, or an IP address (then used as name and interface IP).
        host: String,
        /// Host group(s), comma-separated (at least one).
        #[arg(long, required = true)]
        group: String,
        /// Visible name.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        /// Monitor through this proxy.
        #[arg(long, conflicts_with = "proxy_group")]
        proxy: Option<String>,
        /// Monitor through this proxy group (Zabbix 7.0+).
        #[arg(long)]
        proxy_group: Option<String>,
        /// Create the host disabled.
        #[arg(long)]
        disabled: bool,
        /// Do not create an agent interface.
        #[arg(long)]
        no_interface: bool,
        /// Agent interface port.
        #[arg(long, default_value = "10050")]
        port: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Change visible name, technical name or description.
    Update {
        host: String,
        #[arg(long)]
        name: Option<String>,
        /// New technical name.
        #[arg(long)]
        rename: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete host(s): all their items, history and events go too.
    Delete {
        /// Host name(s), comma-separated.
        hosts: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Turn monitoring on or off.
    Monitor {
        /// Host name(s), comma-separated.
        hosts: String,
        /// on or off.
        #[arg(value_parser = valid(on_off))]
        status: String,
    },
    /// Non-empty inventory fields.
    Inventory { host: String },
    /// Set one inventory field (enables manual inventory if it was disabled).
    SetInventory {
        host: String,
        field: String,
        value: String,
    },
    /// Monitor host(s) through a proxy.
    SetProxy {
        /// Host name(s), comma-separated.
        hosts: String,
        proxy: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Monitor host(s) through a proxy group (Zabbix 7.0+).
    SetProxyGroup {
        hosts: String,
        proxy_group: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Monitor host(s) directly by the server.
    ClearProxy {
        hosts: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Args, Clone)]
pub struct IfaceOpts {
    /// IP address.
    #[arg(long)]
    pub ip: Option<String>,
    /// DNS name.
    #[arg(long)]
    pub dns: Option<String>,
    /// Which address to connect to when both are set: ip or dns.
    #[arg(long, value_parser = valid(connection_code))]
    pub connection: Option<String>,
    #[arg(long)]
    pub port: Option<String>,
    /// Make it the default interface of its type.
    #[arg(long)]
    pub default: bool,
    /// SNMP version: 1, 2 or 3.
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=3))]
    pub snmp_version: Option<u8>,
    /// SNMP v1/v2 community: value, `-` (stdin) or env:VAR.
    #[arg(long)]
    pub snmp_community: Option<String>,
    /// Disable SNMP bulk requests.
    #[arg(long)]
    pub snmp_no_bulk: bool,
    #[arg(long)]
    pub snmp_max_repetitions: Option<u32>,
    #[arg(long)]
    pub snmp_security_name: Option<String>,
    #[arg(long)]
    pub snmp_context_name: Option<String>,
    /// noauthnopriv, authnopriv, authpriv.
    #[arg(long, value_parser = valid(security_level))]
    pub snmp_security_level: Option<String>,
    /// md5, sha1, sha224, sha256, sha384, sha512.
    #[arg(long, value_parser = valid(auth_protocol))]
    pub snmp_auth_protocol: Option<String>,
    /// Value, `-` (stdin) or env:VAR.
    #[arg(long)]
    pub snmp_auth_passphrase: Option<String>,
    /// des, aes128, aes192, aes256, aes192c, aes256c.
    #[arg(long, value_parser = valid(priv_protocol))]
    pub snmp_priv_protocol: Option<String>,
    /// Value, `-` (stdin) or env:VAR.
    #[arg(long)]
    pub snmp_priv_passphrase: Option<String>,
}

#[derive(Subcommand)]
pub enum IfaceCommand {
    /// Interfaces of a host.
    List { host: String },
    /// Add an interface to a host.
    Create {
        host: String,
        /// agent, snmp, ipmi, jmx.
        #[arg(long = "type", default_value = "agent", value_parser = valid(type_code))]
        kind: String,
        #[command(flatten)]
        opts: IfaceOpts,
    },
    /// Change an interface (ID from `zabctl iface list`).
    Update {
        id: String,
        #[command(flatten)]
        opts: IfaceOpts,
    },
    /// Delete an interface.
    Delete { id: String },
}

pub fn iface_type(t: &str) -> &'static str {
    match t {
        "1" => "agent",
        "2" => "snmp",
        "3" => "ipmi",
        "4" => "jmx",
        _ => "iface",
    }
}

pub fn avail(a: &str) -> &'static str {
    match a {
        "1" => "ok",
        "2" => "down",
        _ => "unknown",
    }
}

fn monitored_by(h: &Value) -> String {
    match s(h, "monitored_by").as_str() {
        "1" => format!(
            "proxy:{}",
            s(h.get("proxy").unwrap_or(&Value::Null), "name")
        ),
        "2" => format!(
            "proxygroup:{}",
            s(h.get("proxy_group").unwrap_or(&Value::Null), "name")
        ),
        _ => "server".into(),
    }
}

pub fn list(c: &Client, a: &ListArgs, json: bool) -> Result<()> {
    let mut p = json!({
        "output": ["hostid", "host", "name", "status", "maintenance_status", "active_available"],
        "selectInterfaces": ["type", "available", "main"],
        "sortfield": "host",
        "limit": a.limit,
    });
    if let Some(pat) = &a.pattern {
        p["search"] = json!({"host": pat, "name": pat});
        p["searchByAny"] = json!(true);
        // With wildcards on, Zabbix matches the whole value: enable only when asked.
        p["searchWildcardsEnabled"] = json!(pat.contains('*'));
    }
    let groups = split_opt(&a.group);
    if !groups.is_empty() {
        p["groupids"] = json!(ids(&resolve(c, &HOSTGROUP, &groups)?));
    }
    let mut filter = Map::new();
    if let Some(st) = &a.status {
        filter.insert("status".into(), json!(if on_off(st)? { 0 } else { 1 }));
    }
    if let Some(m) = &a.maintenance {
        filter.insert(
            "maintenance_status".into(),
            json!(if on_off(m)? { 1 } else { 0 }),
        );
    }
    if let Some(av) = &a.active {
        filter.insert("active_available".into(), json!(active_code(av)?));
    }
    if !filter.is_empty() {
        p["filter"] = Value::Object(filter);
    }
    let r = c.call("host.get", p)?;
    let mut t = Table::new(&["hostid", "host", "name", "status", "maint", "avail"]);
    for h in arr(&r) {
        let ifaces = field(h, "interfaces");
        let main = ifaces
            .iter()
            .find(|i| s(i, "main") == "1" && s(i, "type") == "1")
            .or_else(|| ifaces.iter().find(|i| s(i, "main") == "1"));
        let av = main
            .map(|i| {
                format!(
                    "{}:{}",
                    iface_type(&s(i, "type")),
                    avail(&s(i, "available"))
                )
            })
            .unwrap_or_else(|| match s(h, "active_available").as_str() {
                // Hosts monitored only by an active agent have no interface.
                "1" | "2" => format!("active:{}", avail(&s(h, "active_available"))),
                _ => String::new(),
            });
        let name = s(h, "name");
        t.push(vec![
            s(h, "hostid"),
            s(h, "host"),
            if name == s(h, "host") {
                String::new()
            } else {
                name
            },
            if s(h, "status") == "0" { "on" } else { "off" }.into(),
            if s(h, "maintenance_status") == "1" {
                "yes"
            } else {
                ""
            }
            .into(),
            av,
        ]);
    }
    t.print(json);
    warn_truncated(arr(&r).len(), a.limit);
    Ok(())
}

pub fn show(c: &Client, name: &str, json: bool) -> Result<()> {
    let id = resolve_one(c, &HOST, name)?.id;
    let r = c.call(
        "host.get",
        json!({
            "hostids": [id],
            "output": ["hostid", "host", "name", "status", "maintenance_status", "active_available",
                       "description", "monitored_by", "proxyid", "proxy_groupid"],
            "selectHostGroups": ["name"],
            "selectParentTemplates": ["name"],
            "selectInterfaces": ["type", "ip", "dns", "useip", "port", "available", "main", "error"],
            "selectTags": ["tag", "value"],
        }),
    )?;
    let mut h = arr(&r)
        .first()
        .cloned()
        .ok_or_else(|| Error::NotFound(format!("host {name}")))?;
    if s(&h, "monitored_by") == "1" {
        let p = c.call(
            "proxy.get",
            json!({"proxyids": [s(&h, "proxyid")], "output": ["name"]}),
        )?;
        h["proxy"] = arr(&p).first().cloned().unwrap_or(Value::Null);
    } else if s(&h, "monitored_by") == "2" {
        let p = c.call(
            "proxygroup.get",
            json!({"proxy_groupids": [s(&h, "proxy_groupid")], "output": ["name"]}),
        )?;
        h["proxy_group"] = arr(&p).first().cloned().unwrap_or(Value::Null);
    }
    let count = c.call(
        "problem.get",
        json!({"hostids": [id], "countOutput": true, "suppressed": false}),
    )?;
    let ifaces = field(&h, "interfaces")
        .iter()
        .map(|i| {
            let addr = if s(i, "useip") == "1" {
                s(i, "ip")
            } else {
                s(i, "dns")
            };
            let mut out = format!(
                "{} {}:{} {}",
                iface_type(&s(i, "type")),
                addr,
                s(i, "port"),
                avail(&s(i, "available"))
            );
            let err = s(i, "error");
            if !err.is_empty() {
                out.push_str(&format!(" ({})", clean(&err, 120)));
            }
            out
        })
        .collect::<Vec<_>>()
        .join("; ");
    let tags = field(&h, "tags")
        .iter()
        .map(|t| {
            if s(t, "value").is_empty() {
                s(t, "tag")
            } else {
                format!("{}={}", s(t, "tag"), s(t, "value"))
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    print_kv(
        &[
            ("hostid", s(&h, "hostid")),
            ("host", s(&h, "host")),
            ("name", s(&h, "name")),
            (
                "status",
                if s(&h, "status") == "0" { "on" } else { "off" }.into(),
            ),
            (
                "maintenance",
                if s(&h, "maintenance_status") == "1" {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            ),
            ("problems", count.as_str().unwrap_or("0").to_string()),
            ("monitored_by", monitored_by(&h)),
            ("groups", names_of(&h, "hostgroups", "name")),
            ("templates", names_of(&h, "parentTemplates", "name")),
            ("interfaces", ifaces),
            (
                "active_agent",
                avail(&s(&h, "active_available")).to_string(),
            ),
            ("tags", tags),
            ("description", clean(&s(&h, "description"), 200)),
        ],
        json,
    );
    Ok(())
}

fn looks_like_ip(v: &str) -> bool {
    v.parse::<std::net::IpAddr>().is_ok()
}

pub fn run(c: &Client, cmd: &HostCommand, json: bool) -> Result<()> {
    match cmd {
        HostCommand::List(a) => list(c, a, json),
        HostCommand::Show { host } => show(c, host, json),
        HostCommand::Create {
            host,
            group,
            name,
            description,
            proxy,
            proxy_group,
            disabled,
            no_interface,
            port,
            dry_run,
        } => {
            let groups = resolve_list(c, &HOSTGROUP, group)?;
            let mut p = json!({
                "host": host,
                "groups": id_objs("groupid", &groups),
                "status": if *disabled { 1 } else { 0 },
            });
            if let Some(n) = name {
                p["name"] = json!(n);
            }
            if let Some(d) = description {
                p["description"] = json!(d);
            }
            if let Some(px) = proxy {
                p["monitored_by"] = json!(1);
                p["proxyid"] = json!(resolve_one(c, &PROXY, px)?.id);
            }
            if let Some(pg) = proxy_group {
                p["monitored_by"] = json!(2);
                p["proxy_groupid"] = json!(resolve_one(c, &PROXYGROUP, pg)?.id);
            }
            if !no_interface {
                let ip = looks_like_ip(host);
                p["interfaces"] = json!([{
                    "type": 1, "main": 1, "useip": if ip { 1 } else { 0 },
                    "ip": if ip { host.as_str() } else { "" }, "dns": if ip { "" } else { host.as_str() }, "port": port,
                }]);
            }
            if dry(
                *dry_run,
                &format!("create host {host} in {}", names(&groups)),
            ) {
                return Ok(());
            }
            let r = c.call("host.create", p)?;
            ok(&[(
                "hostid",
                field(&r, "hostids")
                    .first()
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string(),
            )]);
            Ok(())
        }
        HostCommand::Update {
            host,
            name,
            rename,
            description,
        } => {
            let h = resolve_one(c, &HOST, host)?;
            let mut p = json!({"hostid": h.id});
            if let Some(n) = name {
                p["name"] = json!(n);
            }
            if let Some(r) = rename {
                p["host"] = json!(r);
            }
            if let Some(d) = description {
                p["description"] = json!(d);
            }
            if p.as_object().map(|o| o.len()).unwrap_or(0) == 1 {
                return Err(Error::Config(
                    "nothing to change: give --name, --rename or --description".into(),
                ));
            }
            c.call("host.update", p)?;
            ok(&[("hostid", h.id)]);
            Ok(())
        }
        HostCommand::Delete { hosts, dry_run } => {
            let hs = resolve_list(c, &HOST, hosts)?;
            if dry(*dry_run, &format!("delete hosts {}", names(&hs))) {
                return Ok(());
            }
            c.call("host.delete", json!(ids(&hs)))?;
            ok(&[("deleted", names(&hs))]);
            Ok(())
        }
        HostCommand::Monitor { hosts, status } => {
            let on = on_off(status)?;
            let hs = resolve_list(c, &HOST, hosts)?;
            hosts_update(c, &hs, &json!({"status": if on { 0 } else { 1 }}))?;
            ok(&[
                ("hosts", names(&hs)),
                ("status", if on { "on" } else { "off" }.into()),
            ]);
            Ok(())
        }
        HostCommand::Inventory { host } => {
            let h = resolve_one(c, &HOST, host)?;
            let r = c.call("host.get", json!({"hostids": [h.id], "output": ["inventory_mode"], "selectInventory": "extend"}))?;
            let x = arr(&r).first().cloned().unwrap_or(Value::Null);
            let mode = match s(&x, "inventory_mode").as_str() {
                "0" => "manual",
                "1" => "automatic",
                _ => "disabled",
            };
            let mut pairs: Vec<(String, String)> = vec![("inventory_mode".into(), mode.into())];
            if let Some(inv) = x.get("inventory").and_then(Value::as_object) {
                for (k, v) in inv {
                    let v = v.as_str().unwrap_or("").to_string();
                    if !v.is_empty() && k != "hostid" {
                        pairs.push((k.clone(), v));
                    }
                }
            }
            let refs: Vec<(&str, String)> =
                pairs.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
            print_kv(&refs, json);
            Ok(())
        }
        HostCommand::SetInventory {
            host,
            field: f,
            value,
        } => {
            let h = resolve_one(c, &HOST, host)?;
            let r = c.call(
                "host.get",
                json!({"hostids": [h.id], "output": ["inventory_mode"]}),
            )?;
            let mode = arr(&r)
                .first()
                .map(|x| s(x, "inventory_mode"))
                .unwrap_or_default();
            let mut p = json!({"hostid": h.id, "inventory": {f.as_str(): value}});
            if mode == "-1" {
                p["inventory_mode"] = json!(0);
            }
            c.call("host.update", p)?;
            ok(&[("hostid", h.id), ("field", f.clone())]);
            Ok(())
        }
        HostCommand::SetProxy {
            hosts,
            proxy,
            dry_run,
        } => {
            let hs = resolve_list(c, &HOST, hosts)?;
            let px = resolve_one(c, &PROXY, proxy)?;
            if dry(
                *dry_run,
                &format!("hosts {} -> proxy {}", names(&hs), px.name),
            ) {
                return Ok(());
            }
            hosts_update(c, &hs, &json!({"monitored_by": 1, "proxyid": px.id}))?;
            ok(&[("hosts", names(&hs)), ("proxy", px.name)]);
            Ok(())
        }
        HostCommand::SetProxyGroup {
            hosts,
            proxy_group,
            dry_run,
        } => {
            let hs = resolve_list(c, &HOST, hosts)?;
            let pg = resolve_one(c, &PROXYGROUP, proxy_group)?;
            if dry(
                *dry_run,
                &format!("hosts {} -> proxy group {}", names(&hs), pg.name),
            ) {
                return Ok(());
            }
            hosts_update(c, &hs, &json!({"monitored_by": 2, "proxy_groupid": pg.id}))?;
            ok(&[("hosts", names(&hs)), ("proxy_group", pg.name)]);
            Ok(())
        }
        HostCommand::ClearProxy { hosts, dry_run } => {
            let hs = resolve_list(c, &HOST, hosts)?;
            if dry(*dry_run, &format!("hosts {} -> server", names(&hs))) {
                return Ok(());
            }
            hosts_update(c, &hs, &json!({"monitored_by": 0}))?;
            ok(&[("hosts", names(&hs)), ("monitored_by", "server".into())]);
            Ok(())
        }
    }
}

fn active_code(v: &str) -> Result<u8> {
    match v {
        "ok" | "1" => Ok(1),
        "down" | "2" => Ok(2),
        "unknown" | "0" => Ok(0),
        _ => Err(Error::Config("--active must be ok, down or unknown".into())),
    }
}

/// `useip`: 1 for ip, 0 for dns.
fn connection_code(v: &str) -> Result<u8> {
    match v {
        "ip" | "1" => Ok(1),
        "dns" | "0" => Ok(0),
        _ => Err(Error::Config("--connection must be ip or dns".into())),
    }
}

fn security_level(v: &str) -> Result<u8> {
    let t = [("noauthnopriv", 0), ("authnopriv", 1), ("authpriv", 2)];
    code(v, &t, "security level")
}

fn auth_protocol(v: &str) -> Result<u8> {
    let t = [
        ("md5", 0),
        ("sha1", 1),
        ("sha224", 2),
        ("sha256", 3),
        ("sha384", 4),
        ("sha512", 5),
    ];
    code(v, &t, "auth protocol")
}

fn priv_protocol(v: &str) -> Result<u8> {
    let t = [
        ("des", 0),
        ("aes", 1),
        ("aes128", 1),
        ("aes192", 2),
        ("aes256", 3),
        ("aes192c", 4),
        ("aes256c", 5),
    ];
    code(v, &t, "priv protocol")
}

fn type_code(t: &str) -> Result<u8> {
    Ok(match t {
        "agent" | "1" => 1,
        "snmp" | "2" => 2,
        "ipmi" | "3" => 3,
        "jmx" | "4" => 4,
        _ => {
            return Err(Error::Config(format!(
                "interface type '{t}' must be agent, snmp, ipmi or jmx"
            )))
        }
    })
}

fn default_port(t: u8) -> &'static str {
    match t {
        2 => "161",
        3 => "623",
        4 => "12345",
        _ => "10050",
    }
}

fn code(v: &str, table: &[(&str, u8)], what: &str) -> Result<u8> {
    let v = v.to_ascii_lowercase();
    table
        .iter()
        .find(|(n, c)| *n == v || c.to_string() == v)
        .map(|(_, c)| *c)
        .ok_or_else(|| Error::Config(format!("unknown {what} '{v}'")))
}

fn snmp_details(o: &IfaceOpts) -> Result<Option<Value>> {
    let mut d = Map::new();
    if let Some(v) = o.snmp_version {
        if !(1..=3).contains(&v) {
            return Err(Error::Config("--snmp-version must be 1, 2 or 3".into()));
        }
        d.insert("version".into(), json!(v));
    }
    if o.snmp_no_bulk {
        d.insert("bulk".into(), json!(0));
    }
    if let Some(v) = &o.snmp_community {
        d.insert("community".into(), json!(secret_value(v)?));
    }
    if let Some(v) = o.snmp_max_repetitions {
        d.insert("max_repetitions".into(), json!(v));
    }
    if let Some(v) = &o.snmp_security_name {
        d.insert("securityname".into(), json!(v));
    }
    if let Some(v) = &o.snmp_context_name {
        d.insert("contextname".into(), json!(v));
    }
    if let Some(v) = &o.snmp_security_level {
        d.insert("securitylevel".into(), json!(security_level(v)?));
    }
    if let Some(v) = &o.snmp_auth_protocol {
        d.insert("authprotocol".into(), json!(auth_protocol(v)?));
    }
    if let Some(v) = &o.snmp_auth_passphrase {
        d.insert("authpassphrase".into(), json!(secret_value(v)?));
    }
    if let Some(v) = &o.snmp_priv_protocol {
        d.insert("privprotocol".into(), json!(priv_protocol(v)?));
    }
    if let Some(v) = &o.snmp_priv_passphrase {
        d.insert("privpassphrase".into(), json!(secret_value(v)?));
    }
    Ok(if d.is_empty() {
        None
    } else {
        Some(Value::Object(d))
    })
}

fn address(o: &IfaceOpts, p: &mut Value) -> Result<()> {
    if let Some(ip) = &o.ip {
        p["ip"] = json!(ip);
    }
    if let Some(dns) = &o.dns {
        p["dns"] = json!(dns);
    }
    let useip = match (&o.connection, &o.ip, &o.dns) {
        (Some(cn), _, _) => Some(connection_code(cn)?),
        (None, Some(_), Some(_)) => {
            return Err(Error::Config(
                "both --ip and --dns given: add --connection ip|dns".into(),
            ))
        }
        (None, Some(_), None) => Some(1),
        (None, None, Some(_)) => Some(0),
        (None, None, None) => None,
    };
    if let Some(u) = useip {
        p["useip"] = json!(u);
    }
    if let Some(port) = &o.port {
        p["port"] = json!(port);
    }
    Ok(())
}

pub fn iface(c: &Client, cmd: &IfaceCommand, json: bool) -> Result<()> {
    match cmd {
        IfaceCommand::List { host } => {
            let h = resolve_one(c, &HOST, host)?;
            let r = c.call(
                "hostinterface.get",
                json!({"hostids": [h.id], "output": ["interfaceid", "type", "main", "useip", "ip", "dns", "port", "available", "error"]}),
            )?;
            let mut t = Table::new(&["id", "type", "default", "address", "port", "avail", "error"]);
            for i in arr(&r) {
                let addr = if s(i, "useip") == "1" {
                    s(i, "ip")
                } else {
                    s(i, "dns")
                };
                t.push(vec![
                    s(i, "interfaceid"),
                    iface_type(&s(i, "type")).into(),
                    if s(i, "main") == "1" { "yes" } else { "" }.into(),
                    addr,
                    s(i, "port"),
                    avail(&s(i, "available")).into(),
                    clean(&s(i, "error"), 100),
                ]);
            }
            t.print(json);
            Ok(())
        }
        IfaceCommand::Create { host, kind, opts } => {
            let h = resolve_one(c, &HOST, host)?;
            let ty = type_code(kind)?;
            if opts.ip.is_none() && opts.dns.is_none() {
                return Err(Error::Config("give --ip or --dns".into()));
            }
            let existing = host_ifaces(c, &h.id)?;
            let has_main = existing
                .iter()
                .any(|i| s(i, "type") == ty.to_string() && s(i, "main") == "1");
            let main = opts.default || !has_main;
            let mut p = json!({"hostid": h.id, "type": ty, "main": if main { 1 } else { 0 },
                               "ip": "", "dns": "", "port": default_port(ty)});
            address(opts, &mut p)?;
            if ty == 2 {
                let mut d = snmp_details(opts)?.unwrap_or_else(|| json!({}));
                if d.get("version").is_none() {
                    d["version"] = json!(2);
                }
                if d.get("bulk").is_none() {
                    d["bulk"] = json!(1);
                }
                if d["version"] != json!(3) && d.get("community").is_none() {
                    d["community"] = json!("{$SNMP_COMMUNITY}");
                }
                p["details"] = d;
            }
            let new_id = if host_update_ifaces(c)? {
                if let Some(o) = p.as_object_mut() {
                    o.remove("hostid");
                }
                // Keep every interface by id. Zabbix 8.0 refuses a new default added in the
                // same call that demotes the old one, so add it as secondary, then swap.
                let mut list: Vec<Value> = existing.iter().map(keep_iface).collect();
                let swap = main && has_main;
                if swap {
                    p["main"] = json!(0);
                }
                list.push(p);
                c.call("host.update", json!({"hostid": h.id, "interfaces": list}))?;
                let before: Vec<String> = existing.iter().map(|i| s(i, "interfaceid")).collect();
                let id = host_ifaces(c, &h.id)?
                    .iter()
                    .map(|i| s(i, "interfaceid"))
                    .find(|i| !before.contains(i))
                    .unwrap_or_else(|| "?".into());
                if swap && id != "?" {
                    let mut list = default_swap(&existing, ty, None);
                    list.push(json!({"interfaceid": id, "main": 1}));
                    c.call("host.update", json!({"hostid": h.id, "interfaces": list}))?;
                }
                id
            } else {
                let r = c.call("hostinterface.create", p)?;
                field(&r, "interfaceids")
                    .first()
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string()
            };
            ok(&[("interfaceid", new_id)]);
            Ok(())
        }
        IfaceCommand::Update { id, opts } => {
            let mut p = json!({"interfaceid": id});
            address(opts, &mut p)?;
            if opts.default {
                p["main"] = json!(1);
            }
            if let Some(d) = snmp_details(opts)? {
                p["details"] = d;
            }
            if p.as_object().map(|o| o.len()).unwrap_or(0) == 1 {
                return Err(Error::Config("nothing to change".into()));
            }
            if host_update_ifaces(c)? {
                let (hostid, all) = iface_host(c, id)?;
                let target = all.iter().find(|i| s(i, "interfaceid") == *id);
                let ty: u8 = target
                    .map(|i| s(i, "type"))
                    .unwrap_or_default()
                    .parse()
                    .unwrap_or(0);
                // Promoting without demoting leaves two defaults of one type in 8.0.
                let demote = if opts.default {
                    Some(id.as_str())
                } else {
                    None
                };
                let mut list: Vec<Value> = if opts.default {
                    default_swap(&all, ty, demote)
                } else {
                    all.iter()
                        .filter(|i| s(i, "interfaceid") != *id)
                        .map(keep_iface)
                        .collect()
                };
                list.push(p);
                list.sort_by_key(|i| s(i, "interfaceid").parse::<u64>().unwrap_or(0));
                c.call("host.update", json!({"hostid": hostid, "interfaces": list}))?;
            } else {
                c.call("hostinterface.update", p)?;
            }
            ok(&[("interfaceid", id.clone())]);
            Ok(())
        }
        IfaceCommand::Delete { id } => {
            if host_update_ifaces(c)? {
                let (hostid, all) = iface_host(c, id)?;
                let list: Vec<Value> = all
                    .iter()
                    .filter(|i| s(i, "interfaceid") != *id)
                    .map(keep_iface)
                    .collect();
                c.call("host.update", json!({"hostid": hostid, "interfaces": list}))?;
            } else {
                c.call("hostinterface.delete", json!([id]))?;
            }
            ok(&[("deleted", id.clone())]);
            Ok(())
        }
    }
}

/// Zabbix 8.0 removed hostinterface.create/update/delete: interfaces are then written with
/// host.update, which replaces the whole list (an entry with only `interfaceid` is kept as is).
fn host_update_ifaces(c: &Client) -> Result<bool> {
    Ok(c.api_version()?.0 >= 8)
}

fn host_ifaces(c: &Client, hostid: &str) -> Result<Vec<Value>> {
    let r = c.call(
        "hostinterface.get",
        json!({"hostids": [hostid], "output": ["interfaceid", "hostid", "type", "main"], "sortfield": "interfaceid"}),
    )?;
    Ok(arr(&r).to_vec())
}

/// Host of an interface, and all that host's interfaces.
fn iface_host(c: &Client, id: &str) -> Result<(String, Vec<Value>)> {
    let r = c.call(
        "hostinterface.get",
        json!({"interfaceids": [id], "output": ["interfaceid", "hostid"]}),
    )?;
    let hostid = arr(&r)
        .iter()
        .find(|i| s(i, "interfaceid") == id)
        .map(|i| s(i, "hostid"))
        .ok_or_else(|| Error::NotFound(format!("interface {id}")))?;
    let all = host_ifaces(c, &hostid)?;
    Ok((hostid, all))
}

fn keep_iface(i: &Value) -> Value {
    json!({"interfaceid": s(i, "interfaceid")})
}

/// Every interface kept by id, the current default of type `ty` demoted; `skip` is left out.
fn default_swap(all: &[Value], ty: u8, skip: Option<&str>) -> Vec<Value> {
    all.iter()
        .filter(|i| Some(s(i, "interfaceid").as_str()) != skip)
        .map(|i| {
            if s(i, "type") == ty.to_string() && s(i, "main") == "1" {
                json!({"interfaceid": s(i, "interfaceid"), "main": 0})
            } else {
                keep_iface(i)
            }
        })
        .collect()
}
