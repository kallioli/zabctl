//! Host groups and template groups share one implementation.

use super::{
    arr, dry, field, grant, id_objs, ids, names, ok, perm_label, resolve_list, resolve_one, s,
    split_opt, Kind, Obj, HOST, HOSTGROUP, PROXY, PROXYGROUP, TEMPLATE, TEMPLATEGROUP, USERGROUP,
};
use crate::client::{Client, Error, Result};
use crate::output::{print_kv, warn_truncated, Table};
use clap::Subcommand;
use serde_json::{json, Value};

/// API vocabulary of one group family.
pub struct Family {
    pub group: Kind,
    pub member: Kind,
    pub member_label: &'static str,
    pub select_members: &'static str,
    pub members_key: &'static str,
    pub rights_key: &'static str,
    pub rights_select: &'static str,
    pub create: &'static str,
    pub delete: &'static str,
    pub massadd: &'static str,
    pub massadd_members: &'static str,
    pub massadd_groups: &'static str,
    pub massremove: &'static str,
    pub massremove_members: &'static str,
}

pub const HOSTS: Family = Family {
    group: HOSTGROUP,
    member: HOST,
    member_label: "hosts",
    select_members: "selectHosts",
    members_key: "hosts",
    rights_key: "hostgroup_rights",
    rights_select: "selectHostGroupRights",
    create: "hostgroup.create",
    delete: "hostgroup.delete",
    massadd: "host.massadd",
    massadd_members: "hosts",
    massadd_groups: "groups",
    massremove: "host.massremove",
    massremove_members: "hostids",
};

pub const TEMPLATES: Family = Family {
    group: TEMPLATEGROUP,
    member: TEMPLATE,
    member_label: "templates",
    select_members: "selectTemplates",
    members_key: "templates",
    rights_key: "templategroup_rights",
    rights_select: "selectTemplateGroupRights",
    create: "templategroup.create",
    delete: "templategroup.delete",
    massadd: "template.massadd",
    massadd_members: "templates",
    massadd_groups: "groups",
    massremove: "template.massremove",
    massremove_members: "templateids",
};

#[derive(Subcommand)]
pub enum GroupCommand {
    /// List groups with their member count (and names with --members).
    List {
        /// Name filter; plain text means "contains", `*` a whole-name pattern.
        pattern: Option<String>,
        /// Show member names.
        #[arg(long)]
        members: bool,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
    },
    /// One group: members and user group permissions.
    Show { group: String },
    /// Create a group, optionally granting user groups read-write or read-only access.
    Create {
        group: String,
        /// User group(s) given read-write access, comma-separated.
        #[arg(long)]
        rw: Option<String>,
        /// User group(s) given read-only access, comma-separated.
        #[arg(long)]
        ro: Option<String>,
    },
    /// Delete a group; refuses while it has members unless --force.
    Delete {
        group: String,
        #[arg(long)]
        force: bool,
    },
    /// Add members to groups: `add HOSTS GROUPS` (comma-separated, `*` allowed).
    Add {
        members: String,
        groups: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove members from groups.
    Remove {
        members: String,
        groups: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Add every member of SRC to DEST as well.
    Extend {
        src: String,
        dest: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Move every member of SRC to DEST (added to DEST, then removed from SRC; undone on failure).
    Move {
        src: String,
        dest: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// User groups with access to these groups.
    Permissions {
        /// Group name(s), comma-separated.
        groups: String,
    },
    /// Host groups only: monitor all hosts of a group through a proxy.
    SetProxy {
        group: String,
        proxy: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Host groups only: monitor all hosts of a group through a proxy group (Zabbix 7.0+).
    SetProxyGroup {
        group: String,
        proxy_group: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

fn members(c: &Client, f: &Family, group: &Obj) -> Result<Vec<Obj>> {
    let r = c.call(
        f.group.method,
        json!({"groupids": [group.id], "output": ["groupid"], f.select_members: [f.member.id, f.member.fields[0]]}),
    )?;
    Ok(arr(&r)
        .first()
        .map(|g| {
            field(g, f.members_key)
                .iter()
                .map(|m| Obj {
                    id: s(m, f.member.id),
                    name: s(m, f.member.fields[0]),
                })
                .collect()
        })
        .unwrap_or_default())
}

fn add(c: &Client, f: &Family, ms: &[Obj], gs: &[Obj]) -> Result<()> {
    c.call(f.massadd, json!({f.massadd_members: id_objs(f.member.id, ms), f.massadd_groups: id_objs("groupid", gs)}))?;
    Ok(())
}

fn remove(c: &Client, f: &Family, ms: &[Obj], gs: &[Obj]) -> Result<()> {
    c.call(
        f.massremove,
        json!({f.massremove_members: ids(ms), "groupids": ids(gs)}),
    )?;
    Ok(())
}

fn require_hosts(f: &Family) -> Result<()> {
    if f.member_label != "hosts" {
        return Err(Error::Config("proxies apply to host groups only".into()));
    }
    Ok(())
}

fn set_monitoring(
    c: &Client,
    f: &Family,
    group: &str,
    extra: Value,
    label: &str,
    dry_run: bool,
) -> Result<()> {
    require_hosts(f)?;
    let g = resolve_one(c, &f.group, group)?;
    let ms = members(c, f, &g)?;
    if ms.is_empty() {
        return Err(Error::NotFound(format!("hosts in group {}", g.name)));
    }
    if dry(
        dry_run,
        &format!("{} hosts of {} -> {label}", ms.len(), g.name),
    ) {
        return Ok(());
    }
    let mut p = json!({"hosts": id_objs("hostid", &ms)});
    if let (Some(pm), Some(em)) = (p.as_object_mut(), extra.as_object()) {
        pm.extend(em.clone());
    }
    c.call("host.massupdate", p)?;
    ok(&[
        ("group", g.name),
        ("hosts", ms.len().to_string()),
        ("monitored_by", label.to_string()),
    ]);
    Ok(())
}

pub fn run(c: &Client, f: &Family, cmd: &GroupCommand, json: bool) -> Result<()> {
    match cmd {
        GroupCommand::List {
            pattern,
            members: show,
            limit,
        } => {
            let mut p = json!({"output": ["groupid", "name"], "sortfield": "name", "limit": limit,
                               f.select_members: if *show { json!([f.member.fields[0]]) } else { json!("count") }});
            if let Some(pat) = pattern {
                p["search"] = json!({"name": pat});
                p["searchWildcardsEnabled"] = json!(pat.contains('*'));
            }
            let r = c.call(f.group.method, p)?;
            let mut t = Table::new(&["groupid", "name", f.member_label]);
            for g in arr(&r) {
                let m = if *show {
                    field(g, f.members_key)
                        .iter()
                        .map(|x| s(x, f.member.fields[0]))
                        .collect::<Vec<_>>()
                        .join(",")
                } else {
                    s(g, f.members_key)
                };
                t.push(vec![s(g, "groupid"), s(g, "name"), m]);
            }
            t.print(json);
            warn_truncated(arr(&r).len(), *limit);
            Ok(())
        }
        GroupCommand::Show { group } => {
            let g = resolve_one(c, &f.group, group)?;
            let ms = members(c, f, &g)?;
            let ug = c.call(
                "usergroup.get",
                json!({"output": ["name"], f.rights_select: ["id", "permission"]}),
            )?;
            let perms: Vec<String> = arr(&ug)
                .iter()
                .filter_map(|u| {
                    field(u, f.rights_key)
                        .iter()
                        .find(|r| s(r, "id") == g.id)
                        .map(|r| format!("{}:{}", s(u, "name"), perm_label(&s(r, "permission"))))
                })
                .collect();
            let mut shown: Vec<&str> = ms.iter().take(50).map(|m| m.name.as_str()).collect();
            if ms.len() > 50 {
                shown.push("…");
            }
            print_kv(
                &[
                    ("groupid", g.id.clone()),
                    ("name", g.name.clone()),
                    (f.member_label, ms.len().to_string()),
                    ("members", shown.join(",")),
                    ("permissions", perms.join(",")),
                ],
                json,
            );
            Ok(())
        }
        GroupCommand::Create { group, rw, ro } => {
            let rw_g = if rw.is_some() {
                super::resolve(c, &USERGROUP, &split_opt(rw))?
            } else {
                vec![]
            };
            let ro_g = if ro.is_some() {
                super::resolve(c, &USERGROUP, &split_opt(ro))?
            } else {
                vec![]
            };
            let r = c.call(f.create, json!({"name": group}))?;
            let id = field(&r, "groupids")
                .first()
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            grant(c, &rw_g, f.rights_key, std::slice::from_ref(&id), Some(3))?;
            grant(c, &ro_g, f.rights_key, std::slice::from_ref(&id), Some(2))?;
            ok(&[("groupid", id), ("rw", names(&rw_g)), ("ro", names(&ro_g))]);
            Ok(())
        }
        GroupCommand::Delete { group, force } => {
            let g = resolve_one(c, &f.group, group)?;
            let ms = members(c, f, &g)?;
            if !ms.is_empty() && !force {
                return Err(Error::Config(format!(
                    "{} still has {} {}: use --force",
                    g.name,
                    ms.len(),
                    f.member_label
                )));
            }
            c.call(f.delete, json!([g.id]))?;
            ok(&[("deleted", g.name)]);
            Ok(())
        }
        GroupCommand::Add {
            members: m,
            groups,
            dry_run,
        } => {
            let ms = resolve_list(c, &f.member, m)?;
            let gs = resolve_list(c, &f.group, groups)?;
            if dry(
                *dry_run,
                &format!("add {} {} to {}", ms.len(), f.member_label, names(&gs)),
            ) {
                println!("{}", names(&ms));
                return Ok(());
            }
            add(c, f, &ms, &gs)?;
            ok(&[(f.member_label, names(&ms)), ("groups", names(&gs))]);
            Ok(())
        }
        GroupCommand::Remove {
            members: m,
            groups,
            dry_run,
        } => {
            let ms = resolve_list(c, &f.member, m)?;
            let gs = resolve_list(c, &f.group, groups)?;
            if dry(
                *dry_run,
                &format!("remove {} {} from {}", ms.len(), f.member_label, names(&gs)),
            ) {
                println!("{}", names(&ms));
                return Ok(());
            }
            remove(c, f, &ms, &gs)?;
            ok(&[(f.member_label, names(&ms)), ("groups", names(&gs))]);
            Ok(())
        }
        GroupCommand::Extend { src, dest, dry_run } => {
            let s_g = resolve_one(c, &f.group, src)?;
            let d_g = resolve_one(c, &f.group, dest)?;
            let ms = members(c, f, &s_g)?;
            if ms.is_empty() {
                return Err(Error::NotFound(format!(
                    "{} in group {}",
                    f.member_label, s_g.name
                )));
            }
            if dry(
                *dry_run,
                &format!(
                    "add {} {} of {} to {}",
                    ms.len(),
                    f.member_label,
                    s_g.name,
                    d_g.name
                ),
            ) {
                return Ok(());
            }
            add(c, f, &ms, std::slice::from_ref(&d_g))?;
            ok(&[("added", ms.len().to_string()), ("to", d_g.name)]);
            Ok(())
        }
        GroupCommand::Move { src, dest, dry_run } => {
            let s_g = resolve_one(c, &f.group, src)?;
            let d_g = resolve_one(c, &f.group, dest)?;
            let ms = members(c, f, &s_g)?;
            if ms.is_empty() {
                return Err(Error::NotFound(format!(
                    "{} in group {}",
                    f.member_label, s_g.name
                )));
            }
            if dry(
                *dry_run,
                &format!(
                    "move {} {} from {} to {}",
                    ms.len(),
                    f.member_label,
                    s_g.name,
                    d_g.name
                ),
            ) {
                return Ok(());
            }
            let already: Vec<String> = members(c, f, &d_g)?.into_iter().map(|m| m.id).collect();
            add(c, f, &ms, std::slice::from_ref(&d_g))?;
            if let Err(e) = remove(c, f, &ms, std::slice::from_ref(&s_g)) {
                let added: Vec<Obj> = ms
                    .iter()
                    .filter(|m| !already.contains(&m.id))
                    .cloned()
                    .collect();
                if !added.is_empty() {
                    let _ = remove(c, f, &added, std::slice::from_ref(&d_g));
                }
                return Err(Error::Api(format!(
                    "move undone, removal from {} failed: {e}",
                    s_g.name
                )));
            }
            ok(&[
                ("moved", ms.len().to_string()),
                ("from", s_g.name),
                ("to", d_g.name),
            ]);
            Ok(())
        }
        GroupCommand::Permissions { groups } => {
            let gs = resolve_list(c, &f.group, groups)?;
            let ug = c.call(
                "usergroup.get",
                json!({"output": ["name"], f.rights_select: ["id", "permission"]}),
            )?;
            let mut t = Table::new(&["group", "usergroup", "permission"]);
            for g in &gs {
                for u in arr(&ug) {
                    if let Some(r) = field(u, f.rights_key).iter().find(|r| s(r, "id") == g.id) {
                        t.push(vec![
                            g.name.clone(),
                            s(u, "name"),
                            perm_label(&s(r, "permission")).into(),
                        ]);
                    }
                }
            }
            t.print(json);
            Ok(())
        }
        GroupCommand::SetProxy {
            group,
            proxy,
            dry_run,
        } => {
            require_hosts(f)?;
            let px = resolve_one(c, &PROXY, proxy)?;
            set_monitoring(
                c,
                f,
                group,
                json!({"monitored_by": 1, "proxyid": px.id}),
                &format!("proxy:{}", px.name),
                *dry_run,
            )
        }
        GroupCommand::SetProxyGroup {
            group,
            proxy_group,
            dry_run,
        } => {
            require_hosts(f)?;
            let pg = resolve_one(c, &PROXYGROUP, proxy_group)?;
            set_monitoring(
                c,
                f,
                group,
                json!({"monitored_by": 2, "proxy_groupid": pg.id}),
                &format!("proxygroup:{}", pg.name),
                *dry_run,
            )
        }
    }
}
