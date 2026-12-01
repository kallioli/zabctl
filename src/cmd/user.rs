//! Users and user groups. Passwords never appear on the command line or in the output.

use super::{
    arr, dry, field, grant, id_objs, ids, names, names_of, ok, perm_label, permission,
    random_password, resolve, resolve_list, resolve_one, s, secret_value, split_opt, Obj,
    HOSTGROUP, MEDIATYPE, ROLE, TEMPLATEGROUP, USER, USERGROUP,
};
use crate::client::{Client, Error, Result};
use crate::output::{print_kv, warn_truncated, Table};
use clap::Subcommand;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub enum UserCommand {
    /// List users with role and groups.
    List {
        /// Username filter; plain text means "contains", `*` a whole-name pattern.
        pattern: Option<String>,
        /// Only users with this role (name or ID).
        #[arg(long)]
        role: Option<String>,
        /// Sort by name, id or role.
        #[arg(long, default_value = "name", value_parser = ["name", "id", "role"])]
        sort: String,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
    },
    /// One user: role, groups, media, session settings.
    Show { user: String },
    /// Create a user. Without --password a random one is set and not shown (for SSO/LDAP users).
    Create {
        username: String,
        /// User group(s), comma-separated (at least one).
        #[arg(long, required = true)]
        groups: String,
        /// Role name or ID; user, admin, superadmin, guest are the default roles.
        #[arg(long, default_value = "user")]
        role: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        surname: Option<String>,
        /// `-` reads the password from stdin, `env:VAR` from a variable.
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        autologin: bool,
        /// Session lifetime: 0 (never), 15m, 1h, 1d.
        #[arg(long)]
        autologout: Option<String>,
    },
    /// Create a user that only receives notifications through one media.
    Notification {
        /// Address for the media: email, phone, channel.
        sendto: String,
        /// Media type name or ID.
        mediatype: String,
        /// User group(s), comma-separated (at least one).
        #[arg(long, required = true)]
        groups: String,
        /// Username (default notification-user-<remarks>-<sendto>).
        #[arg(long)]
        username: Option<String>,
        /// Short note added to the generated username (20 characters max).
        #[arg(long)]
        remarks: Option<String>,
        #[arg(long, default_value = "user")]
        role: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Change a user.
    Update {
        user: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        surname: Option<String>,
        #[arg(long)]
        role: Option<String>,
        /// `-` (stdin) or `env:VAR`.
        #[arg(long)]
        password: Option<String>,
        /// Needed only to change the password of the token's own user: `-` or `env:VAR`.
        #[arg(long)]
        current_password: Option<String>,
        /// on or off.
        #[arg(long, value_parser = super::valid(super::on_off))]
        autologin: Option<String>,
        #[arg(long)]
        autologout: Option<String>,
    },
    /// Delete user(s).
    Delete { users: String },
    /// Add user(s) to user group(s), keeping their other members.
    AddToGroup { users: String, groups: String },
    /// Remove user(s) from user group(s).
    RemoveFromGroup { users: String, groups: String },
}

#[derive(Subcommand)]
pub enum UserGroupCommand {
    /// List user groups.
    List {
        pattern: Option<String>,
        /// Sort by name, id or users.
        #[arg(long, default_value = "name", value_parser = ["name", "id", "users"])]
        sort: String,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
    },
    /// One user group: users, frontend access, status, permissions.
    Show { group: String },
    /// Create a user group.
    Create {
        group: String,
        /// Frontend access: default, internal, ldap, disable.
        #[arg(long, default_value = "default", value_parser = super::valid(gui_code))]
        gui: String,
        #[arg(long)]
        disabled: bool,
    },
    /// Delete a user group; refuses while it has users unless --force.
    Delete {
        group: String,
        #[arg(long)]
        force: bool,
    },
    /// Permissions of a user group on host and template groups.
    Permissions { group: String },
    /// Give a user group access to host and/or template groups (other rights are kept).
    Grant {
        group: String,
        /// Host group(s), comma-separated.
        #[arg(long)]
        hostgroup: Option<String>,
        /// Template group(s), comma-separated.
        #[arg(long)]
        templategroup: Option<String>,
        /// ro, rw, deny, or none to remove the right.
        #[arg(long, value_parser = super::valid(permission))]
        permission: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

fn gui_code(v: &str) -> Result<u8> {
    match v {
        "default" | "0" => Ok(0),
        "internal" | "1" => Ok(1),
        "ldap" | "2" => Ok(2),
        "disable" | "disabled" | "3" => Ok(3),
        _ => Err(Error::Config(
            "--gui must be default, internal, ldap or disable".into(),
        )),
    }
}

fn role_id(c: &Client, r: &str) -> Result<String> {
    Ok(match r.to_ascii_lowercase().as_str() {
        "user" => "1".into(),
        "admin" => "2".into(),
        "superadmin" | "super_admin" => "3".into(),
        "guest" => "4".into(),
        _ => resolve_one(c, &ROLE, r)?.id,
    })
}

fn group_members(c: &Client, g: &Obj) -> Result<Vec<String>> {
    let r = c.call(
        "usergroup.get",
        json!({"usrgrpids": [g.id], "output": ["usrgrpid"], "selectUsers": ["userid"]}),
    )?;
    Ok(arr(&r)
        .first()
        .map(|x| field(x, "users").iter().map(|u| s(u, "userid")).collect())
        .unwrap_or_default())
}

fn set_members(c: &Client, g: &Obj, members: &[String]) -> Result<()> {
    let users: Vec<Value> = members.iter().map(|u| json!({"userid": u})).collect();
    c.call(
        "usergroup.update",
        json!({"usrgrpid": g.id, "users": users}),
    )?;
    Ok(())
}

pub fn user(c: &Client, cmd: &UserCommand, json: bool) -> Result<()> {
    match cmd {
        UserCommand::List {
            pattern,
            role,
            sort,
            limit,
        } => {
            // Zabbix 8.0 user.get sorts only by userid or username: sort by role here, which
            // needs every user before the limit applies.
            let by_role = sort == "role";
            let mut p = json!({"output": ["userid", "username", "name", "surname", "roleid"],
                               "selectRole": ["name"], "selectUsrgrps": ["name"],
                               "sortfield": if sort == "id" { "userid" } else { "username" }});
            if !by_role {
                p["limit"] = json!(limit);
            }
            if let Some(pat) = pattern {
                p["search"] = json!({"username": pat});
                p["searchWildcardsEnabled"] = json!(pat.contains('*'));
            }
            if let Some(r) = role {
                p["filter"] = json!({"roleid": role_id(c, r)?});
            }
            let r = c.call("user.get", p)?;
            let role_name = |u: &Value| s(u.get("role").unwrap_or(&Value::Null), "name");
            let mut list: Vec<&Value> = arr(&r).iter().collect();
            if by_role {
                list.sort_by_cached_key(|u| role_name(u).to_lowercase());
            }
            let total = list.len();
            let mut t = Table::new(&["userid", "username", "fullname", "role", "groups"]);
            for u in list.into_iter().take(*limit) {
                t.push(vec![
                    s(u, "userid"),
                    s(u, "username"),
                    format!("{} {}", s(u, "name"), s(u, "surname"))
                        .trim()
                        .to_string(),
                    role_name(u),
                    names_of(u, "usrgrps", "name"),
                ]);
            }
            t.print(json);
            if by_role {
                warn_truncated(total.min(*limit), if total > *limit { *limit } else { 0 });
            } else {
                warn_truncated(total, *limit);
            }
            Ok(())
        }
        UserCommand::Show { user: name } => {
            let u0 = resolve_one(c, &USER, name)?;
            let r = c.call(
                "user.get",
                json!({"userids": [u0.id], "output": ["userid", "username", "name", "surname", "autologin", "autologout",
                       "lang", "timezone"], "selectRole": ["name"], "selectUsrgrps": ["name"],
                       "selectMedias": ["mediatypeid", "sendto", "active"]}),
            )?;
            let u = arr(&r).first().cloned().unwrap_or_default();
            let mts = c.call("mediatype.get", json!({"output": ["mediatypeid", "name"]}))?;
            let mt = |id: &str| {
                arr(&mts)
                    .iter()
                    .find(|m| s(m, "mediatypeid") == id)
                    .map(|m| s(m, "name"))
                    .unwrap_or_default()
            };
            let medias = field(&u, "medias")
                .iter()
                .map(|m| {
                    let to = match m.get("sendto") {
                        Some(Value::Array(a)) => a
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("|"),
                        _ => s(m, "sendto"),
                    };
                    format!(
                        "{}:{}{}",
                        mt(&s(m, "mediatypeid")),
                        to,
                        if s(m, "active") == "1" {
                            " (disabled)"
                        } else {
                            ""
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            print_kv(
                &[
                    ("userid", s(&u, "userid")),
                    ("username", s(&u, "username")),
                    (
                        "name",
                        format!("{} {}", s(&u, "name"), s(&u, "surname"))
                            .trim()
                            .to_string(),
                    ),
                    ("role", s(u.get("role").unwrap_or(&Value::Null), "name")),
                    ("groups", names_of(&u, "usrgrps", "name")),
                    ("medias", medias),
                    (
                        "autologin",
                        if s(&u, "autologin") == "1" {
                            "on"
                        } else {
                            "off"
                        }
                        .into(),
                    ),
                    ("autologout", s(&u, "autologout")),
                ],
                json,
            );
            Ok(())
        }
        UserCommand::Create {
            username,
            groups,
            role,
            name,
            surname,
            password,
            autologin,
            autologout,
        } => {
            let gs = resolve_list(c, &USERGROUP, groups)?;
            let passwd = match password {
                Some(p) => secret_value(p)?,
                None => random_password()?,
            };
            let mut p = json!({"username": username, "passwd": passwd, "roleid": role_id(c, role)?,
                               "usrgrps": id_objs("usrgrpid", &gs), "autologin": if *autologin { 1 } else { 0 }});
            if let Some(n) = name {
                p["name"] = json!(n);
            }
            if let Some(sn) = surname {
                p["surname"] = json!(sn);
            }
            if let Some(a) = autologout {
                p["autologout"] = json!(a);
            }
            let r = c.call("user.create", p)?;
            let id = field(&r, "userids")
                .first()
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            ok(&[
                ("userid", id),
                (
                    "password",
                    if password.is_some() {
                        "set"
                    } else {
                        "random, not shown"
                    }
                    .into(),
                ),
            ]);
            Ok(())
        }
        UserCommand::Notification {
            sendto,
            mediatype,
            groups,
            username,
            remarks,
            role,
            dry_run,
        } => {
            let gs = resolve_list(c, &USERGROUP, groups)?;
            let mt = resolve_one(c, &MEDIATYPE, mediatype)?;
            let info = c.call(
                "mediatype.get",
                json!({"mediatypeids": [mt.id], "output": ["type"]}),
            )?;
            let is_email = arr(&info)
                .first()
                .map(|x| s(x, "type") == "0")
                .unwrap_or(false);
            let uname = username.clone().unwrap_or_else(|| {
                let tag: String = remarks
                    .clone()
                    .unwrap_or_default()
                    .chars()
                    .take(20)
                    .collect();
                let tag = if tag.is_empty() {
                    String::new()
                } else {
                    format!("{tag}-")
                };
                format!("notification-user-{tag}{sendto}")
            });
            if dry(
                *dry_run,
                &format!("create {uname} with {}:{sendto} in {}", mt.name, names(&gs)),
            ) {
                return Ok(());
            }
            let media = json!({"mediatypeid": mt.id, "sendto": if is_email { json!([sendto]) } else { json!(sendto) },
                               "active": 0, "severity": 63, "period": "1-7,00:00-24:00"});
            let r = c.call(
                "user.create",
                json!({"username": uname, "passwd": random_password()?, "roleid": role_id(c, role)?,
                       "usrgrps": id_objs("usrgrpid", &gs), "medias": [media]}),
            )?;
            let id = field(&r, "userids")
                .first()
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            ok(&[("userid", id), ("username", uname)]);
            Ok(())
        }
        UserCommand::Update {
            user: name,
            name: first,
            surname,
            role,
            password,
            current_password,
            autologin,
            autologout,
        } => {
            let u = resolve_one(c, &USER, name)?;
            let mut p = json!({"userid": u.id});
            if let Some(n) = first {
                p["name"] = json!(n);
            }
            if let Some(sn) = surname {
                p["surname"] = json!(sn);
            }
            if let Some(r) = role {
                p["roleid"] = json!(role_id(c, r)?);
            }
            if let Some(pw) = password {
                p["passwd"] = json!(secret_value(pw)?);
                if let Some(cur) = current_password {
                    p["current_passwd"] = json!(secret_value(cur)?);
                }
            }
            if let Some(a) = autologin {
                p["autologin"] = json!(if super::on_off(a)? { 1 } else { 0 });
            }
            if let Some(a) = autologout {
                p["autologout"] = json!(a);
            }
            if p.as_object().map(|o| o.len()).unwrap_or(0) == 1 {
                return Err(Error::Config("nothing to change".into()));
            }
            c.call("user.update", p)?;
            ok(&[("userid", u.id), ("username", u.name)]);
            Ok(())
        }
        UserCommand::Delete { users } => {
            let us = resolve_list(c, &USER, users)?;
            c.call("user.delete", json!(ids(&us)))?;
            ok(&[("deleted", names(&us))]);
            Ok(())
        }
        UserCommand::AddToGroup { users, groups } => {
            let us = resolve_list(c, &USER, users)?;
            let gs = resolve_list(c, &USERGROUP, groups)?;
            for g in &gs {
                let mut m = group_members(c, g)?;
                for u in &us {
                    if !m.contains(&u.id) {
                        m.push(u.id.clone());
                    }
                }
                set_members(c, g, &m)?;
            }
            ok(&[("users", names(&us)), ("groups", names(&gs))]);
            Ok(())
        }
        UserCommand::RemoveFromGroup { users, groups } => {
            let us = resolve_list(c, &USER, users)?;
            let gs = resolve_list(c, &USERGROUP, groups)?;
            let drop: Vec<String> = ids(&us);
            for g in &gs {
                let m: Vec<String> = group_members(c, g)?
                    .into_iter()
                    .filter(|u| !drop.contains(u))
                    .collect();
                set_members(c, g, &m)?;
            }
            ok(&[("users", names(&us)), ("groups", names(&gs))]);
            Ok(())
        }
    }
}

fn gui_label(v: &str) -> &'static str {
    match v {
        "1" => "internal",
        "2" => "ldap",
        "3" => "disabled",
        _ => "default",
    }
}

fn rights_rows(c: &Client, ug: &Value) -> Result<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    for (key, kind, label) in [
        ("hostgroup_rights", &HOSTGROUP, "host"),
        ("templategroup_rights", &TEMPLATEGROUP, "template"),
    ] {
        let rights = field(ug, key);
        if rights.is_empty() {
            continue;
        }
        let gids: Vec<String> = rights.iter().map(|r| s(r, "id")).collect();
        let g = c.call(
            kind.method,
            json!({"groupids": gids, "output": ["groupid", "name"]}),
        )?;
        for r in rights {
            let name = arr(&g)
                .iter()
                .find(|x| s(x, "groupid") == s(r, "id"))
                .map(|x| s(x, "name"))
                .unwrap_or_else(|| s(r, "id"));
            rows.push(vec![
                label.to_string(),
                name,
                perm_label(&s(r, "permission")).to_string(),
            ]);
        }
    }
    Ok(rows)
}

pub fn usergroup(c: &Client, cmd: &UserGroupCommand, json: bool) -> Result<()> {
    match cmd {
        UserGroupCommand::List {
            pattern,
            sort,
            limit,
        } => {
            let mut p = json!({"output": ["usrgrpid", "name", "gui_access", "users_status"], "selectUsers": ["username"],
                               "sortfield": if sort == "id" { "usrgrpid" } else { "name" }, "limit": limit});
            if let Some(pat) = pattern {
                p["search"] = json!({"name": pat});
                p["searchWildcardsEnabled"] = json!(pat.contains('*'));
            }
            let r = c.call("usergroup.get", p)?;
            let mut rows: Vec<&Value> = arr(&r).iter().collect();
            if sort == "users" {
                rows.sort_by_key(|g| std::cmp::Reverse(field(g, "users").len()));
            }
            let mut t = Table::new(&["usrgrpid", "name", "gui", "status", "users"]);
            for g in rows {
                t.push(vec![
                    s(g, "usrgrpid"),
                    s(g, "name"),
                    gui_label(&s(g, "gui_access")).into(),
                    if s(g, "users_status") == "1" {
                        "disabled"
                    } else {
                        "enabled"
                    }
                    .into(),
                    field(g, "users").len().to_string(),
                ]);
            }
            t.print(json);
            warn_truncated(arr(&r).len(), *limit);
            Ok(())
        }
        UserGroupCommand::Show { group } => {
            let g0 = resolve_one(c, &USERGROUP, group)?;
            let r = c.call(
                "usergroup.get",
                json!({"usrgrpids": [g0.id], "output": ["usrgrpid", "name", "gui_access", "users_status"],
                       "selectUsers": ["username"], "selectHostGroupRights": ["id", "permission"],
                       "selectTemplateGroupRights": ["id", "permission"]}),
            )?;
            let g = arr(&r).first().cloned().unwrap_or_default();
            let rights = rights_rows(c, &g)?
                .iter()
                .map(|r| format!("{}:{}:{}", r[0], r[1], r[2]))
                .collect::<Vec<_>>()
                .join(",");
            print_kv(
                &[
                    ("usrgrpid", s(&g, "usrgrpid")),
                    ("name", s(&g, "name")),
                    ("gui", gui_label(&s(&g, "gui_access")).into()),
                    (
                        "status",
                        if s(&g, "users_status") == "1" {
                            "disabled"
                        } else {
                            "enabled"
                        }
                        .into(),
                    ),
                    ("users", names_of(&g, "users", "username")),
                    ("permissions", rights),
                ],
                json,
            );
            Ok(())
        }
        UserGroupCommand::Create {
            group,
            gui,
            disabled,
        } => {
            let gui_code = gui_code(gui)?;
            let r = c.call(
                "usergroup.create",
                json!({"name": group, "gui_access": gui_code, "users_status": if *disabled { 1 } else { 0 }}),
            )?;
            ok(&[(
                "usrgrpid",
                field(&r, "usrgrpids")
                    .first()
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string(),
            )]);
            Ok(())
        }
        UserGroupCommand::Delete { group, force } => {
            let g = resolve_one(c, &USERGROUP, group)?;
            let m = group_members(c, &g)?;
            if !m.is_empty() && !force {
                return Err(Error::Config(format!(
                    "{} still has {} users: use --force",
                    g.name,
                    m.len()
                )));
            }
            c.call("usergroup.delete", json!([g.id]))?;
            ok(&[("deleted", g.name)]);
            Ok(())
        }
        UserGroupCommand::Permissions { group } => {
            let g0 = resolve_one(c, &USERGROUP, group)?;
            let r = c.call(
                "usergroup.get",
                json!({"usrgrpids": [g0.id], "output": ["usrgrpid"], "selectHostGroupRights": ["id", "permission"],
                       "selectTemplateGroupRights": ["id", "permission"]}),
            )?;
            let mut t = Table::new(&["type", "group", "permission"]);
            for row in rights_rows(c, arr(&r).first().unwrap_or(&Value::Null))? {
                t.push(row);
            }
            t.print(json);
            Ok(())
        }
        UserGroupCommand::Grant {
            group,
            hostgroup,
            templategroup,
            permission: perm,
            dry_run,
        } => {
            let g = resolve_one(c, &USERGROUP, group)?;
            let pv = permission(perm)?;
            if hostgroup.is_none() && templategroup.is_none() {
                return Err(Error::Config(
                    "give --hostgroup and/or --templategroup".into(),
                ));
            }
            let hgs = if hostgroup.is_some() {
                resolve(c, &HOSTGROUP, &split_opt(hostgroup))?
            } else {
                vec![]
            };
            let tgs = if templategroup.is_some() {
                resolve(c, &TEMPLATEGROUP, &split_opt(templategroup))?
            } else {
                vec![]
            };
            if dry(
                *dry_run,
                &format!(
                    "{} gets {perm} on host groups [{}] template groups [{}]",
                    g.name,
                    names(&hgs),
                    names(&tgs)
                ),
            ) {
                return Ok(());
            }
            if !hgs.is_empty() {
                grant(
                    c,
                    std::slice::from_ref(&g),
                    "hostgroup_rights",
                    &ids(&hgs),
                    pv,
                )?;
            }
            if !tgs.is_empty() {
                grant(
                    c,
                    std::slice::from_ref(&g),
                    "templategroup_rights",
                    &ids(&tgs),
                    pv,
                )?;
            }
            ok(&[("usergroup", g.name), ("permission", perm.clone())]);
            Ok(())
        }
    }
}
