//! Templates: listing, details, linking to hosts and to other templates.

use super::{
    arr, dry, field, id_objs, ids, names, names_of, ok, resolve_list, resolve_one, s, Obj, HOST,
    HOSTGROUP, TEMPLATE,
};
use crate::client::{Client, Error, Result};
use crate::output::{clean, print_kv, warn_truncated, Table};
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum TemplateCommand {
    /// List templates with the number of hosts using them.
    List {
        /// Name filter; plain text means "contains", `*` a whole-name pattern.
        pattern: Option<String>,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
    },
    /// One template: groups, linked templates, counts of hosts, items, triggers, macros.
    Show { template: String },
    /// Items of a template.
    Items {
        template: String,
        #[arg(short, long)]
        search: Option<String>,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
    },
    /// Link template(s) to host(s): `link TEMPLATES HOSTS` (comma-separated, `*` allowed). Keeps other links.
    Link {
        templates: String,
        /// Host name(s), comma-separated, `*` allowed.
        #[arg(required_unless_present = "group")]
        hosts: Option<String>,
        /// Also every host of these host group(s), comma-separated.
        #[arg(long)]
        group: Option<String>,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Unlink template(s) from host(s). Clears inherited items and their history unless --keep.
    Unlink {
        templates: String,
        /// Host name(s), comma-separated, `*` allowed.
        #[arg(required_unless_present = "group")]
        hosts: Option<String>,
        /// Also every host of these host group(s), comma-separated.
        #[arg(long)]
        group: Option<String>,
        /// Keep the inherited items, triggers and history as host-level objects.
        #[arg(long)]
        keep: bool,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Link SOURCE template(s) into DEST template(s), so DEST inherits from SOURCE.
    LinkTemplate {
        source: String,
        dest: String,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Unlink SOURCE template(s) from DEST template(s); clears inherited objects unless --keep.
    UnlinkTemplate {
        source: String,
        dest: String,
        #[arg(long)]
        keep: bool,
        /// Show what would change, write nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

/// Hosts named directly plus every host of the given groups, without duplicates.
fn target_hosts(c: &Client, hosts: &Option<String>, groups: &Option<String>) -> Result<Vec<Obj>> {
    let mut out = match hosts {
        Some(h) => resolve_list(c, &HOST, h)?,
        None => Vec::new(),
    };
    if let Some(g) = groups {
        let gids = ids(&resolve_list(c, &HOSTGROUP, g)?);
        let r = c.call(
            "host.get",
            json!({"groupids": gids, "output": ["hostid", "host"]}),
        )?;
        for h in arr(&r) {
            let o = Obj {
                id: s(h, "hostid"),
                name: s(h, "host"),
            };
            if !out.contains(&o) {
                out.push(o);
            }
        }
    }
    if out.is_empty() {
        return Err(Error::NotFound("hosts in the given groups".into()));
    }
    Ok(out)
}

pub fn run(c: &Client, cmd: &TemplateCommand, json: bool) -> Result<()> {
    match cmd {
        TemplateCommand::List { pattern, limit } => {
            let mut p = json!({"output": ["templateid", "host", "name"], "selectHosts": "count",
                               "sortfield": "host", "limit": limit});
            if let Some(pat) = pattern {
                p["search"] = json!({"host": pat, "name": pat});
                p["searchByAny"] = json!(true);
                p["searchWildcardsEnabled"] = json!(pat.contains('*'));
            }
            let r = c.call("template.get", p)?;
            let mut t = Table::new(&["templateid", "template", "hosts"]);
            for x in arr(&r) {
                t.push(vec![s(x, "templateid"), s(x, "host"), s(x, "hosts")]);
            }
            t.print(json);
            warn_truncated(arr(&r).len(), *limit);
            Ok(())
        }
        TemplateCommand::Show { template } => {
            let tp = resolve_one(c, &TEMPLATE, template)?;
            let r = c.call(
                "template.get",
                json!({"templateids": [tp.id], "output": ["templateid", "host", "name", "description"],
                       "selectTemplateGroups": ["name"], "selectParentTemplates": ["host"],
                       "selectTemplates": ["host"], "selectHosts": ["host"],
                       "selectItems": "count", "selectTriggers": "count", 
                       "selectDiscoveries": "count"}),
            )?;
            let x = arr(&r).first().cloned().unwrap_or_default();
            // selectMacros only accepts "extend" (full objects): count them separately.
            let macros = c.call(
                "usermacro.get",
                json!({"hostids": [tp.id], "countOutput": true}),
            )?;
            let hosts = field(&x, "hosts");
            let mut shown: Vec<String> = hosts.iter().take(30).map(|h| s(h, "host")).collect();
            if hosts.len() > 30 {
                shown.push("…".into());
            }
            print_kv(
                &[
                    ("templateid", s(&x, "templateid")),
                    ("template", s(&x, "host")),
                    ("name", s(&x, "name")),
                    ("groups", names_of(&x, "templategroups", "name")),
                    ("inherits_from", names_of(&x, "parentTemplates", "host")),
                    ("linked_into", names_of(&x, "templates", "host")),
                    ("hosts", format!("{} {}", hosts.len(), shown.join(","))),
                    ("items", s(&x, "items")),
                    ("triggers", s(&x, "triggers")),
                    ("discovery_rules", s(&x, "discoveries")),
                    ("macros", macros.as_str().unwrap_or("0").to_string()),
                    ("description", clean(&s(&x, "description"), 200)),
                ],
                json,
            );
            Ok(())
        }
        TemplateCommand::Items {
            template,
            search,
            limit,
        } => {
            let a = super::monitor::ItemsArgs {
                host_pos: None,
                host: None,
                template: Some(template.clone()),
                search: search.clone(),
                group_values: false,
                limit: *limit,
            };
            super::monitor::items(c, &a, json)
        }
        TemplateCommand::Link {
            templates,
            hosts,
            group,
            dry_run,
        } => {
            let ts = resolve_list(c, &TEMPLATE, templates)?;
            let hs = target_hosts(c, hosts, group)?;
            if dry(
                *dry_run,
                &format!("link {} to {} hosts", names(&ts), hs.len()),
            ) {
                println!("{}", names(&hs));
                return Ok(());
            }
            // host.massadd adds links; host.update with `templates` would replace them all.
            c.call(
                "host.massadd",
                json!({"hosts": id_objs("hostid", &hs), "templates": id_objs("templateid", &ts)}),
            )?;
            ok(&[("linked", names(&ts)), ("hosts", names(&hs))]);
            Ok(())
        }
        TemplateCommand::Unlink {
            templates,
            hosts,
            group,
            keep,
            dry_run,
        } => {
            let ts = resolve_list(c, &TEMPLATE, templates)?;
            let hs = target_hosts(c, hosts, group)?;
            let mode = if *keep { "keep" } else { "clear" };
            if dry(
                *dry_run,
                &format!("unlink ({mode}) {} from {} hosts", names(&ts), hs.len()),
            ) {
                println!("{}", names(&hs));
                return Ok(());
            }
            let key = if *keep {
                "templateids"
            } else {
                "templateids_clear"
            };
            c.call(
                "host.massremove",
                json!({"hostids": ids(&hs), key: ids(&ts)}),
            )?;
            ok(&[
                ("unlinked", names(&ts)),
                ("hosts", names(&hs)),
                ("mode", mode.into()),
            ]);
            Ok(())
        }
        TemplateCommand::LinkTemplate {
            source,
            dest,
            dry_run,
        } => {
            let src = resolve_list(c, &TEMPLATE, source)?;
            let dst = resolve_list(c, &TEMPLATE, dest)?;
            if dry(
                *dry_run,
                &format!("link {} into {}", names(&src), names(&dst)),
            ) {
                return Ok(());
            }
            c.call(
                "template.massadd",
                json!({"templates": id_objs("templateid", &dst), "templates_link": id_objs("templateid", &src)}),
            )?;
            ok(&[("linked", names(&src)), ("into", names(&dst))]);
            Ok(())
        }
        TemplateCommand::UnlinkTemplate {
            source,
            dest,
            keep,
            dry_run,
        } => {
            let src = resolve_list(c, &TEMPLATE, source)?;
            let dst = resolve_list(c, &TEMPLATE, dest)?;
            let mode = if *keep { "keep" } else { "clear" };
            if dry(
                *dry_run,
                &format!("unlink ({mode}) {} from {}", names(&src), names(&dst)),
            ) {
                return Ok(());
            }
            let key = if *keep {
                "templateids_link"
            } else {
                "templateids_clear"
            };
            c.call(
                "template.massremove",
                json!({"templateids": ids(&dst), key: ids(&src)}),
            )?;
            ok(&[
                ("unlinked", names(&src)),
                ("from", names(&dst)),
                ("mode", mode.into()),
            ]);
            Ok(())
        }
    }
}
