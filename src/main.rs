//! zabctl: compact Zabbix API client for coding agents.

mod client;
mod cmd;
mod output;
mod time;

use clap::{Parser, Subcommand};
use cmd::{config, group, host, macros, maint, monitor, proxy, template, user};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "zabctl",
    version,
    about = "Compact Zabbix API client (TSV output, token-frugal)",
    after_help = "Names accept exact names, numeric IDs, or `*` wildcards; lists are comma-separated.\n\
                  Exit codes: 0 ok, 1 API error, 2 usage, 3 config or token, 4 network, 5 not found."
)]
struct Cli {
    /// Instance name: reads ZABBIX_<NAME>_URL and ZABBIX_<NAME>_API_TOKEN instead of ZABBIX_URL and ZABBIX_API_TOKEN.
    #[arg(short, long, global = true, env = "ZABCTL_INSTANCE")]
    instance: Option<String>,
    /// One JSON object per line instead of TSV.
    #[arg(long, global = true)]
    json: bool,
    /// HTTP timeout in seconds.
    #[arg(long, global = true, default_value_t = 30)]
    timeout: u64,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check URL, API version and token.
    Check,
    /// Active problems, newest first.
    Problems(monitor::ProblemsArgs),
    /// Problem and recovery events of triggers, hosts or groups.
    Events(monitor::EventsArgs),
    /// Items with their last value: of a host, a template, or across all hosts.
    Items(monitor::ItemsArgs),
    /// Values of one item over a window.
    History(monitor::HistoryArgs),
    /// Acknowledge, comment, close, change severity, suppress events.
    Ack(monitor::AckArgs),
    /// List hosts (shortcut for `host list`).
    Hosts(host::ListArgs),
    /// Hosts: list, show, create, update, delete, monitor, inventory, proxy.
    #[command(subcommand)]
    Host(host::HostCommand),
    /// Host interfaces (agent, SNMP, IPMI, JMX).
    #[command(subcommand)]
    Iface(host::IfaceCommand),
    /// Host groups.
    #[command(subcommand)]
    Group(group::GroupCommand),
    /// Template groups.
    #[command(subcommand)]
    Tgroup(group::GroupCommand),
    /// Templates and their links to hosts and other templates.
    #[command(subcommand)]
    Template(template::TemplateCommand),
    /// User macros (host, template, global).
    #[command(subcommand)]
    Macro(macros::MacroCommand),
    /// Maintenance periods.
    #[command(subcommand)]
    Maint(maint::MaintCommand),
    /// Proxies and proxy groups.
    #[command(subcommand)]
    Proxy(proxy::ProxyCommand),
    /// Users.
    #[command(subcommand)]
    User(user::UserCommand),
    /// User groups and their permissions.
    #[command(subcommand)]
    Usergroup(user::UserGroupCommand),
    /// Media types.
    #[command(subcommand)]
    Media(config::MediaCommand),
    /// Export configuration to files (one per object).
    Export(config::ExportArgs),
    /// Import configuration files; --dry-run shows the changes first.
    Import(config::ImportArgs),
    /// Run zabctl commands from a file, one per line (`#` comments allowed).
    Batch {
        file: PathBuf,
        /// Continue after a failed line.
        #[arg(long)]
        keep_going: bool,
    },
    /// Any API method; prints the result as JSON, one array element per line.
    Call(monitor::CallArgs),
}

/// `zabctl ... | head` closes stdout early: stop quietly instead of panicking with code 101.
fn quiet_broken_pipe() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or("");
        // os error 32: EPIPE on Unix; 232: ERROR_NO_DATA ("pipe is being closed") on Windows.
        let broken = msg.contains("os error 32)") || msg.contains("os error 232)");
        if msg.contains("failed printing to stdout") && broken {
            std::process::exit(0);
        }
        default(info);
    }));
}

fn main() {
    quiet_broken_pipe();
    let cli = Cli::parse();
    let json = cli.json;
    if let Command::Batch { file, keep_going } = &cli.command {
        let mut global: Vec<String> = Vec::new();
        if let Some(i) = &cli.instance {
            global.extend(["--instance".into(), i.clone()]);
        }
        if json {
            global.push("--json".into());
        }
        global.extend(["--timeout".into(), cli.timeout.to_string()]);
        if let Err(e) = config::batch(file, *keep_going, &global) {
            eprintln!("zabctl: {e}");
            std::process::exit(e.exit_code());
        }
        return;
    }
    let result = client::Client::from_env(cli.instance.as_deref(), cli.timeout).and_then(|c| {
        match &cli.command {
            Command::Check => monitor::check(&c),
            Command::Problems(a) => monitor::problems(&c, a, json),
            Command::Events(a) => monitor::events(&c, a, json),
            Command::Items(a) => monitor::items(&c, a, json),
            Command::History(a) => monitor::history(&c, a, json),
            Command::Ack(a) => monitor::ack(&c, a),
            Command::Hosts(a) => host::list(&c, a, json),
            Command::Host(h) => host::run(&c, h, json),
            Command::Iface(i) => host::iface(&c, i, json),
            Command::Group(g) => group::run(&c, &group::HOSTS, g, json),
            Command::Tgroup(g) => group::run(&c, &group::TEMPLATES, g, json),
            Command::Template(t) => template::run(&c, t, json),
            Command::Macro(m) => macros::run(&c, m, json),
            Command::Maint(m) => maint::run(&c, m, json),
            Command::Proxy(p) => proxy::run(&c, p, json),
            Command::User(u) => user::user(&c, u, json),
            Command::Usergroup(u) => user::usergroup(&c, u, json),
            Command::Media(m) => config::media(&c, m, json),
            Command::Export(a) => config::export(&c, a),
            Command::Import(a) => config::import(&c, a),
            Command::Call(a) => monitor::call(&c, a),
            Command::Batch { .. } => unreachable!(),
        }
    });
    if let Err(e) = result {
        eprintln!("zabctl: {e}");
        std::process::exit(e.exit_code());
    }
}
