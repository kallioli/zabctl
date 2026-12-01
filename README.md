# zabctl

A compact Zabbix API client for the terminal, built to be driven by coding agents as well as
humans: short commands, TSV output, capped lists, no secret ever printed.

```console
$ zabctl problems --severity high
eventid	time	sev	ack	host	problem
4211	2026-11-30T20:49:49Z	high	no	db01	Space on /var is critically low (used > 90%)

$ zabctl history 'web01:system.cpu.load[all,avg1]' --since 12h --summary
item	Load average (1m avg) (system.cpu.load[all,avg1])
units	
from	2026-11-30T09:01:12Z
to	2026-11-30T21:00:12Z
count	720
min	0.02
avg	0.41
max	3.9
first	0.11
last	0.35
```

- **Monitoring**: problems, events, items, history and hourly trends with one-line summaries.
- **Operations**: acknowledge, comment, close, change severity, suppress; maintenance windows.
- **Administration**: hosts, interfaces (agent, SNMP v1 to v3, IPMI, JMX), host and template
  groups, templates, macros, proxies and proxy groups, users, user groups and permissions,
  configuration export and import, batch files.
- **Escape hatch**: `zabctl call <method> '<json>'` reaches any API method.

It covers every command of [zabbix-cli](https://github.com/unioslo/zabbix-cli) 3.7.1, see
[PARITY.md](PARITY.md). Targets Zabbix 6.4 and later (proxy commands need 7.0+); developed
against 7.4 and tested against 8.0.

## Install

Linux and macOS:

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/kallioli/zabctl/releases/latest/download/zabctl-installer.sh | sh
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/kallioli/zabctl/releases/latest/download/zabctl-installer.ps1 | iex"
```

Or download an archive from the [releases](https://github.com/kallioli/zabctl/releases), or
build from source with Rust 1.88+: `cargo install --locked --git https://github.com/kallioli/zabctl`.

## Configure

Create an API token in Zabbix (Users > API tokens), then:

```bash
export ZABBIX_URL=https://zabbix.example.com      # with or without /api_jsonrpc.php
export ZABBIX_API_TOKEN=...                        # keep it out of shell history and repos
zabctl check
```

Several instances: set `ZABBIX_<NAME>_URL` and `ZABBIX_<NAME>_API_TOKEN`, then use
`zabctl -i <name> ...` or `ZABCTL_INSTANCE=<name>`. There is no config file.

## Usage

```bash
zabctl --help                     # all domains
zabctl <domain> --help            # e.g. zabctl template --help
zabctl hosts web                  # plain text = "contains"; with * the whole name must match
zabctl host show web01
zabctl items web01 -s load
zabctl ack 4211 -m 'on it'
zabctl maint create 'Reboot db01' --host db01 --start +30m --duration 1h
zabctl template link 'Linux by Zabbix agent' 'web*' --dry-run
zabctl import ./templates --dry-run
```

Conventions:

- Names accept an exact name, a numeric ID or a `*` pattern; lists are comma-separated.
- Output is TSV with one header line; `--json` prints one JSON object per line. Every list has
  a default limit and a warning on stderr when it is reached.
- Times are UTC (`2026-11-30T20:49:49Z`). Windows take `30m`, `6h`, `2d`, a Unix timestamp
  or `YYYY-MM-DDTHH:MMZ`.
- Mass writes have `--dry-run`. Template linking and group changes add or remove only what is
  named; they never replace whole lists.
- Secrets (macro values, passwords, SNMP communities and passphrases) are read from stdin with
  `-` or from a variable with `env:VAR`, never printed. `user create` without `--password`
  sets a random password that is not shown.
- Text coming from Zabbix is sanitized (control characters removed, long fields truncated).

Exit codes: 0 ok, 1 Zabbix API error, 2 usage, 3 configuration or token, 4 network or HTTP,
5 object not found.

## Development

```bash
cargo test                         # unit tests + tests/mock.rs (a fake Zabbix server)
cargo test --test mock <name>      # one integration test
cargo clippy --all-targets
```

Releases are built by [cargo-dist](https://opensource.axo.dev/cargo-dist/) when a `v*` tag is
pushed.

## License

MIT
