# zabbix-cli 3.7.1 to zabctl

Every zabbix-cli command (except those that manage its own REPL and config file) has a
`zabctl` equivalent. Everywhere, a name can be an exact name, a numeric ID or a `*` pattern;
lists are comma-separated.

## Monitoring

| zabbix-cli | zabctl |
|---|---|
| `show_alarms` | `zabctl problems` (`--severity`, `--group`, `--host`, `-s`, `--unack`, `--ack`, `--since`) |
| `show_trigger_events` | `zabctl events` (`--trigger`, `--host`, `--group`, `--since`, `-n`) |
| `show_last_values` | `zabctl items -s <pattern>` (all hosts); `--group-values` groups by value |
| `acknowledge_event` | `zabctl ack <eventids>` (`-m`, `--close`, plus `--severity`, `--suppress`, `--unack`) |
| `acknowledge_trigger_last_event` | `zabctl ack --trigger <triggerids>` |
| (none) | `zabctl history`, `--summary`, `--trends` |

## Hosts, interfaces, inventory

| zabbix-cli | zabctl |
|---|---|
| `show_hosts` | `zabctl hosts` or `zabctl host list` (`--group`, `--status`, `--maintenance`, `--active`) |
| `show_host` | `zabctl host show` |
| `create_host` | `zabctl host create` (`--group` required, `--proxy`, `--proxy-group`, `--no-interface`) |
| `update_host` | `zabctl host update` (`--name`, `--rename`, `--description`) |
| `remove_host` | `zabctl host delete` |
| `monitor_host` | `zabctl host monitor <hosts> on\|off` |
| `show_host_inventory` | `zabctl host inventory` |
| `update_host_inventory` | `zabctl host set-inventory` |
| `show_host_interfaces` | `zabctl iface list` |
| `create_host_interface` | `zabctl iface create` (same SNMP v1 to v3 options) |
| `update_host_interface` | `zabctl iface update` |
| `remove_host_interface` | `zabctl iface delete` |

## Host groups and template groups

| zabbix-cli | zabctl |
|---|---|
| `show_hostgroups` / `show_hostgroup` | `zabctl group list` (`--members`) / `zabctl group show` |
| `create_hostgroup` | `zabctl group create` (`--rw`, `--ro`) |
| `remove_hostgroup` | `zabctl group delete` (`--force`) |
| `add_host_to_hostgroup` | `zabctl group add <hosts> <groups>` |
| `remove_host_from_hostgroup` | `zabctl group remove <hosts> <groups>` |
| `extend_hostgroup` | `zabctl group extend` |
| `move_hosts` | `zabctl group move` (undone automatically on failure) |
| `show_hostgroup_permissions` | `zabctl group permissions` |
| `show_templategroups` / `show_templategroup` | `zabctl tgroup list` / `zabctl tgroup show` |
| `create_templategroup` | `zabctl tgroup create` |
| `remove_templategroup` | `zabctl tgroup delete` |
| `add_template_to_group` | `zabctl tgroup add <templates> <groups>` |
| `remove_template_from_group` | `zabctl tgroup remove` |
| `extend_templategroup` | `zabctl tgroup extend` |
| `move_templates` | `zabctl tgroup move` |
| `show_templategroup_permissions` | `zabctl tgroup permissions` |

## Templates

| zabbix-cli | zabctl |
|---|---|
| `show_templates` / `show_template` | `zabctl template list` / `zabctl template show` |
| `show_items` | `zabctl template items` |
| `link_template_to_host` | `zabctl template link <templates> <hosts>` (or `--group` for every host of a group) |
| `unlink_template_from_host` | `zabctl template unlink` (clears by default, `--keep` otherwise) |
| `link_template_to_template` | `zabctl template link-template <source> <dest>` |
| `unlink_template_from_template` | `zabctl template unlink-template` |

## Macros

| zabbix-cli | zabctl |
|---|---|
| `show_global_macros` | `zabctl macro list --global` |
| `show_host_macros` | `zabctl macro list --host <host>` |
| `show_template_macros` | `zabctl macro list --template <template>` |
| `define_global_macro` | `zabctl macro set <name> <value> --global` |
| `define_host_macro` | `zabctl macro set <name> <value> --host <host>` |
| `define_template_macro` | `zabctl macro set <name> <value> --template <template>` |
| `show_macro_hosts` | `zabctl macro find <name>` |
| `show_macro_templates` | `zabctl macro find <name> --templates` |
| (none) | `zabctl macro delete`, `--secret`, `--vault`, value from `-` (stdin) or `env:VAR` |

## Maintenance

| zabbix-cli | zabctl |
|---|---|
| `show_maintenance_definitions` | `zabctl maint list` (`--id`, `--host`, `--group`, `--active`) |
| `show_maintenance_periods` | `zabctl maint periods` |
| `create_maintenance_definition` | `zabctl maint create` (`--start`, `--duration`, `--no-data`) |
| `remove_maintenance_definition` | `zabctl maint delete` |

## Proxies

| zabbix-cli | zabctl |
|---|---|
| `show_proxies` | `zabctl proxy list` (`--hosts`) |
| `show_proxy_hosts` | `zabctl proxy hosts` |
| `move_proxy_hosts` | `zabctl proxy move-hosts` (`--filter` regex) |
| `load_balance_proxy_hosts` | `zabctl proxy balance` (`--weights`, moves as few hosts as possible) |
| `update_host_proxy` | `zabctl host set-proxy` |
| `clear_host_proxy` | `zabctl host clear-proxy` |
| `update_hostgroup_proxy` | `zabctl group set-proxy` |
| `show_proxy_groups` | `zabctl proxy groups` (`--proxy`) |
| `show_proxy_group_hosts` | `zabctl proxy group-hosts` |
| `add_proxy_to_group` | `zabctl proxy join` (`--local-address`, `--local-port`) |
| `remove_proxy_from_group` | `zabctl proxy leave` |
| `update_hostgroup_proxygroup` | `zabctl group set-proxy-group` |
| (none) | `zabctl host set-proxy-group` |

## Users and user groups

| zabbix-cli | zabctl |
|---|---|
| `show_users` / `show_user` | `zabctl user list` (`--role`, `--sort`) / `zabctl user show` |
| `create_user` | `zabctl user create` (`--groups` required; password from `-` or `env:VAR`, otherwise random and never shown) |
| `create_notification_user` | `zabctl user notification` |
| `update_user` | `zabctl user update` |
| `remove_user` | `zabctl user delete` |
| `add_user_to_usergroup` | `zabctl user add-to-group` |
| `remove_user_from_usergroup` | `zabctl user remove-from-group` |
| `show_usergroups` / `show_usergroup` | `zabctl usergroup list` / `zabctl usergroup show` |
| `create_usergroup` | `zabctl usergroup create` (`--gui`, `--disabled`) |
| `remove_usergroup` | `zabctl usergroup delete` (`--force`) |
| `show_usergroup_permissions` | `zabctl usergroup permissions` |
| `add_usergroup_permissions` | `zabctl usergroup grant` (keeps other rights; `--permission none` removes) |

## Configuration and misc

| zabbix-cli | zabctl |
|---|---|
| `export_configuration` | `zabctl export` (`--type`, `--name`, `--format`, `--dir`) |
| `import_configuration` | `zabctl import` (`--dry-run` through `configuration.importcompare`) |
| `show_media_types` | `zabctl media list` |
| `-f FILE` (bulk mode) | `zabctl batch FILE` (`--keep-going`) |
| (none) | `zabctl call <method> <json>`: the whole API |

## Deliberate differences

- No "default" host groups, proxy or user groups from a config file: everything is explicit
  (`--group`, `--groups`, `--proxy`).
- zabbix-cli `create_host` picks a random proxy by default; `zabctl host create` monitors from
  the server unless `--proxy` or `--proxy-group` is given.
- A name that matches nothing fails the command (exit 5), like zabbix-cli `--strict`.
- Roles resolve by name (custom roles included); `user`, `admin`, `superadmin` and `guest`
  mean the default roles 1 to 4.
- Proxies and proxy groups follow the Zabbix 7.0+ API (`monitored_by`).
