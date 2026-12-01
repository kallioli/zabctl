//! Runs the binary against a local fake Zabbix that answers from canned results and records
//! every request (method, params, Authorization header).

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

type Log = Arc<Mutex<Vec<(String, Value, Option<String>)>>>;

fn serve(responses: HashMap<&'static str, Value>) -> (String, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut len, mut auth) = (0usize, None);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let l = line.trim_end();
                if l.is_empty() {
                    break;
                }
                let lower = l.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if lower.starts_with("authorization:") {
                    auth = Some(l["authorization:".len()..].trim().to_string());
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let req: Value = serde_json::from_slice(&body).unwrap();
            let method = req["method"].as_str().unwrap().to_string();
            log2.lock()
                .unwrap()
                .push((method.clone(), req["params"].clone(), auth));
            let reply = match responses.get(method.as_str()) {
                Some(Value::Object(o)) if o.contains_key("error") => json!({"jsonrpc": "2.0", "error": o["error"], "id": 1}),
                Some(r) => json!({"jsonrpc": "2.0", "result": r, "id": 1}),
                None => json!({"jsonrpc": "2.0", "error": {"code": -32601, "message": "Method not found.", "data": method}, "id": 1}),
            }
            .to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
        }
    });
    (url, log)
}

fn zabctl(url: &str, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_zabctl"))
        .args(args)
        .env_remove("ZABCTL_INSTANCE")
        .env("ZABBIX_URL", url)
        .env("ZABBIX_API_TOKEN", "secret-token-123")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn params(log: &Log, method: &str) -> Value {
    log.lock()
        .unwrap()
        .iter()
        .find(|(m, _, _)| m == method)
        .map(|(_, p, _)| p.clone())
        .unwrap()
}

#[test]
fn check_sends_token_except_for_version() {
    let (url, log) = serve(HashMap::from([
        ("apiinfo.version", json!("7.4.16")),
        ("host.get", json!("12")),
    ]));
    let (code, out, _) = zabctl(&url, &["check"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("ok\tserver=127.0.0.1:"), "{out}");
    assert!(out.contains("api=7.4.16\thosts=12"));
    assert!(!out.contains("secret-token-123"));
    let l = log.lock().unwrap();
    assert_eq!(l[0].2, None, "apiinfo.version must not be authenticated");
    assert_eq!(l[1].2.as_deref(), Some("Bearer secret-token-123"));
}

#[test]
fn problems_filters_and_joins_hosts() {
    let (url, log) = serve(HashMap::from([
        (
            "host.get",
            json!([{"hostid": "10084", "host": "web01", "name": "web01"}]),
        ),
        (
            "problem.get",
            json!([
                {"eventid": "901", "objectid": "500", "clock": "1796159213", "severity": "4",
                 "name": "CPU\tload\nis high", "acknowledged": "0", "suppressed": "0"}
            ]),
        ),
        (
            "trigger.get",
            json!([{"triggerid": "500", "hosts": [{"host": "web01"}]}]),
        ),
    ]));
    let (code, out, err) = zabctl(
        &url,
        &[
            "problems",
            "--host",
            "web01",
            "--severity",
            "avg",
            "--unack",
            "-n",
            "1",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "eventid\ttime\tsev\tack\thost\tproblem\n901\t2026-12-01T21:06:53Z\thigh\tno\tweb01\tCPU load is high\n");
    assert!(err.contains("limited to 1 rows"));
    let p = params(&log, "problem.get");
    assert_eq!(p["severities"], json!([3, 4, 5]));
    assert_eq!(p["hostids"], json!(["10084"]));
    assert_eq!(p["acknowledged"], json!(false));
    assert_eq!(p["suppressed"], json!(false));
}

#[test]
fn unknown_host_exits_5() {
    let (url, _) = serve(HashMap::from([("host.get", json!([]))]));
    let (code, _, err) = zabctl(&url, &["items", "nope"]);
    assert_eq!(code, 5);
    assert!(err.contains("not found: host nope"));
}

#[test]
fn auth_error_exits_3_without_leaking_token() {
    let (url, _) = serve(HashMap::from([(
        "host.get",
        json!({"error": {"code": -32602, "message": "Invalid params.", "data": "Not authorized."}}),
    )]));
    let (code, out, err) = zabctl(&url, &["hosts"]);
    assert_eq!(code, 3);
    assert!(out.is_empty());
    assert!(!err.contains("secret-token-123"));
}

#[test]
fn history_summary() {
    let (url, log) = serve(HashMap::from([
        (
            "host.get",
            json!([{"hostid": "10084", "host": "web01", "name": "web01"}]),
        ),
        (
            "item.get",
            json!([{"itemid": "42", "name": "Load", "key_": "system.cpu.load[all,avg1]", "value_type": "0", "units": ""}]),
        ),
        (
            "history.get",
            json!([
                {"clock": "1796159213", "value": "3"},
                {"clock": "1796159153", "value": "1"},
                {"clock": "1796159093", "value": "2"}
            ]),
        ),
    ]));
    let (code, out, err) = zabctl(
        &url,
        &[
            "history",
            "web01:system.cpu.load[all,avg1]",
            "--since",
            "6h",
            "--summary",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("count\t3\nmin\t1\navg\t2\nmax\t3\nfirst\t2\nlast\t3\n"),
        "{out}"
    );
    assert_eq!(
        params(&log, "item.get")["filter"]["key_"],
        "system.cpu.load[all,avg1]"
    );
    assert_eq!(params(&log, "history.get")["history"], 0);
}

#[test]
fn ack_builds_action_bitmask() {
    let (url, log) = serve(HashMap::from([(
        "event.acknowledge",
        json!({"eventids": ["901"]}),
    )]));
    let (code, out, _) = zabctl(
        &url,
        &[
            "ack",
            "901",
            "-m",
            "on it",
            "--severity",
            "warn",
            "--suppress",
            "2h",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(out, "ok\tevents=901\n");
    let p = params(&log, "event.acknowledge");
    assert_eq!(p["action"], 2 | 4 | 8 | 32);
    assert_eq!(p["severity"], 2);
    assert!(p["suppress_until"].as_i64().unwrap() > 0);
}

#[test]
fn maint_create_targets_hosts_and_groups() {
    let (url, log) = serve(HashMap::from([
        (
            "host.get",
            json!([{"hostid": "10084", "host": "web01", "name": "web01"}]),
        ),
        ("hostgroup.get", json!([{"groupid": "7", "name": "Linux"}])),
        ("maintenance.create", json!({"maintenanceids": ["33"]})),
    ]));
    let (code, out, err) = zabctl(
        &url,
        &[
            "maint",
            "create",
            "patch",
            "--host",
            "web01",
            "--group",
            "Linux",
            "--duration",
            "2h",
            "--start",
            "1796159213",
            "--no-data",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "ok\tid=33\tfrom=2026-12-01T21:06:53Z\ttill=2026-12-01T23:06:53Z\ttargets=web01,Linux\n"
    );
    let p = params(&log, "maintenance.create");
    assert_eq!(p["hosts"], json!([{"hostid": "10084"}]));
    assert_eq!(p["groups"], json!([{"groupid": "7"}]));
    assert_eq!(p["maintenance_type"], 1);
    assert_eq!(p["timeperiods"][0]["period"], 7200);
}

#[test]
fn call_adds_limit_to_get_and_prints_lines() {
    let (url, log) = serve(HashMap::from([(
        "template.get",
        json!([{"templateid": "1"}, {"templateid": "2"}]),
    )]));
    let (code, out, _) = zabctl(
        &url,
        &["call", "template.get", r#"{"output":["templateid"]}"#],
    );
    assert_eq!(code, 0);
    assert_eq!(out, "{\"templateid\":\"1\"}\n{\"templateid\":\"2\"}\n");
    assert_eq!(params(&log, "template.get")["limit"], 100);
}

#[test]
fn missing_url_exits_3() {
    let out = Command::new(env!("CARGO_BIN_EXE_zabctl"))
        .args(["--instance", "nowhere", "check"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ZABBIX_NOWHERE_URL is not set"));
}

#[test]
fn search_uses_wildcards_only_with_star_and_shows_active_agents() {
    let (url, log) = serve(HashMap::from([(
        "host.get",
        json!([{"hostid": "1", "host": "ad-h8", "name": "AD H8", "status": "0", "maintenance_status": "0",
                "active_available": "1", "interfaces": []}]),
    )]));
    let (code, out, _) = zabctl(&url, &["hosts", "ad"]);
    assert_eq!(code, 0);
    assert_eq!(
        out.lines().nth(1).unwrap(),
        "1\tad-h8\tAD H8\ton\t\tactive:ok"
    );
    assert_eq!(params(&log, "host.get")["searchWildcardsEnabled"], false);
    let (_, _, _) = zabctl(&url, &["hosts", "ad*"]);
    let l = log.lock().unwrap();
    assert_eq!(l.last().unwrap().1["searchWildcardsEnabled"], true);
}

fn zabctl_stdin(url: &str, args: &[&str], input: &str) -> (i32, String, String) {
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_zabctl"))
        .args(args)
        .env_remove("ZABCTL_INSTANCE")
        .env("ZABBIX_URL", url)
        .env("ZABBIX_API_TOKEN", "secret-token-123")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn methods(log: &Log) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .map(|(m, _, _)| m.clone())
        .collect()
}

#[test]
fn template_link_uses_host_massadd_never_update() {
    let (url, log) = serve(HashMap::from([
        (
            "template.get",
            json!([{"templateid": "10001", "host": "Linux by Zabbix agent"}]),
        ),
        ("host.get", json!([{"hostid": "10612", "host": "web02"}])),
        ("host.massadd", json!({"hostids": ["10612"]})),
    ]));
    let (code, out, err) = zabctl(
        &url,
        &["template", "link", "Linux by Zabbix agent", "web02"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "ok\tlinked=Linux by Zabbix agent\thosts=web02\n");
    let p = params(&log, "host.massadd");
    assert_eq!(p["hosts"], json!([{"hostid": "10612"}]));
    assert_eq!(p["templates"], json!([{"templateid": "10001"}]));
    assert!(!methods(&log).iter().any(|m| m == "host.update"));
}

#[test]
fn template_unlink_clears_by_default() {
    let (url, log) = serve(HashMap::from([
        (
            "template.get",
            json!([{"templateid": "10001", "host": "T"}]),
        ),
        ("host.get", json!([{"hostid": "1", "host": "h"}])),
        ("host.massremove", json!({"hostids": ["1"]})),
    ]));
    let (code, _, _) = zabctl(&url, &["template", "unlink", "T", "h"]);
    assert_eq!(code, 0);
    assert_eq!(
        params(&log, "host.massremove")["templateids_clear"],
        json!(["10001"])
    );
}

#[test]
fn dry_run_writes_nothing() {
    let (url, log) = serve(HashMap::from([
        ("hostgroup.get", json!([{"groupid": "7", "name": "Linux"}])),
        (
            "host.get",
            json!([{"hostid": "1", "host": "a"}, {"hostid": "2", "host": "b"}]),
        ),
    ]));
    let (code, out, _) = zabctl(&url, &["group", "add", "*", "Linux", "--dry-run"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("dry-run\tadd 2 hosts to Linux\n"), "{out}");
    assert!(methods(&log).iter().all(|m| m.ends_with(".get")));
    assert_eq!(params(&log, "host.get")["searchWildcardsEnabled"], true);
}

#[test]
fn usergroup_grant_keeps_existing_rights() {
    let (url, log) = serve(HashMap::from([
        (
            "usergroup.get",
            json!([{"usrgrpid": "13", "name": "Ops", "hostgroup_rights": [{"id": "2", "permission": "3"}]}]),
        ),
        ("hostgroup.get", json!([{"groupid": "7", "name": "Linux"}])),
        ("usergroup.update", json!({"usrgrpids": ["13"]})),
    ]));
    let (code, _, err) = zabctl(
        &url,
        &[
            "usergroup",
            "grant",
            "Ops",
            "--hostgroup",
            "Linux",
            "--permission",
            "ro",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        params(&log, "usergroup.update")["hostgroup_rights"],
        json!([{"id": "2", "permission": 3}, {"id": "7", "permission": 2}])
    );
}

#[test]
fn secret_macro_from_stdin_is_never_printed() {
    let (url, log) = serve(HashMap::from([
        ("host.get", json!([{"hostid": "10612", "host": "web02"}])),
        ("usermacro.get", json!([])),
        ("usermacro.create", json!({"hostmacroids": ["5"]})),
    ]));
    let (code, out, err) = zabctl_stdin(
        &url,
        &[
            "macro", "set", "db_pass", "-", "--host", "web02", "--secret",
        ],
        "s3cr3t-value\n",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "ok\tmacro={$DB_PASS}\taction=created\n");
    assert!(!out.contains("s3cr3t") && !err.contains("s3cr3t"));
    let p = params(&log, "usermacro.create");
    assert_eq!(p["value"], "s3cr3t-value");
    assert_eq!(p["type"], 1);
    assert_eq!(p["macro"], "{$DB_PASS}");
}

#[test]
fn user_create_random_password_not_shown() {
    let (url, log) = serve(HashMap::from([
        ("usergroup.get", json!([{"usrgrpid": "7", "name": "Ops"}])),
        ("user.create", json!({"userids": ["42"]})),
    ]));
    let (code, out, _) = zabctl(
        &url,
        &[
            "user", "create", "alice", "--groups", "Ops", "--role", "admin",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(out, "ok\tuserid=42\tpassword=random, not shown\n");
    let p = params(&log, "user.create");
    assert_eq!(p["roleid"], "2");
    assert_eq!(p["passwd"].as_str().unwrap().len(), 24);
    assert!(!out.contains(p["passwd"].as_str().unwrap()));
}

#[test]
fn import_dry_run_uses_importcompare() {
    let dir = std::env::temp_dir().join(format!("zabctl-import-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("t.yaml"), "zabbix_export:\n  version: '7.4'\n").unwrap();
    let (url, log) = serve(HashMap::from([(
        "configuration.importcompare",
        json!({"templates": {"updated": [{"before": {}, "after": {"template": "T"}, "items": {"added": [{}, {}]}}]}}),
    )]));
    let (code, out, err) = zabctl(&url, &["import", dir.to_str().unwrap(), "--dry-run"]);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("templates\tadded=0\tremoved=0\tupdated=1"),
        "{out}"
    );
    assert!(out.contains("templates[T].items\tadded=2"), "{out}");
    assert_eq!(
        params(&log, "configuration.importcompare")["format"],
        "yaml"
    );
    assert!(!methods(&log).contains(&"configuration.import".to_string()));
}

#[test]
fn ack_by_trigger_finds_last_problem_event() {
    let (url, log) = serve(HashMap::from([
        ("event.get", json!([{"eventid": "777"}])),
        ("event.acknowledge", json!({"eventids": ["777"]})),
    ]));
    let (code, out, _) = zabctl(&url, &["ack", "--trigger", "32867", "-m", "seen"]);
    assert_eq!(code, 0);
    assert_eq!(out, "ok\tevents=777\n");
    assert_eq!(params(&log, "event.get")["objectids"], json!(["32867"]));
    assert_eq!(
        params(&log, "event.acknowledge")["eventids"],
        json!(["777"])
    );
}

#[test]
fn batch_runs_lines_and_stops_on_failure() {
    let dir = std::env::temp_dir().join(format!("zabctl-batch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("cmds.txt");
    std::fs::write(&f, "# comment\nzabctl check\nhost show nope\ncheck\n").unwrap();
    let (url, log) = serve(HashMap::from([
        ("apiinfo.version", json!("7.4.16")),
        ("host.get", json!([])),
    ]));
    let (code, out, err) = zabctl(&url, &["batch", f.to_str().unwrap()]);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(code, 1);
    assert_eq!(out.matches("ok\t").count(), 1, "{out}");
    assert!(err.contains("line 3 failed (exit 5)"), "{err}");
    assert_eq!(
        methods(&log)
            .iter()
            .filter(|m| *m == "apiinfo.version")
            .count(),
        1
    );
}

#[test]
fn template_link_to_a_whole_group() {
    let (url, log) = serve(HashMap::from([
        (
            "template.get",
            json!([{"templateid": "10001", "host": "T"}]),
        ),
        ("hostgroup.get", json!([{"groupid": "7", "name": "Web"}])),
        (
            "host.get",
            json!([{"hostid": "1", "host": "web01"}, {"hostid": "2", "host": "web02"}]),
        ),
        ("host.massadd", json!({"hostids": ["1", "2"]})),
    ]));
    let (code, out, err) = zabctl(&url, &["template", "link", "T", "--group", "Web"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "ok\tlinked=T\thosts=web01,web02\n");
    assert_eq!(params(&log, "host.get")["groupids"], json!(["7"]));
}

#[test]
fn media_list_sorts_by_name_client_side_and_honours_limit() {
    // Zabbix 8.0 rejects mediatype.get with sortfield "name" (only "mediatypeid" is valid).
    let (url, log) = serve(HashMap::from([(
        "mediatype.get",
        json!([
            {"mediatypeid": "1", "name": "Slack", "type": "4", "status": "0"},
            {"mediatypeid": "2", "name": "Email", "type": "0", "status": "1"},
            {"mediatypeid": "3", "name": "msteams", "type": "4", "status": "0"},
        ]),
    )]));
    let (code, out, err) = zabctl(&url, &["media", "list"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "id\tname\ttype\tstatus\n2\tEmail\temail\tdisabled\n3\tmsteams\twebhook\tenabled\n1\tSlack\twebhook\tenabled\n"
    );
    let p = params(&log, "mediatype.get");
    assert!(p.get("sortfield").is_none(), "{p}");
    assert!(
        p.get("limit").is_none(),
        "sort happens client side, fetch all: {p}"
    );

    let (code, out, err) = zabctl(&url, &["media", "list", "-n", "2"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 3, "{out}");
    assert!(out.ends_with("3\tmsteams\twebhook\tenabled\n"), "{out}");
    assert!(err.contains("limited to 2 rows"), "{err}");
}

#[test]
fn items_accepts_host_as_option_or_positional() {
    let (url, log) = serve(HashMap::from([
        (
            "host.get",
            json!([{"hostid": "10084", "host": "web01", "name": "web01"}]),
        ),
        ("item.get", json!([])),
    ]));
    for args in [&["items", "--host", "web01"][..], &["items", "web01"][..]] {
        let (code, _, err) = zabctl(&url, args);
        assert_eq!(code, 0, "{args:?}: {err}");
    }
    let calls: Vec<Value> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _, _)| m == "item.get")
        .map(|(_, p, _)| p.clone())
        .collect();
    assert_eq!(calls.len(), 2);
    for p in calls {
        assert_eq!(p["hostids"], json!(["10084"]));
    }
    let (code, _, _) = zabctl(&url, &["items", "web01", "--host", "web02"]);
    assert_eq!(
        code, 2,
        "positional host and --host together must be rejected"
    );
}

#[test]
fn user_list_sort_role_is_done_client_side() {
    // Zabbix 8.0 user.get only accepts sortfield "userid" or "username".
    let (url, log) = serve(HashMap::from([(
        "user.get",
        json!([
            {"userid": "1", "username": "admin", "role": {"name": "Super admin role"}, "usrgrps": []},
            {"userid": "2", "username": "bob", "role": {"name": "Guest role"}, "usrgrps": []},
            {"userid": "3", "username": "carol", "role": {"name": "Admin role"}, "usrgrps": []},
        ]),
    )]));
    let (code, out, err) = zabctl(&url, &["user", "list", "--sort", "role", "-n", "2"]);
    assert_eq!(code, 0, "{err}");
    let users: Vec<&str> = out
        .lines()
        .skip(1)
        .map(|l| l.split('\t').nth(1).unwrap())
        .collect();
    assert_eq!(users, ["carol", "bob"]);
    assert!(err.contains("limited to 2 rows"), "{err}");
    let p = params(&log, "user.get");
    assert_eq!(p["sortfield"], "username");
    assert!(p.get("limit").is_none(), "role sort needs every user: {p}");
}

fn calls(log: &Log, method: &str) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(m, _, _)| m == method)
        .map(|(_, p, _)| p.clone())
        .collect()
}

#[test]
fn host_writes_use_host_update_array_not_massupdate() {
    // Zabbix 8.0 removed host.massupdate; host.update with an array works from 6.4 on.
    let (url, log) = serve(HashMap::from([
        (
            "host.get",
            json!([{"hostid": "1", "host": "a", "name": "a"}, {"hostid": "2", "host": "b", "name": "b"}]),
        ),
        ("proxy.get", json!([{"proxyid": "9", "name": "px"}])),
        ("host.update", json!({"hostids": ["1", "2"]})),
    ]));
    for args in [
        &["host", "monitor", "a,b", "off"][..],
        &["host", "set-proxy", "a,b", "px"][..],
        &["host", "clear-proxy", "a,b"][..],
    ] {
        let (code, _, err) = zabctl(&url, args);
        assert_eq!(code, 0, "{args:?}: {err}");
    }
    assert!(methods(&log).iter().all(|m| !m.ends_with("massupdate")));
    let u = calls(&log, "host.update");
    assert_eq!(
        u[0],
        json!([{"hostid": "1", "status": 1}, {"hostid": "2", "status": 1}])
    );
    assert_eq!(
        u[1],
        json!([{"hostid": "1", "monitored_by": 1, "proxyid": "9"}, {"hostid": "2", "monitored_by": 1, "proxyid": "9"}])
    );
    assert_eq!(
        u[2],
        json!([{"hostid": "1", "monitored_by": 0}, {"hostid": "2", "monitored_by": 0}])
    );
}

#[test]
fn iface_writes_go_through_host_update_on_8_0() {
    // Zabbix 8.0 removed hostinterface.create/update/delete.
    let (url, log) = serve(HashMap::from([
        ("apiinfo.version", json!("8.0.0")),
        (
            "host.get",
            json!([{"hostid": "10", "host": "h", "name": "h"}]),
        ),
        (
            "hostinterface.get",
            json!([
                {"interfaceid": "1", "hostid": "10", "type": "1", "main": "1"},
                {"interfaceid": "2", "hostid": "10", "type": "2", "main": "1"},
                {"interfaceid": "3", "hostid": "10", "type": "2", "main": "0"},
            ]),
        ),
        ("host.update", json!({"hostids": ["10"]})),
    ]));
    let (code, _, err) = zabctl(
        &url,
        &["iface", "update", "3", "--port", "1161", "--default"],
    );
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = zabctl(&url, &["iface", "delete", "1"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = zabctl(
        &url,
        &[
            "iface",
            "create",
            "h",
            "--type",
            "agent",
            "--ip",
            "192.0.2.9",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(methods(&log)
        .iter()
        .all(|m| !m.starts_with("hostinterface.") || m == "hostinterface.get"));
    let u = calls(&log, "host.update");
    // update: the old default SNMP interface is demoted in the same call
    assert_eq!(
        u[0],
        json!({"hostid": "10", "interfaces": [
            {"interfaceid": "1"}, {"interfaceid": "2", "main": 0}, {"interfaceid": "3", "port": "1161", "main": 1}
        ]})
    );
    // delete: every other interface is kept by id
    assert_eq!(
        u[1],
        json!({"hostid": "10", "interfaces": [{"interfaceid": "2"}, {"interfaceid": "3"}]})
    );
    // create: existing kept by id, new one added as secondary (an agent default exists)
    assert_eq!(
        u[2],
        json!({"hostid": "10", "interfaces": [
            {"interfaceid": "1"}, {"interfaceid": "2"}, {"interfaceid": "3"},
            {"type": 1, "main": 0, "useip": 1, "ip": "192.0.2.9", "dns": "", "port": "10050"}
        ]})
    );
}

#[test]
fn iface_writes_keep_hostinterface_methods_before_8_0() {
    let (url, log) = serve(HashMap::from([
        ("apiinfo.version", json!("7.4.16")),
        ("hostinterface.update", json!({"interfaceids": ["3"]})),
    ]));
    let (code, _, err) = zabctl(&url, &["iface", "update", "3", "--port", "1161"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        calls(&log, "hostinterface.update")[0],
        json!({"interfaceid": "3", "port": "1161"})
    );
}

#[test]
fn closed_stdout_is_not_a_panic() {
    // `zabctl ... | head -1` must not panic when head closes the pipe.
    let rows: Vec<Value> = (0..20000)
        .map(|i| json!({"templateid": i.to_string()}))
        .collect();
    let (url, _) = serve(HashMap::from([("template.get", Value::Array(rows))]));
    let mut child = Command::new(env!("CARGO_BIN_EXE_zabctl"))
        .args(["call", "--no-limit", "template.get", "{}"])
        .env_remove("ZABCTL_INSTANCE")
        .env("ZABBIX_URL", &url)
        .env("ZABBIX_API_TOKEN", "secret-token-123")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    assert!(first.starts_with("{\"templateid\""), "{first}");
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
    assert_eq!(out.status.code(), Some(0), "{err}");
}

#[test]
fn bad_option_values_are_usage_errors_before_any_call() {
    let (url, log) = serve(HashMap::new());
    let cases: [&[&str]; 14] = [
        &["problems", "--severity", "foo"],
        &["problems", "--since", "soon"],
        &["events", "--since", "x"],
        &["history", "1", "--since", "x"],
        &["ack", "1", "--suppress", "later"],
        &["hosts", "--status", "maybe"],
        &["hosts", "--active", "yes"],
        &["host", "monitor", "h", "maybe"],
        &["iface", "create", "h", "--type", "ssh", "--ip", "192.0.2.1"],
        &["iface", "update", "1", "--snmp-version", "4"],
        &["maint", "create", "m", "--host", "h", "--duration", "long"],
        &[
            "usergroup",
            "grant",
            "g",
            "--hostgroup",
            "x",
            "--permission",
            "all",
        ],
        &["user", "list", "--sort", "age"],
        &["export", "--type", "dashboards_x"],
    ];
    for args in cases {
        let (code, _, err) = zabctl(&url, args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains("invalid value"), "{args:?}: {err}");
    }
    let (_, _, err) = zabctl(&url, &["problems", "--severity", "foo"]);
    assert!(err.contains("unknown severity 'foo'"), "{err}");
    assert!(
        log.lock().unwrap().is_empty(),
        "no API call on a usage error"
    );
}

#[test]
fn media_type_labels() {
    let (url, _) = serve(HashMap::from([(
        "mediatype.get",
        json!([
            {"mediatypeid": "1", "name": "A", "type": "5", "status": "0"},
            {"mediatypeid": "2", "name": "B", "type": "9", "status": "0"},
        ]),
    )]));
    let (code, out, err) = zabctl(&url, &["media", "list"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("1\tA\tpush\tenabled"), "{out}");
    assert!(out.contains("2\tB\ttype 9\tenabled"), "{out}");
}
