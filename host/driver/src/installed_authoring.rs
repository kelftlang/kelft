//! Host operations for the installed source-authoring policy.
use crate::{
    execution, native, native_target,
    protocol::{self, Limits, Mount, WorkerRequest},
};
use kelft_wasi::host_channel::{strict_json, strict_provider_json};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Error = Box<dyn std::error::Error>;
#[path = "installed_api_provider.rs"]
mod api;
#[path = "installed_intent_checks.rs"]
mod checks;
#[path = "installed_intent_ledger.rs"]
mod ledger;
use ledger::{accepted, optional_source};
pub fn accepted_command(args: &[String]) -> Result<Option<i32>, Error> {
    ledger::build_or_run(args)
}
#[cfg(kelft_authoring)]
const POLICY: &[u8] = include_bytes!(env!("KELFT_AUTHORING_POLICY"));
#[cfg(not(kelft_authoring))]
const POLICY: &[u8] = &[];
pub fn enabled() -> bool {
    !POLICY.is_empty()
}
use crate::installed_cli::AUTHORING_HELP as HELP;

fn limits() -> Limits {
    Limits {
        timeout_ms: 300000,
        memory_bytes: 1 << 30,
        stdout_bytes: 4 << 20,
        stderr_bytes: 1 << 20,
    }
}
fn read(path: &Path) -> Result<String, Error> {
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("expected regular authoring input".into());
    }
    let mut raw = String::new();
    file.take((4 << 20) + 1).read_to_string(&mut raw)?;
    if raw.len() > 4 << 20 {
        return Err("authoring input exceeds 4 MiB".into());
    }
    Ok(raw)
}
fn field<'a>(object: &'a Value, key: &str) -> Result<&'a str, Error> {
    object[key]
        .as_str()
        .ok_or_else(|| format!("expected text for {key}").into())
}
// Reject aliases before constructing paths, including Windows streams, devices and junctions.
fn project_path(root: &Path, name: &str) -> Result<PathBuf, Error> {
    if name.is_empty() || name.len() > 220 {
        return Err("unsafe authoring path".into());
    }
    let mut path = root.to_owned();
    for part in name.split('/') {
        let upper = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        if part.is_empty()
            || part.starts_with('.')
            || part.ends_with(['.', ' '])
            || part
                .chars()
                .any(|c| c.is_control() || r#"\:<>"|?*~"#.contains(c))
            || matches!(
                upper.as_str(),
                "CON" | "PRN" | "NUL" | "AUX" | "CONIN$" | "CONOUT$"
            )
            || ["COM", "LPT"].iter().any(|prefix| {
                upper.strip_prefix(prefix).is_some_and(|tail| {
                    [
                        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³",
                    ]
                    .contains(&tail)
                })
            })
        {
            return Err("unsafe authoring path".into());
        }
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 {
                        return Err("authoring path contains a reparse point".into());
                    }
                }
                if meta.is_symlink() || fs::canonicalize(&path)? != path {
                    return Err("authoring path contains an alias".into());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(path)
}
fn new_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn nonce() -> Result<String, Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "authoring entropy unavailable")?;
    Ok(protocol::hex(&id))
}
struct Temporary(PathBuf);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn new_work(root: &Path) -> Result<Temporary, Error> {
    let path = root.join(format!(".kelft-authoring-{}", nonce()?));
    native::create_private_directory(&path)?;
    execution::PROJECT_ROOT.get_or_init(|| root.to_path_buf());
    Ok(Temporary(path))
}
fn policy_image(work: &Path) -> Result<PathBuf, Error> {
    let path = work.join(format!("policy{}", env::consts::EXE_SUFFIX));
    new_file(&path, POLICY)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(path)
}
fn decision(root: &Path, work: &Path, image: &Path, request: &Value) -> Result<Value, Error> {
    // The Linux broker grants directories. Expose only this request to the policy.
    let request_dir = Temporary(work.join(nonce()?));
    fs::create_dir(&request_dir.0)?;
    let input = request_dir.0.join("request.json");
    new_file(&input, &serde_json::to_vec(request)?)?;
    let output = execution::execute(&WorkerRequest {
        schema_version: "0.1".into(),
        module: image.to_owned(),
        artifact_hash: protocol::hash(POLICY),
        args: vec![native_target::guest_path(root, &input)?],
        mounts: vec![Mount {
            host: request_dir.0.clone(),
            guest: native_target::guest_path(root, &request_dir.0)?,
            read: true,
            write: false,
        }],
        configuration: String::new(),
        limits: limits(),
    })?;
    fs::remove_file(input)?;
    if output.status != "exited" || output.exit != Some(0) {
        let detail = protocol::unhex(&output.stderr_hex)?;
        return Err(format!(
            "authoring policy: {}",
            String::from_utf8_lossy(&detail).trim()
        )
        .into());
    }
    Ok(serde_json::from_slice(&protocol::unhex(
        &output.stdout_hex,
    )?)?)
}
fn config_value(raw: &str) -> Result<Value, Error> {
    let mut value = strict_provider_json(raw)?;
    for key in ["inputPerMillion", "outputPerMillion"] {
        if let Some(rate) = value.pointer_mut(&format!("/adapter/rates/{key}")) {
            if rate.is_f64() {
                *rate = json!(rate.to_string());
            }
        }
    }
    Ok(strict_json(&serde_json::to_string(&value)?)?)
}
fn authoring_message(prompt: &Value) -> Result<String, Error> {
    let message = format!(
        "Implement the supplied Kelft Intent in Core 0.1. Return a v0.2 proposal restricted to outputFiles.core. Return the implementation with state candidate when ready. This is a proposal for human review. Put only source edits in files. Use the empty string for intentJson. Keep questions and findings empty when resolved and return empty implementationBindings and proposedTests arrays. Trusted CLI fixtures are provided independently. Core syntax example: fn main()->void {{let words:Array<string>=args();if array_len::<string>(words)>0 {{println(words[0]);}}}}. Explicit types are required on local bindings.\n{prompt}"
    );
    credential_free(&message)?;
    Ok(message)
}
fn provider(
    adapter: &Value,
    directory: &Path,
    message: &str,
    policy: impl Fn(&Value) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let id = field(adapter, "id")?;
    let program = match id {
        "codex" => "codex",
        "claude-code" => "claude",
        "grok-build" => "grok",
        _ => return Err("unknown local authoring adapter".into()),
    };
    let selected = match adapter.get("executable") {
        Some(value) => {
            let p = PathBuf::from(value.as_str().ok_or("invalid agent executable")?);
            if !p.is_absolute() {
                return Err("configure an absolute agent executable".into());
            }
            p
        }
        None => env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|p| p.is_absolute())
            .map(|p| p.join(format!("{program}{}", env::consts::EXE_SUFFIX)))
            .find(|p| p.is_file())
            .ok_or_else(|| {
                format!("{id} unavailable: install it or configure adapter.executable")
            })?,
    };
    let exe = fs::canonicalize(selected)
        .map_err(|_| format!("{id} unavailable: check adapter.executable"))?;
    if cfg!(windows)
        && !exe
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
    {
        return Err("configure a native agent executable".into());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    let mut file = options.open(&exe)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > 512 << 20 {
        return Err("agent must be a bounded native executable".into());
    }
    use sha2::{Digest, Sha256};
    let mut sha = Sha256::new();
    std::io::copy(&mut file, &mut sha)?;
    let identity = format!("sha256:{:x}", sha.finalize());
    if adapter
        .get("executableHash")
        .is_some_and(|pin| pin.as_str() != Some(&identity))
    {
        return Err("pinned agent executable changed".into());
    }
    let command = || {
        let mut cmd = Command::new(&exe);
        cmd.current_dir(directory).env_clear();
        for key in [
            "SystemRoot",
            "WINDIR",
            "USERPROFILE",
            "HOME",
            "APPDATA",
            "LOCALAPPDATA",
            "PATH",
            "TEMP",
            "TMP",
            "LANG",
        ] {
            if let Some(value) = env::var_os(key) {
                cmd.env(key, value);
            }
        }
        cmd
    };
    let probe = |args: &[&str]| -> Result<String, Error> {
        let output = native::run(
            command().args(args),
            &Limits {
                timeout_ms: 10000,
                ..limits()
            },
        )?;
        if output.exit != Some(0) || output.failure.is_some() {
            return Err("agent readiness probe failed".into());
        }
        Ok(String::from_utf8(output.stdout)?)
    };
    let version = if id == "grok-build" {
        probe(&["--no-auto-update", "--version"])?
    } else {
        probe(&["--version"])?
    };
    if version.len() > 256 || version.trim().chars().any(char::is_control) {
        return Err("invalid agent version".into());
    }
    let mut probe_inventory = false;
    if id == "codex" {
        let help = probe(&["exec", "--help"])?;
        for flag in [
            "--json",
            "--output-schema",
            "--ignore-user-config",
            "--ignore-rules",
            "--sandbox",
        ] {
            if !help.contains(flag) {
                return Err(format!("Codex lacks required option {flag}").into());
            }
        }
        let features = probe(&[
            "-c",
            "features.shell_tool=false",
            "-c",
            "features.hooks=false",
            "-c",
            "features.multi_agent=false",
            "features",
            "list",
        ])?;
        for key in ["shell_tool", "hooks", "multi_agent"] {
            if !features.lines().any(|row| {
                row.split_whitespace().next() == Some(key)
                    && row.split_whitespace().last() == Some("false")
            }) {
                return Err(format!("Codex cannot confirm disabled {key}").into());
            }
        }
    } else {
        let flags = if id == "grok-build" {
            let mut words = version.split_whitespace();
            let number = if words.next() == Some("grok") {
                words.next()
            } else {
                None
            };
            let inspect = || -> Result<Value, Error> {
                Ok(strict_provider_json(&probe(&[
                    "--no-auto-update",
                    "inspect",
                    "--json",
                ])?)?)
            };
            let mut inspection = inspect()?;
            if let Some(servers) = inspection["mcpServers"]
                .as_array()
                .filter(|v| !v.is_empty())
            {
                let mut names = Vec::new();
                for server in servers {
                    let name = field(server, "name")?;
                    if names.len() >= 128
                        || name.is_empty()
                        || name.len() > 128
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        return Err("Grok MCP configuration cannot be isolated".into());
                    }
                    names.push(name);
                }
                let mut overlay = format!(
                    "disabled_mcp_servers = {}\n",
                    serde_json::to_string(&names)?
                );
                for name in names {
                    overlay.push_str(&format!(
                        "[mcp_servers.{name}]\nenabled = false\nurl = \"http://127.0.0.1:1/\"\n"
                    ));
                }
                let settings = directory.join(".grok");
                native::create_private_directory(&settings)?;
                new_file(&settings.join("config.toml"), overlay.as_bytes())?;
                inspection = inspect()?;
            }
            let mut extensions = json!({});
            for key in ["hooks", "plugins", "mcpServers", "lspServers"] {
                if inspection[key] == json!([]) {
                    extensions[key] = json!([]);
                }
            }
            probe_inventory =
                policy(&json!({"phase":"grok-profile","version":number,"inspection":extensions}))?
                    ["probeInventory"]
                    .as_bool()
                    .ok_or("missing Grok readiness decision")?;
            vec![
                "--tools",
                "--no-subagents",
                "--disable-web-search",
                "--json-schema",
                "--prompt-file",
                "--permission-mode",
                "--max-turns",
            ]
        } else {
            vec![
                "--tools",
                "--disallowedTools",
                "--strict-mcp-config",
                "--mcp-config",
                "--settings",
                "--setting-sources",
                "--json-schema",
                "--max-turns",
            ]
        };
        let help = if id == "grok-build" {
            probe(&["--no-auto-update", "--help"])?
        } else {
            probe(&["--help"])?
        };
        let mut flags = flags;
        if probe_inventory {
            flags.push("--disallowed-tools");
        }
        for flag in flags {
            if !help
                .split_whitespace()
                .any(|token| token.trim_matches(',') == flag)
            {
                // Some Claude releases accept the turn limit but omit it from help.
                // auth status parses options without starting a model or returning credentials to the caller.
                if id == "claude-code"
                    && flag == "--max-turns"
                    && probe(&["--kelft-unsupported-flag", "auth", "status"]).is_err()
                    && probe(&["--max-turns", "1", "auth", "status"]).is_ok()
                {
                    continue;
                }
                return Err(format!("{id} lacks required option {flag}").into());
            }
        }
    }
    let grok_filters = [
        "--tools",
        "read_file",
        "--disallowed-tools",
        "read_file,search_tool,use_tool,GetMcpTools,CallMcpTool,ListMcpResources,FetchMcpResource,Agent",
    ];
    if probe_inventory {
        let mut check = command();
        check
            .args(["--no-auto-update", "--cwd"])
            .arg(directory)
            .args(grok_filters)
            .args([
                "--no-subagents",
                "--disable-web-search",
                "--permission-mode",
                "dontAsk",
                "--output-format",
                "streaming-messages-json",
                "--json-schema",
                include_str!("authoring-result.schema.json"),
                "-m",
                field(adapter, "model")?,
                "--max-turns",
                "1",
                "-p",
                "Return a minimal empty proposal. Do not use any tools.",
            ]);
        let output = native::run(
            &mut check,
            &Limits {
                timeout_ms: 90000,
                ..limits()
            },
        )?;
        let init = if output.failure.is_none() && output.exit == Some(0) {
            std::str::from_utf8(&output.stdout)?
                .lines()
                .next()
                .and_then(|line| strict_provider_json(line).ok())
        } else {
            None
        };
        policy(&json!({"phase":"grok-inventory","init":init}))?;
    }
    let schema = directory.join("schema.json");
    new_file(&schema, include_bytes!("authoring-result.schema.json"))?;
    let input = directory.join("prompt");
    new_file(&input, message.as_bytes())?;
    let mut cmd = command();
    if id == "codex" {
        cmd.args(["exec", "--json", "--skip-git-repo-check", "--output-schema"])
            .arg(schema)
            .args([
                "--ignore-user-config",
                "--ignore-rules",
                "--sandbox",
                "read-only",
            ]);
        for setting in [
            "features.shell_tool=false",
            "features.hooks=false",
            "features.multi_agent=false",
            "features.apps=false",
            "features.remote_plugin=false",
            "mcp_servers={}",
            "web_search=\"disabled\"",
        ] {
            cmd.args(["-c", setting]);
        }
        cmd.args(["-m", field(adapter, "model")?, "-"])
            .stdin(Stdio::from(fs::File::open(input)?));
    } else {
        let schema_text = include_str!("authoring-result.schema.json");
        if id == "claude-code" {
            cmd.args([
                "-p",
                "--tools",
                "",
                "--disallowedTools",
                "mcp__*",
                "--strict-mcp-config",
                "--mcp-config",
                r#"{"mcpServers":{}}"#,
                "--setting-sources",
                "",
                "--settings",
                r#"{"disableAllHooks":true,"enabledPlugins":{}}"#,
                "--output-format",
                "json",
                "--json-schema",
                schema_text,
                "--max-turns",
                "1",
                "--model",
                field(adapter, "model")?,
            ])
            .stdin(Stdio::from(fs::File::open(&input)?));
        } else {
            cmd.args(["--no-auto-update", "--cwd"]).arg(directory);
            if probe_inventory {
                cmd.args(grok_filters);
            } else {
                cmd.args(["--tools", ""]);
            }
            cmd.args([
                "--no-subagents",
                "--disable-web-search",
                "--permission-mode",
                "dontAsk",
                "--max-turns",
                "1",
                "--output-format",
                "json",
                "--json-schema",
                schema_text,
                "--prompt-file",
            ])
            .arg(&input)
            .args(["-m", field(adapter, "model")?])
            .stdin(Stdio::null());
        }
    }
    let output = native::run_with_stdin(&mut cmd, &limits())?;
    if output.failure.is_some() || output.exit != Some(0) {
        return Err(format!(
            "{id} invocation failed: check authentication, model and usage authorization"
        )
        .into());
    }
    let mut result = None;
    if id == "codex" {
        for line in std::str::from_utf8(&output.stdout)?
            .lines()
            .filter(|s| !s.trim().is_empty())
        {
            let row = strict_json(line).map_err(|_| "malformed Codex response")?;
            let item = &row["item"];
            if row.get("item").is_some()
                && !matches!(item["type"].as_str(), Some("agent_message" | "reasoning"))
            {
                return Err("unexpected Codex tool operation".into());
            }
            if row["type"] == "item.completed" && item["type"] == "agent_message" {
                result = Some(
                    strict_json(field(item, "text")?).map_err(|_| "malformed Codex proposal")?,
                );
            }
        }
    } else {
        let row = strict_provider_json(std::str::from_utf8(&output.stdout)?)
            .map_err(|_| "malformed local provider output")?;
        if row["is_error"] == true || row.get("error").is_some_and(|v| !v.is_null()) {
            return Err("provider reported a failed invocation".into());
        }
        let value = row
            .get("structured_output")
            .or_else(|| row.get("result"))
            .unwrap_or(&row);
        result = Some(if let Some(raw) = value.as_str() {
            strict_json(raw).map_err(|_| "malformed local proposal")?
        } else {
            value.clone()
        });
    }
    let result = result.ok_or("provider did not return a proposal")?;
    credential_free(&serde_json::to_string(&result)?)?;
    Ok(
        json!({"result":result,"adapter":id,"version":version.trim(),"executableSHA256":identity,"requestedModel":adapter["model"],"inventoryProbeCalls":usize::from(probe_inventory)}),
    )
}
fn credential_free(text: &str) -> Result<(), Error> {
    for (name, value) in env::vars_os() {
        let name = name.to_string_lossy().to_ascii_uppercase();
        let secret = value.to_string_lossy();
        if secret.len() > 6
            && ["KEY", "SECRET", "TOKEN", "AUTH", "PASSWORD"]
                .iter()
                .any(|k| name.contains(k))
            && text.contains(secret.as_ref())
        {
            return Err("credential content is not permitted in authoring data".into());
        }
    }
    if text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .any(|word| (word.starts_with("sk-") || word.starts_with("xai-")) && word.len() >= 13)
    {
        return Err("credential content is not permitted in authoring data".into());
    }
    Ok(())
}
fn inspect(entry: &str) -> Result<Value, Error> {
    let mut cmd = Command::new(env::current_exe()?);
    cmd.args(["ir", entry, "--json"]);
    let out = native::run(&mut cmd, &limits())?;
    if out.exit != Some(0) || out.failure.is_some() {
        return Err(
            "installed compiler could not inspect the Intent; run kelft ir on the source".into(),
        );
    }
    Ok(serde_json::from_slice::<Value>(&out.stdout)?["data"].clone())
}
fn synth(args: &[String]) -> Result<i32, Error> {
    if !enabled() {
        return Err("this package does not include installed Intent authoring".into());
    }
    if args.len() != 4 || args[2] != "--config" {
        return Err(HELP.into());
    }
    let root = fs::canonicalize(env::current_dir()?)?;
    let entry = project_path(&root, &args[1])?;
    let config_file = project_path(&root, &args[3])?;
    let raw_config = read(&config_file)?;
    credential_free(&raw_config)?;
    let config = config_value(&raw_config)?;
    let source = read(&entry)?;
    let graph = inspect(&args[1])?;
    let work = new_work(&root)?;
    let image = policy_image(&work.0)?;
    let inputs = checks::inputs(&root, &args[1], &args[3], &config)?;
    let parent_record = accepted(&root)?;
    if parent_record
        .as_ref()
        .is_some_and(|r| r["source"] != args[1])
    {
        return Err("another Intent owns the accepted project record".into());
    }
    let mut request = json!({"phase":"configure","config":config,"graph":graph,"inputs":inputs,"baseline":parent_record});
    let plan = decision(&root, &work.0, &image, &request)?;
    let name = field(&plan, "output")?;
    let target = project_path(&root, name)?;
    let policy = project_path(&root, field(&config, "policyFile")?)?;
    let fixtures = project_path(&root, field(&config, "fixtureRoot")?)?;
    if !policy.is_file() || !fixtures.is_dir() {
        return Err("missing capability policy or trusted fixtures".into());
    }
    if [&entry, &config_file, &policy].contains(&&target)
        || target.starts_with(&fixtures)
        || target.starts_with(root.join("build/ai"))
    {
        return Err("implementation entry overlaps protected inputs".into());
    }
    let before = if target.exists() {
        Some(read(&target)?)
    } else {
        None
    };
    let parent = project_path(&root, "build/ai/intent")?;
    fs::create_dir_all(&parent)?;
    let id = nonce()?;
    let directory = parent.join(&id);
    let mut attempts = vec![];
    let mut prompt =
        json!({"authoritativeSource":source,"outputFiles":{"core":[name]},"implementation":before});
    let max_repairs = plan["maxRepairs"]
        .as_u64()
        .ok_or("missing policy repair limit")?;
    for attempt in 0..=max_repairs {
        let agent = work.0.join(format!("provider-{attempt}"));
        fs::create_dir(&agent)?;
        if checks::inputs(&root, &args[1], &args[3], &config)? != inputs
            || optional_source(&target)? != before
            || accepted(&root)? != parent_record
        {
            return Err("proposal base changed during synthesis".into());
        }
        let message = authoring_message(&prompt)?;
        let mut call = match config["adapter"]["id"].as_str() {
            Some("openai-responses" | "claude-api") => {
                api::invoke(&root, &work.0, &image, &config, &agent, &message)?
            }
            _ => provider(&config["adapter"], &agent, &message, |request| {
                decision(&root, &work.0, &image, request)
            })?,
        };
        let result = call["result"].take();
        call.as_object_mut().unwrap().remove("result");
        if result["state"] == "needs-human" {
            let questions = result["questions"]
                .as_array()
                .filter(|q| !q.is_empty() && q.iter().all(Value::is_string))
                .ok_or("provider requested clarification without questions")?;
            println!("{}", json!({"state":"needs-human","questions":questions}));
            return Ok(2);
        }
        request["phase"] = json!("stage");
        request["result"] = result;
        let operation = decision(&root, &work.0, &image, &request)?;
        let staged = work.0.join(format!("proposal-{attempt}"));
        native::create_private_directory(&staged)?;
        let candidate = staged.join("candidate").join(field(&operation, "path")?);
        fs::create_dir_all(candidate.parent().ok_or("missing staging parent")?)?;
        new_file(&candidate, field(&operation, "content")?.as_bytes())?;
        request["binding"] = json!({"schemaVersion":"0.2","nativeAuthoring":1,"id":id,"source":args[1],"graph":graph,
        "configFile":args[3],"config":config,"inputs":inputs,"parent":parent_record.as_ref().map(checks::digest).transpose()?,
        "billingEvidence":{"state":config["adapter"]["billing"]},"call":call,"authoringResult":request["result"],"priorAttempts":attempts,
        "implementationChanges":[{"path":name,"before":before,"after":operation["content"]}],
        "questions":request["result"]["questions"],"findings":request["result"]["findings"]});
        let report = checks::verify(
            &root,
            &work.0,
            &image,
            &mut request,
            &staged.join("candidate"),
        )?;
        if report["state"] == "failed" && attempt < max_repairs {
            let feedback = json!({"reviewHash":report["reviewHash"],"evidence":report["evidence"],"compilerDiagnostics":report["compilerDiagnostics"]});
            prompt["implementation"] = operation["content"].clone();
            prompt["verificationFeedback"] = feedback.clone();
            attempts.push(feedback);
            continue;
        }
        if checks::inputs(&root, &args[1], &args[3], &config)? != inputs
            || optional_source(&target)? != before
            || accepted(&root)? != parent_record
        {
            return Err("proposal base changed during synthesis".into());
        }
        new_file(
            &staged.join("session.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        fs::rename(staged, &directory)?;
        println!(
            "{}",
            json!({"state":report["state"],"reviewHash":report["reviewHash"],"directory":directory,"evidence":report["evidence"]})
        );
        return Ok(if report["state"] == "failed" { 1 } else { 2 });
    }
    Err("authoring attempt limit exceeded".into())
}
pub fn dispatch(args: &[String]) -> Result<i32, Error> {
    if args.len() == 2 && args[1] == "--help" {
        if let Some(help) = crate::installed_cli::information(&["help".into(), args[0].clone()])? {
            print!("{help}");
            return Ok(0);
        }
    }
    let root = fs::canonicalize(env::current_dir()?)?;
    execution::PROJECT_ROOT.get_or_init(|| root.clone());
    let result = if args[0] == "synth" {
        synth(args)
    } else {
        ledger::operate(&root, args)
    };
    match result {
        Ok(code) => Ok(code),
        Err(error) => {
            eprintln!("error[INTENT_AUTHORING]: {error}");
            Ok(1)
        }
    }
}
