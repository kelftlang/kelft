//! HTTPS exchange and durable pre-dispatch reservation for direct authoring APIs.
use super::*;

struct SpendingLock(PathBuf);
impl Drop for SpendingLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn reserve(
    root: &Path,
    work: &Path,
    image: &Path,
    config: &Value,
    bytes: usize,
) -> Result<Value, Error> {
    let path = project_path(root, "build/ai/intent-spending.json")?;
    let lock = project_path(root, "build/ai/intent-spending.json.lock")?;
    let _handle = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
        .map_err(|_| "spending ledger locked; unresolved lock requires operator inspection")?;
    drop(_handle);
    let _release = SpendingLock(lock);
    let bounds = json!({"total":25,"phases":{"synthesis":25},"adapters":{"openai-responses":25,"claude-api":25,"codex":25,"claude-code":25,"grok-build":25},"providers":{"openai":25,"anthropic":25,"xai":25},"phaseAdapters":{"synthesis":25}});
    let mut data = match optional_source(&path)? {
        Some(raw) => strict_json(&raw)?,
        None => json!({"schemaVersion":"0.1","limits":bounds,"entries":[]}),
    };
    if data["schemaVersion"] != "0.1" || data["limits"] != bounds || data["halted"] == true {
        return Err("incompatible or halted spending ledger".into());
    }
    let entries = data["entries"]
        .as_array_mut()
        .ok_or("invalid spending ledger")?;
    let mut used = 0u64;
    for entry in entries.iter() {
        let charge = match entry["state"].as_str() {
            Some("reserved") => entry["maximumMicros"].as_u64(),
            Some("settled") => entry["actualMicros"].as_u64(),
            Some("released") => Some(0),
            _ => return Err("spending halted pending billing reconciliation".into()),
        };
        used = used
            .checked_add(charge.ok_or("invalid recorded charge")?)
            .ok_or("invalid spending ledger")?;
    }
    let bound = decision(
        root,
        work,
        image,
        &json!({"phase":"reserve","config":config,"requestBytes":bytes,"reservedMicros":used}),
    )?;
    let id = nonce()?;
    let entry = json!({"id":id,"adapter":config["adapter"]["id"],"provider":if config["adapter"]["id"]=="claude-api"{"anthropic"}else{"openai"},
        "phase":"synthesis","billing":"metered","state":"reserved","maximumMicros":bound["maximumMicros"],"metadata":{"model":config["adapter"]["model"]}});
    entries.push(entry.clone());
    ledger::replace(&path, &serde_json::to_vec(&data)?)?;
    Ok(entry)
}

#[cfg(windows)]
fn curl_path() -> Result<PathBuf, Error> {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buf = [0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err("cannot resolve system HTTPS transport".into());
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])).join("curl.exe"))
}
#[cfg(not(windows))]
fn curl_path() -> Result<PathBuf, Error> {
    Ok(PathBuf::from("/usr/bin/curl"))
}

pub(super) fn invoke(
    root: &Path,
    work: &Path,
    image: &Path,
    config: &Value,
    private: &Path,
    message: &str,
) -> Result<Value, Error> {
    let adapter = &config["adapter"];
    let openai = adapter["id"] == "openai-responses";
    let (key, url, header) = if openai {
        (
            "OPENAI_API_KEY",
            "https://api.openai.com/v1/responses",
            "Authorization: Bearer {{OPENAI_API_KEY}}",
        )
    } else {
        (
            "ANTHROPIC_API_KEY",
            "https://api.anthropic.com/v1/messages",
            "x-api-key: {{ANTHROPIC_API_KEY}}",
        )
    };
    let secret = env::var(key).map_err(|_| format!("missing credential {key}"))?;
    if secret.is_empty() || !secret.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("invalid credential {key}").into());
    }
    let schema: Value = serde_json::from_str(include_str!("authoring-result.schema.json"))?;
    let body = if openai {
        json!({"model":adapter["model"],"store":false,"input":[{"role":"user","content":message}],"max_output_tokens":adapter["maxOutputTokens"],"text":{"format":{"name":"authoring_result","type":"json_schema","strict":true,"schema":schema}}})
    } else {
        json!({"model":adapter["model"],"max_tokens":adapter["maxOutputTokens"],"system":"Return the proposal by calling submit_proposal exactly once.","messages":[{"role":"user","content":message}],"tools":[{"name":"submit_proposal","description":"Return the structured implementation proposal","input_schema":schema}],"tool_choice":{"type":"auto"}})
    };
    let bytes = serde_json::to_vec(&body)?;
    let path = private.join("request.json");
    new_file(&path, &bytes)?;
    let curl = curl_path()?;
    if !curl.is_file() {
        return Err("direct API requires system curl 8.3 or later".into());
    }
    let mut command = Command::new(&curl);
    command.current_dir(private).env_clear().env(key, secret);
    for name in ["SystemRoot", "WINDIR", "HTTPS_PROXY", "NO_PROXY"] {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
        }
    }
    command.args([
        "-q",
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--write-out",
        "%{stderr}\\nKELFT_HTTP=%{http_code}\\n",
        "--proto",
        "=https",
        "--max-time",
        "285",
        "--max-filesize",
        "4194304",
        "--variable",
        &format!("%{key}"),
        "--expand-header",
        header,
        "--header",
        "Content-Type: application/json",
    ]);
    if let Some(ca) = env::var_os("CURL_CA_BUNDLE") {
        command.arg("--cacert").arg(ca);
    }
    if !openai {
        command.args(["--header", "anthropic-version: 2023-06-01"]);
    }
    command
        .args(["--data-binary", "@-", "--url", url])
        .stdin(Stdio::from(fs::File::open(path)?));
    let reservation = reserve(root, work, image, config, bytes.len())?;
    let out = native::run_with_stdin(&mut command, &limits())?;
    if out.failure.is_some() || out.exit != Some(0) {
        let status = String::from_utf8_lossy(&out.stderr)
            .lines()
            .last()
            .and_then(|line| line.strip_prefix("KELFT_HTTP="))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        let error = &body["error"];
        let reason = if error["code"] == "insufficient_quota"
            || error["message"]
                .as_str()
                .is_some_and(|s| s.to_ascii_lowercase().contains("credit balance"))
        {
            "provider credit or billing quota is insufficient"
        } else {
            match status {
                401 | 403 => "provider rejected authentication or account access",
                404 => "endpoint or configured model unavailable",
                429 => "provider rate or quota limit",
                400 => "provider rejected request parameters",
                0 => "system curl, TLS or connectivity failure",
                _ => "provider exchange failed",
            }
        };
        return Err(format!("direct API HTTP {status}: {reason}; reservation retained").into());
    }
    let response = strict_provider_json(std::str::from_utf8(&out.stdout)?)
        .map_err(|_| "malformed API response")?;
    let result = if openai {
        if response["status"] != "completed" {
            return Err("incomplete OpenAI response".into());
        }
        let mut proposal = None;
        for item in response["output"]
            .as_array()
            .ok_or("missing OpenAI output")?
        {
            if item["type"] == "reasoning" {
                continue;
            }
            if item["type"] != "message" {
                return Err("unexpected OpenAI output operation".into());
            }
            for part in item["content"].as_array().ok_or("missing OpenAI message")? {
                if part["type"] != "output_text" || proposal.is_some() {
                    return Err("unexpected OpenAI response content".into());
                }
                proposal =
                    Some(strict_json(field(part, "text")?).map_err(|_| "malformed API proposal")?);
            }
        }
        proposal.ok_or("missing OpenAI proposal")?
    } else {
        if response["stop_reason"] != "tool_use" {
            return Err("incomplete Anthropic response".into());
        }
        let mut proposal = None;
        for part in response["content"]
            .as_array()
            .ok_or("missing Anthropic content")?
        {
            if part["type"] == "thinking" || part["type"] == "text" {
                continue;
            }
            if part["type"] != "tool_use" || part["name"] != "submit_proposal" || proposal.is_some()
            {
                return Err("unexpected Anthropic operation".into());
            }
            proposal = Some(part["input"].clone());
        }
        proposal.ok_or("missing Anthropic proposal")?
    };
    credential_free(&serde_json::to_string(&result)?)?;
    Ok(
        json!({"result":result,"adapter":adapter["id"],"requestedModel":adapter["model"],"reservation":reservation}),
    )
}
