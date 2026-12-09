//! Durable application of a single reviewed source file.
use super::*;
use std::io::ErrorKind;

pub(super) fn optional_source(path: &Path) -> Result<Option<String>, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(read(path)?)),
        Ok(_) => Err("expected regular source file".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn state_path(root: &Path, relative: &str) -> Result<PathBuf, Error> {
    let mut path = root.to_owned();
    for part in std::iter::once(".kelft").chain(relative.split('/')) {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 {
                        return Err("invalid ledger reparse point".into());
                    }
                }
                if meta.is_symlink() || fs::canonicalize(&path)? != path {
                    return Err("invalid ledger path".into());
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(path)
}
pub(super) fn replace(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    replace_file(path, bytes, false)
}
fn replace_file(path: &Path, bytes: &[u8], executable: bool) -> Result<(), Error> {
    let parent = path.parent().ok_or("missing output parent")?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".kelft-{}.tmp", nonce()?));
    new_file(&tmp, bytes)?;
    if executable {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700))?;
        }
    }
    fs::rename(tmp, path)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
pub(super) fn accepted(root: &Path) -> Result<Option<Value>, Error> {
    let Some(raw) = optional_source(&state_path(root, "accepted.json")?)? else {
        return Ok(None);
    };
    let record = strict_json(&raw)?;
    if record["nativeAuthoring"] != 1 {
        return Err("existing acceptance requires its original verifier profile".into());
    }
    let identity = checks::digest(&record)?;
    let ledger = state_path(root, &format!("ledger/{}.json", &identity[7..]))?;
    if strict_json(&read(&ledger)?)? != record {
        return Err("accepted ledger record is missing or changed".into());
    }
    Ok(Some(record))
}
fn lock(root: &Path) -> Result<fs::File, Error> {
    let path = state_path(root, "local/intent-authoring.lock")?;
    fs::create_dir_all(path.parent().ok_or("lock directory missing")?)?;
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    f.try_lock()
        .map_err(|_| "another Intent operation holds the project lock")?;
    Ok(f)
}
fn report(root: &Path, dir: &Path) -> Result<Value, Error> {
    let relative = dir
        .strip_prefix(root)?
        .to_str()
        .ok_or("Unicode proposal path required")?
        .replace('\\', "/");
    let name = relative
        .strip_prefix("build/ai/intent/")
        .ok_or("expected a staged proposal directory")?;
    if name.len() != 32 || !name.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid proposal id".into());
    }
    let session = project_path(root, &format!("{relative}/session.json"))?;
    let mut value = strict_json(&read(&session)?)?;
    let hash = value
        .as_object_mut()
        .ok_or("invalid session")?
        .remove("reviewHash")
        .ok_or("missing review hash")?;
    if value["id"] != name || checks::digest(&value)? != hash {
        return Err("reviewed proposal changed".into());
    }
    let change = &value["implementationChanges"][0];
    let output = field(&value["config"], "implementationEntry")?;
    if field(change, "path")? != output
        || read(&project_path(
            root,
            &format!("{relative}/candidate/{output}"),
        )?)? != field(change, "after")?
    {
        return Err("staged candidate changed".into());
    }
    value["reviewHash"] = hash;
    Ok(value)
}
fn check_base(root: &Path, value: &Value) -> Result<PathBuf, Error> {
    let cfg = &value["config"];
    if checks::inputs(
        root,
        field(value, "source")?,
        field(value, "configFile")?,
        cfg,
    )? != value["inputs"]
    {
        return Err("review inputs changed; fresh review required".into());
    }
    let parent = accepted(root)?.as_ref().map(checks::digest).transpose()?;
    if json!(parent) != value["parent"] {
        return Err("accepted base changed; fresh review required".into());
    }
    let target = project_path(root, field(cfg, "implementationEntry")?)?;
    if json!(optional_source(&target)?) != value["implementationChanges"][0]["before"] {
        return Err("base source changed; fresh review required".into());
    }
    Ok(target)
}
fn restore(root: &Path, journal: &Path, target: &Path, value: &Value) -> Result<bool, Error> {
    let change = &value["implementationChanges"][0];
    let committed = accepted(root)?.is_some_and(|r| r["reviewHash"] == value["reviewHash"]);
    if !committed {
        let current = json!(optional_source(target)?);
        if current == change["after"] {
            if let Some(before) = change["before"].as_str() {
                replace(target, before.as_bytes())?;
            } else {
                fs::remove_file(target)?;
            }
        } else if current != change["before"] {
            return Err("concurrent edit requires manual reconciliation".into());
        }
    }
    fs::remove_file(journal)?;
    Ok(committed)
}
pub(super) fn operate(root: &Path, args: &[String]) -> Result<i32, Error> {
    let review = args[0] == "review";
    if args.len() != if review { 2 } else { 4 } || !review && args[2] != "--hash" {
        return Err("expected review DIR or accept/recover DIR --hash REVIEW_HASH".into());
    }
    let dir = fs::canonicalize(root.join(&args[1]))?;
    let value = report(root, &dir)?;
    if !review && value["reviewHash"] != args[3] {
        return Err("review hash differs; fresh review required".into());
    }
    let _lock = lock(root)?;
    let journal = state_path(root, "local/applying-intent.json")?;
    let change = &value["implementationChanges"][0];
    let target = project_path(root, field(change, "path")?)?;
    if args[0] == "recover" {
        if strict_json(&read(&journal)?)? != value["reviewHash"] {
            return Err("recovery requires the interrupted review hash".into());
        }
        let committed = restore(root, &journal, &target, &value)?;
        println!(
            "{}",
            json!({"state":if committed{"accepted"}else{"awaiting-approval"},"reviewHash":value["reviewHash"]})
        );
        return Ok(0);
    }
    if journal.exists() {
        return Err("interrupted acceptance requires recover with its review hash".into());
    }
    if accepted(root)?.as_ref() == Some(&value) {
        if json!(optional_source(&target)?) != change["after"]
            || checks::inputs(
                root,
                field(&value, "source")?,
                field(&value, "configFile")?,
                &value["config"],
            )? != value["inputs"]
        {
            return Err("accepted inputs changed; renewed acceptance required".into());
        }
        println!(
            "{}",
            json!({"state":"accepted","reviewHash":value["reviewHash"]})
        );
        return Ok(0);
    }
    check_base(root, &value)?;
    if review {
        println!("{value}");
        return Ok(if value["state"] == "failed" { 1 } else { 2 });
    }
    let work = new_work(root)?;
    let image = policy_image(&work.0)?;
    if inspect(field(&value, "source")?)? != value["graph"] {
        return Err("authoritative Intent graph changed".into());
    }
    let authorization = json!({"phase":"authorize","review":value,"hash":args[3],"config":value["config"],"graph":value["graph"],
        "inputs":checks::inputs(root,field(&value,"source")?,field(&value,"configFile")?,&value["config"])?,
        "parent":accepted(root)?.as_ref().map(checks::digest).transpose()?,"before":optional_source(&target)?});
    if decision(root, &work.0, &image, &authorization)?["apply"] != *change {
        return Err("invalid acceptance decision".into());
    }
    let mut request = json!({"config":value["config"],"graph":value["graph"],"result":value["authoringResult"],"phase":"stage"});
    let operation = decision(root, &work.0, &image, &request)?;
    if operation["content"] != change["after"] || operation["path"] != change["path"] {
        return Err("proposal operations differ from review".into());
    }
    // Reconstruct from the reviewed bytes. Extra files placed in candidate/ cannot enter the build.
    let stage = work.0.join("candidate");
    let path = project_path(&stage, field(change, "path")?)?;
    fs::create_dir_all(path.parent().ok_or("candidate parent missing")?)?;
    new_file(&path, field(change, "after")?.as_bytes())?;
    request["binding"] = value.clone();
    for key in ["reviewHash", "state", "evidence"] {
        request["binding"].as_object_mut().unwrap().remove(key);
    }
    if checks::verify(root, &work.0, &image, &mut request, &stage)? != value {
        return Err("verification changed; fresh review required".into());
    }
    check_base(root, &value)?;
    let event = state_path(
        root,
        &format!("ledger/{}.json", &checks::digest(&value)?[7..]),
    )?;
    fs::create_dir_all(event.parent().ok_or("missing ledger parent")?)?;
    let bytes = serde_json::to_vec(&value)?;
    if !event.exists() {
        new_file(&event, &bytes)?;
    } else if strict_json(&read(&event)?)? != value {
        return Err("ledger identity collision".into());
    }
    new_file(&journal, &serde_json::to_vec(&value["reviewHash"])?)?;
    let applied = (|| -> Result<(), Error> {
        replace(&target, field(change, "after")?.as_bytes())?;
        if read(&target)? != field(change, "after")?
            || checks::inputs(
                root,
                field(&value, "source")?,
                field(&value, "configFile")?,
                &value["config"],
            )? != value["inputs"]
        {
            return Err("accepted inputs changed during application".into());
        }
        replace(&state_path(root, "accepted.json")?, &bytes)?;
        Ok(())
    })();
    if let Err(error) = applied {
        restore(root, &journal, &target, &value)?;
        return Err(error);
    }
    fs::remove_file(journal)?;
    println!(
        "{}",
        json!({"state":"accepted","reviewHash":value["reviewHash"],"eventHash":checks::digest(&value)?})
    );
    Ok(0)
}

pub(super) fn build_or_run(args: &[String]) -> Result<Option<i32>, Error> {
    if !enabled() || args.len() < 2 || !matches!(args[0].as_str(), "build" | "run") {
        return Ok(None);
    }
    let cwd = fs::canonicalize(env::current_dir()?)?;
    let split = args.iter().position(|v| v == "--").unwrap_or(args.len());
    let opts = &args[..split];
    let root = if let Some(v) = opts.windows(2).find(|v| v[0] == "--project-root") {
        fs::canonicalize(cwd.join(&v[1]))?
    } else {
        cwd.clone()
    };
    let pointer = root.join(".kelft/accepted.json");
    if !pointer.is_file() {
        return Ok(None);
    }
    let source = fs::canonicalize(cwd.join(&args[1]))?;
    let Ok(relative) = source.strip_prefix(&root) else {
        return Ok(None);
    };
    let name = relative
        .to_str()
        .ok_or("Unicode source required")?
        .replace('\\', "/");
    // Ordinary Core builds continue to the usual installed dispatcher.
    let header = strict_json(&read(&state_path(&root, "accepted.json")?)?)?;
    if header["nativeAuthoring"] != 1 || header["source"] != name {
        return Ok(None);
    }
    let _lock = lock(&root)?;
    if state_path(&root, "local/applying-intent.json")?.exists() {
        return Err("interrupted acceptance requires recovery".into());
    }
    let value = accepted(&root)?.ok_or("accepted implementation missing")?;
    let config = &value["config"];
    let work = new_work(&root)?;
    let image = policy_image(&work.0)?;
    let content = read(&project_path(&root, field(config, "implementationEntry")?)?)?;
    let request = json!({"phase":"accepted-command","review":value,"arguments":args,"source":content,
        "inputs":checks::inputs(&root,&name,field(&value,"configFile")?,config)?});
    let action = decision(&root, &work.0, &image, &request)?;
    let entry = field(&action, "entry")?;
    let output = if action["operation"] == "build" {
        let dest = project_path(&cwd, field(&action, "output")?)?;
        let relative = dest
            .strip_prefix(&root)?
            .to_str()
            .ok_or("Unicode output required")?
            .replace('\\', "/");
        if [
            name.as_str(),
            entry,
            field(config, "policyFile")?,
            field(&value, "configFile")?,
        ]
        .contains(&relative.as_str())
            || dest.starts_with(project_path(&root, field(config, "fixtureRoot")?)?)
            || dest.starts_with(root.join("build/ai"))
            || dest
                .extension()
                .is_some_and(|v| v.eq_ignore_ascii_case("kelft"))
        {
            return Err("build output overlaps protected inputs".into());
        }
        Some(dest)
    } else {
        None
    };
    let stage = work.0.join("candidate");
    let file = stage.join(entry);
    fs::create_dir_all(file.parent().ok_or("missing build parent")?)?;
    new_file(&file, content.as_bytes())?;
    let artifact = work.0.join(format!("accepted{}", env::consts::EXE_SUFFIX));
    let built = checks::compile(&root, &stage, &value, &artifact)?;
    if built.exit != Some(0) || built.failure.is_some() {
        return Err("accepted native compilation failed".into());
    }
    let bytes = fs::read(&artifact)?;
    let identity = protocol::hash(&bytes);
    if value["artifactSHA256"] != identity {
        return Err("accepted native artifact identity changed".into());
    }
    if let Some(output) = output {
        replace_file(&output, &bytes, true)?;
        println!(
            "{}",
            json!({"state":"built","reviewHash":value["reviewHash"],"executableHash":identity})
        );
        return Ok(Some(0));
    }
    let actual = execution::execute(&WorkerRequest {
        schema_version: "0.1".into(),
        module: artifact,
        artifact_hash: identity,
        args: serde_json::from_value(action["arguments"].clone())?,
        mounts: vec![],
        configuration: String::new(),
        limits: Limits::fixture(),
    })?;
    std::io::stdout().write_all(&protocol::unhex(&actual.stdout_hex)?)?;
    std::io::stderr().write_all(&protocol::unhex(&actual.stderr_hex)?)?;
    Ok(Some(
        actual
            .exit
            .filter(|_| actual.status == "exited")
            .unwrap_or(125),
    ))
}
