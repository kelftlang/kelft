//! Bounded observations for the native source-authoring controller.
use super::*;
use std::collections::BTreeMap;

pub(super) fn digest(value: &Value) -> Result<String, Error> {
    Ok(protocol::hash(&serde_json::to_vec(value)?))
}
fn fixtures(
    root: &Path,
    path: &Path,
    values: &mut BTreeMap<String, String>,
    limit: &mut usize,
    depth: usize,
) -> Result<(), Error> {
    if depth > 16 {
        return Err("fixture directory depth exceeded".into());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let file = entry.path();
        let relative = file
            .strip_prefix(root)?
            .to_str()
            .ok_or("Unicode fixture name required")?
            .replace('\\', "/");
        let checked = project_path(root, &relative)?;
        if checked != file {
            return Err("fixture alias is not authorized".into());
        }
        *limit = limit
            .checked_sub(1)
            .ok_or("fixture inventory limit exceeded")?;
        if checked.is_dir() {
            fixtures(root, &checked, values, limit, depth + 1)?;
        } else {
            values.insert(relative, protocol::hash(read(&checked)?.as_bytes()));
        }
    }
    Ok(())
}
pub(super) fn inputs(
    root: &Path,
    entry: &str,
    config_name: &str,
    config: &Value,
) -> Result<Value, Error> {
    let mut identities = BTreeMap::new();
    let mut limit = 128;
    fixtures(
        root,
        &project_path(root, field(config, "fixtureRoot")?)?,
        &mut identities,
        &mut limit,
        0,
    )?;
    let policy = read(&project_path(root, field(config, "policyFile")?)?)?;
    let grants = strict_json(&policy)?;
    if grants != json!({"read":[],"write":[]})
        && grants != json!({"read":[],"write":[],"execute":false})
    {
        return Err("installed authoring currently supports an empty capability policy".into());
    }
    let cfg = read(&project_path(root, config_name)?)?;
    if config_value(&cfg)? != *config {
        return Err("orchestration configuration changed".into());
    }
    Ok(
        json!({"intent":protocol::hash(read(&project_path(root,entry)?)?.as_bytes()),
        "config":protocol::hash(cfg.as_bytes()),"fixtures":identities,"policy":protocol::hash(policy.as_bytes()),
        "compiler":crate::compiler_sha256()?,"verifier":protocol::hash(POLICY),
        "driver":protocol::hash(&fs::read(env::current_exe()?)?),"boundary":crate::BOUNDARY_SHA256}),
    )
}
pub(super) fn compile(
    root: &Path,
    stage: &Path,
    review: &Value,
    output: &Path,
) -> Result<native::Output, Error> {
    let config = &review["config"];
    let name = field(config, "implementationEntry")?;
    let support = stage.join(".kelft-trusted");
    fs::create_dir(&support)?;
    let support = Temporary(support);
    let intent = support.0.join("intent.kelft");
    let policy = support.0.join("policy.json");
    let bindings = support.0.join("bindings.json");
    new_file(
        &intent,
        read(&project_path(root, field(review, "source")?)?)?.as_bytes(),
    )?;
    new_file(
        &policy,
        read(&project_path(root, field(config, "policyFile")?)?)?.as_bytes(),
    )?;
    new_file(&bindings, b"[]")?;
    let mut cmd = Command::new(env::current_exe()?);
    cmd.current_dir(stage)
        .args(["build", name, "-o"])
        .arg(output)
        .arg("--intent")
        .arg(intent)
        .arg("--capabilities")
        .arg(policy)
        .arg("--bindings")
        .arg(bindings);
    native::run(&mut cmd, &limits())
}
pub(super) fn verify(
    root: &Path,
    directory: &Path,
    image: &Path,
    request: &mut Value,
    stage: &Path,
) -> Result<Value, Error> {
    let artifact = directory.join(format!("verified{}", env::consts::EXE_SUFFIX));
    let built = compile(root, stage, &request["binding"], &artifact)?;
    let compiled = built.exit == Some(0) && built.failure.is_none();
    let mut observations = json!({});
    let artifact_hash = if compiled {
        Some(protocol::hash(&fs::read(&artifact)?))
    } else {
        None
    };
    if let Some(identity) = artifact_hash.as_ref() {
        let config = &request["config"];
        for node in request["graph"]["nodes"]
            .as_array()
            .ok_or("invalid Intent graph")?
        {
            if node["kind"] != "must" {
                continue;
            }
            let id = field(node, "id")?;
            let registration = &config["verifiers"][id];
            if registration["kind"] != "fixture" {
                continue;
            }
            let name = format!(
                "{}/{}",
                field(config, "fixtureRoot")?,
                field(registration, "fixture")?
            );
            let fixture = strict_json(&read(&project_path(root, &name)?)?)?;
            let args: Vec<String> = serde_json::from_value(fixture["args"].clone())?;
            if args.len() > 64
                || !fixture["stdout"].is_string()
                || !fixture["stderr"].is_string()
                || !fixture["exit"].as_u64().is_some_and(|code| code <= 255)
                || fixture.as_object().map(|o| o.len()) != Some(4)
            {
                return Err("invalid trusted execution fixture".into());
            }
            let result = execution::execute(&WorkerRequest {
                schema_version: "0.1".into(),
                module: artifact.clone(),
                artifact_hash: identity.clone(),
                args,
                mounts: vec![],
                configuration: String::new(),
                limits: Limits::fixture(),
            })?;
            let actual = if result.status == "exited" {
                json!({"exit":result.exit,"stdout":String::from_utf8(protocol::unhex(&result.stdout_hex)?).ok(),"stderr":String::from_utf8(protocol::unhex(&result.stderr_hex)?).ok()})
            } else {
                Value::Null
            };
            observations[id] = json!({"actual":actual,"expected":{"exit":fixture["exit"],"stdout":fixture["stdout"],"stderr":fixture["stderr"]}});
        }
    }
    request["phase"] = json!("evaluate");
    request["compiled"] = json!(compiled);
    request["observations"] = observations;
    request["binding"]["compiled"] = json!(compiled);
    request["binding"]["artifactSHA256"] = json!(artifact_hash);
    if !compiled {
        request["binding"]["compilerDiagnostics"] = json!(String::from_utf8_lossy(&built.stderr));
    }
    decision(root, directory, image, request)
}
