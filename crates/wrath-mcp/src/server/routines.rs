use super::*;

fn routine_summary(spec: &Value, draft: Option<&Value>, last: &Value) -> Value {
    let enabled = draft.is_none() && spec["enabled"].as_bool().unwrap_or(true);
    let lifecycle = draft.map_or_else(
        || json!(if enabled { "active" } else { "paused" }),
        |p| p["mode"].clone(),
    );
    let filter = &spec["trigger_route"]["filter"];
    let trigger = wrath_routines::wire::read(spec)
        .map(|r| r.trigger_summary())
        .or_else(|| {
            let path = filter["target"]["value"].as_str()?;
            let schema = filter["schema"]["value"].as_str()?;
            Some(format!("{} reports {}", name_from_path(path), schema))
        });
    let mut summary = json!({
        "id": draft.map_or(&spec["id"],|p|&p["proposal_id"]),
        "name":display_name(spec), "on":enabled, "lifecycle":lifecycle,
        "trigger_summary":trigger.as_deref().map(echo),
        "last_outcome":last["outcome"],
        "last_fired_at":matches!(last["outcome"].as_str(),Some("ran"|"ran_late")).then_some(&last["at"])
    });
    if spec["details_unavailable"] == true {
        summary["details_unavailable"] = json!(true);
    }
    summary
}

fn select_scene<'a>(scenes: &'a [Value], name: &str) -> Result<&'a Value, Value> {
    let wanted = find::normalize(name);
    if wanted.is_empty() {
        return Err(tool_error(&McpError::new(
            McpErrorCode::UnknownScene,
            "Choose a scene by name or id.".into(),
        )));
    }
    let found: Vec<&Value> = scenes
        .iter()
        .filter(|s| {
            find::normalize(&display_name(s)) == wanted
                || s.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|sid| find::normalize(sid) == wanted)
        })
        .collect();
    let [scene] = found.as_slice() else {
        let mut problem = McpError::new(
            McpErrorCode::UnknownScene,
            "No single scene has that name. Call list_scenes to see them.".into(),
        );
        problem.did_you_mean = scenes
            .iter()
            .filter(|s| find::normalize(&display_name(s)).contains(&wanted))
            .take(5)
            .filter_map(|s| {
                Some(discovery::CandidateSuggestion {
                    id: s["id"].as_str()?.to_string(),
                    label: echo(&display_name(s)),
                })
            })
            .collect();
        return Err(tool_error(&problem));
    };
    Ok(scene)
}

impl McpServer {
    /// Sends one routines-engine request and returns the answer's payload, or a tool error.
    pub(super) async fn manage(&self, schema: &str, payload: Value, what: &str, caused_by: Option<Uuid>) -> Result<Value, Value> {
        let (Ok(path), Ok(schema)) = (Path::new(ROUTINES_PATH), SchemaName::parse(schema)) else {
            return Err(worker_stopped());
        };
        // No visible routines engine means no stored scenes. Integration scenes
        // still have their own directory and independent activation grants.
        let listing_scenes = schema.as_str() == SCENE_LIST && payload.get("preview_activation").is_none();
        let activating_scene = schema.as_str() == SCENE_ACTIVATE;
        let unavailable = || {
            if listing_scenes {
                return Ok(json!({"scenes":[]}));
            }
            Err(tool_error(&json!({
                "status": "routines_unavailable",
                "message": format!("{what} are not available on this hub: its routines engine is not running."),
            })))
        };
        match self.send_watching(SubmitRequestBody {
            path,schema,payload,deadline_ms:30_000,caused_by:caused_by.map(EventId),
        }, None, None).await {
            Sent::Reply(reply) => match &reply.outcome.kind {
                EventKind::Rejection { reason: RejectionReason::NoRoute, .. } => unavailable(),
                EventKind::Rejection { reason, .. } => Err(tool_error(&json!({
                    "status": rejection_status(reason),
                    "message": rejection_message(reason, what),
                }))),
                _ => {
                    let mut payload = reply.outcome.payload.clone();
                    // An integration's payload can never supply an undo token.
                    if let Some(fields) = payload.as_object_mut() {
                        fields.remove("undo");
                        if let Some(undo) = outcomes::undo(reply.change) {
                            fields.insert("undo".into(), undo);
                        }
                    }
                    if activating_scene && wrath_protocol::answer::has_scene_results(&reply.outcome) {
                        return Ok(payload);
                    }
                    if payload.get("ok").and_then(Value::as_bool) == Some(false) {
                        return Err(tool_error(&json!({
                            "status": "refused",
                            "message": payload.get("error").and_then(Value::as_str).unwrap_or("The routines engine refused the request."),
                        })));
                    }
                    Ok(payload)
                }
            },
            Sent::Pending { approval_id } => Err(pending_result(approval_id, what)),
            Sent::Denied if listing_scenes => unavailable(),
            Sent::Denied => Err(denied_result(what)),
            Sent::Failed(ClientError::Api { status: 400 | 404, code, .. })
                if code == "unknown_path" || code == "unknown_device" =>
            {
                unavailable()
            }
            Sent::Failed(err) => Err(self.client_err(&err)),
            Sent::Stopped => Err(worker_stopped()),
        }
    }

    pub(super) async fn exec_list_routines(&self, id: Value, mut args: Value) -> JsonRpcResponse {
        let lifecycle = args.as_object_mut().and_then(|m| m.remove("lifecycle"));
        if lifecycle.as_ref().is_some_and(|v| {
            !matches!(
                v.as_str(),
                Some("active" | "paused" | "shadow" | "pending_approval")
            )
        }) {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "Choose an available lifecycle.",
                None,
            );
        }
        let Ok(page) = serde_json::from_value::<discovery::ListPage>(args) else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "Use an optional limit and cursor.",
                None,
            );
        };
        let data = match self.manage(ROUTINE_LIST, json!({}), "Routines", None).await {
            Ok(v) => v,
            Err(e) => return JsonRpcResponse::ok(id, e),
        };
        let mut list: Vec<_> = data["flows"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| {
                let key = f["id"].as_str().unwrap_or_default();
                routine_summary(f, None, &data["runs"][key])
            })
            .chain(
                data["proposals"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| routine_summary(&p["spec"], Some(p), &p["recent_runs"][0])),
            )
            .collect();
        if let Some(filter) = lifecycle {
            list.retain(|v| v["lifecycle"] == filter);
        }
        JsonRpcResponse::ok(id, page.render("routines", list))
    }

    pub(super) async fn get_routine(&self, wanted: &str) -> Value {
        let data = match self
            .manage(ROUTINE_LIST, json!({"routine":wanted}), "Routines", None)
            .await
        {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut matches = data["flows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| f["id"] == wanted && f["details_unavailable"] != true)
            .map(|s| {
                let last = &data["runs"][wanted];
                let mut detail = routine_summary(s, None, last);
                detail["spec"] = s.clone();
                detail["last_run"] = last.clone();
                detail["recent_runs"] = data["detail"]["recent_runs"].clone();
                detail["blast_radius"] = data["detail"]["blast_radius"].clone();
                detail
            })
            .chain(
                data["proposals"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|p| p["proposal_id"] == wanted)
                    .map(|p| {
                        let mut detail = p.clone();
                        detail["name"] = json!(display_name(&p["spec"]));
                        detail["lifecycle"] = p["mode"].clone();
                        detail["blast_radius"] = p["simulation"]["blast_radius"].clone();
                        detail
                    }),
            );
        match (matches.next(), matches.next()) {
            // A single requested definition must round-trip, even when its spec
            // is larger than a page of execution samples.
            (Some(item), None) => tool_ok(&item),
            _ => tool_error(
                &json!({"status":"unknown_routine","message":"Choose one id from list_routines."}),
            ),
        }
    }

    pub(super) async fn exec_replay(
        &self,
        id: Value,
        name: &str,
        mut args: Value,
    ) -> JsonRpcResponse {
        let mut cause = None;
        let schema = match name {
            "get_routine" => {
                let Some(wanted) = args["routine"]
                    .as_str()
                    .filter(|_| args.as_object().is_some_and(|m| m.len() == 1))
                else {
                    return JsonRpcResponse::err(
                        id,
                        ERR_INVALID_PARAMS,
                        "Give one routine id.",
                        None,
                    );
                };
                return JsonRpcResponse::ok(id, self.get_routine(wanted).await);
            }
            "explain_causality" => {
                if let Some(query) = args["device"].as_str() {
                    let inventory = match self.index.read().await {
                        Ok(v) => v,
                        Err(e) => return JsonRpcResponse::ok(id, self.client_err(&e)),
                    };
                    let path = match discovery::resolve(&inventory, query, None) {
                        Ok(d) => d.path.clone(),
                        Err(e) => return JsonRpcResponse::ok(id, tool_error(&e)),
                    };
                    args["device"] = json!(path);
                }
                wrath_adapter_flow::proposal::QUERY
            }
            "propose_routine" => {
                if let Some(parent) = args.as_object_mut().and_then(|m| m.remove("caused_by")) {
                    let Ok(event) = serde_json::from_value::<Uuid>(parent) else {
                        return JsonRpcResponse::ok(
                            id,
                            tool_error(
                                &json!({"status":"invalid_arguments","message":"Give one event id."}),
                            ),
                        );
                    };
                    cause = Some(event);
                }
                wrath_adapter_flow::proposal::PROPOSE
            }
            _ => wrath_adapter_flow::FLOW_SIMULATE_REQUEST_SCHEMA,
        };
        let result = match self.manage(schema, args, "Routines", cause).await {
            Ok(v) => routine_result(v),
            Err(e) => e,
        };
        JsonRpcResponse::ok(id, result)
    }

    /// The scenes this assistant may see, and for each that sets a device no longer in the
    /// hub, those devices' paths (by scene id).
    async fn scenes(&self, inventory: &crate::index::Inventory) -> Result<(Vec<Value>, Value), Value> {
        let payload = self.manage(SCENE_LIST, json!({}), "Scenes",None).await?;
        let mut scenes = payload
            .get("scenes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // Stored scene ids cannot contain a colon. Keep integration paths private
        // and resolve the selected id against this same scoped snapshot on recall.
        scenes.extend(inventory.integration_scenes.iter().map(|scene| json!({
            "id": format!("integration:{}", scene.id), "name": scene.name,
            "source": "integration", "room": scene.room, "room_id": scene.room_id,
        })));
        Ok((scenes, payload.get("gone").cloned().unwrap_or(Value::Null)))
    }

    /// Names devices by path: the name the hub has for it now, else words from its path (a
    /// device no longer in the hub has no name there).
    async fn device_namer(&self) -> impl Fn(&str) -> String {
        let inventory = self.index.read().await.unwrap_or_default();
        move |path: &str| {
            inventory.get(path)
                .map(|device| device.name.clone())
                .unwrap_or_else(|| name_from_path(path))
        }
    }

    pub(super) async fn exec_list_scenes(
        &self,
        id: Value,
        args: Value,
        selection: Option<&str>,
    ) -> JsonRpcResponse {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SceneFilter {
            room: Option<String>,
            #[serde(default)]
            include_members: bool,
            cursor: Option<String>,
            limit: Option<u16>,
        }
        let Ok(filter) = serde_json::from_value::<SceneFilter>(args) else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "Use a room name and a boolean include_members.",
                None,
            );
        };
        let inventory = match self.index.read().await {
            Ok(list) => list,
            Err(err) => return JsonRpcResponse::ok(id, self.client_err(&err)),
        };
        let (scenes, gone) = match self.scenes(&inventory).await {
            Ok(found) => found,
            Err(result) => return JsonRpcResponse::ok(id, result),
        };
        let project = |s: &Value| {
            if s["source"] == "integration" {
                return s.clone();
            }
            let mut item = json!({
                "id": s.get("id"),
                "name": display_name(s),
                "devices": scene_devices(s),
            });
            if filter.include_members || selection.is_some() {
                item["members"] = Value::Array(
                    s["entries"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|entry| {
                            let device = inventory.get(entry["target_path"].as_str()?)?;
                            if !device
                                .capabilities
                                .iter()
                                .any(|s| entry["schema"] == s.as_str())
                            {
                                return None;
                            }
                            Some(
                                json!({"id":device.id,"name":device.name,"target_path":device.path,
                            "schema":entry["schema"],"settings":entry["payload"]}),
                            )
                        })
                        .collect(),
                );
            }
            let missing = gone_paths(&gone, s);
            if !missing.is_empty() {
                let names: Vec<String> = missing.iter().map(|path| name_from_path(path)).collect();
                item["devices_no_longer_in_the_hub"] = json!(names);
                item["note"] = json!(format!(
                    "{} of its devices {} no longer in the hub: {}. Activating it sets the rest.",
                    names.len(),
                    if names.len() == 1 { "is" } else { "are" },
                    names.join(", ")
                ));
            }
            item
        };
        if let Some(name) = selection {
            return JsonRpcResponse::ok(
                id,
                match select_scene(&scenes, name) {
                    Ok(scene) => tool_ok(&project(scene)),
                    Err(error) => error,
                },
            );
        }
        let list = scenes
            .iter()
            .filter(|s| {
                filter.room.as_deref().is_none_or(|room| {
                    let matches = |name: Option<&str>, id: Option<&str>| {
                        [name, id].into_iter().flatten().any(|r| find::normalize(r) == find::normalize(room))
                    };
                    matches(s["room"].as_str(), s["room_id"].as_str())
                        || s["entries"].as_array().into_iter().flatten().any(|entry| {
                            entry["target_path"].as_str().and_then(|p| inventory.get(p))
                                .is_some_and(|d| matches(d.room.as_deref(), d.room_id.as_deref()))
                        })
                })
            })
            .map(project)
            .collect();
        let page = discovery::ListPage {
            cursor: filter.cursor,
            limit: filter.limit,
        };
        JsonRpcResponse::ok(id, page.render("scenes", list))
    }

    pub(super) async fn exec_activate_scene(&self, id: Value, args: Value) -> JsonRpcResponse {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Activation { scene: String, #[serde(default)] dry_run:bool, caused_by:Option<Uuid> }
        let Ok(args) = serde_json::from_value::<Activation>(args) else {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "Use a scene name or id, optional dry_run and one event id.", None);
        };
        let inventory = match self.index.read().await {
            Ok(list) => list,
            Err(err) => return JsonRpcResponse::ok(id, self.client_err(&err)),
        };
        let (scenes, _) = match self.scenes(&inventory).await {
            Ok(found) => found,
            Err(result) => return JsonRpcResponse::ok(id, result),
        };
        let scene = match select_scene(&scenes, &args.scene) {
            Ok(scene) => scene,
            Err(error) => return JsonRpcResponse::ok(id,error),
        };
        let scene_id = scene.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
        let name = display_name(scene);
        let what = format!("Activating the scene {name}");
        let integration = scene_id.strip_prefix("integration:")
            .and_then(|id| Uuid::parse_str(id).ok())
            .and_then(|id| inventory.integration_scenes.iter().find(|s| s.id == id));
        let (path, schema, payload) = match integration {
            Some(s) => (Ok(s.path.clone()), "scene@1", json!({"active":true})),
            None => (Path::new(ROUTINES_PATH), SCENE_ACTIVATE, json!({"id":scene_id})),
        };
        let (Ok(path), Ok(schema)) = (path, SchemaName::parse(schema)) else {
            return JsonRpcResponse::ok(id, worker_stopped());
        };
        let activation = SubmitRequestBody {
            path, schema, payload, deadline_ms:30_000, caused_by:args.caused_by.map(EventId),
        };
        let recall = integration.map(|s| (s.id, json!({
            "target":scene, "schema":activation.schema, "payload":activation.payload
        })));
        if args.dry_run {
            // Check this token's exact activation scope before projecting any members.
            match self.client.preview_request(&activation).await {
                Err(err) => return JsonRpcResponse::ok(id,self.client_err(&err)),
                Ok(plan) if integration.is_some_and(|s| s.id != plan.revision.thing_id.id) => {
                    return JsonRpcResponse::ok(id, denied_result(&what));
                }
                Ok(plan) => match plan.admit(false) {
                    Err(reason) => return JsonRpcResponse::ok(id,outcomes::refusal(reason,&plan,
                        json!({"scene":scene_id}),&what,None)),
                    Ok(wrath_core::safety::Admission::AwaitApproval) => return JsonRpcResponse::ok(id,tool_ok(&json!({
                        "outcome":ActionOutcome::DryRunPreview,"would_apply":[],
                        "excluded":[{"scene":scene_id,"reason":"approval_required"}]
                    }))),
                    Ok(wrath_core::safety::Admission::Dispatch) => if let Some((_, change)) = recall {
                        return JsonRpcResponse::ok(id, tool_ok(&json!({
                            "status":"preview","outcome":ActionOutcome::DryRunPreview,
                            "would_apply":[change],"excluded":[]
                        })));
                    },
                },
            }
            let reply = self.manage(SCENE_LIST,json!({"preview_activation":activation.payload}),&what,args.caused_by).await;
            let result = match reply {
                Err(problem) => problem,
                Ok(data) => {
                    let mut preview = data["preview"].clone();
                    if preview["gate"]["gate"] != "allow" {
                        tool_error(&json!({"outcome":ActionOutcome::Refused, "status":"denied",
                            "reason":preview["gate"]["refusal"]["reason"], "message":"This scene cannot be activated."}))
                    } else {
                        preview["outcome"] = json!(ActionOutcome::DryRunPreview);
                        preview["status"] = json!("preview");
                        tool_ok(&preview)
                    }
                }
            };
            return JsonRpcResponse::ok(id,result);
        }
        if let Some((expected, change)) = recall {
            let result = match self.submit_request(activation, Some(expected), &what).await {
                Ok(_) => tool_ok(&json!({
                    "status":"ok","outcome":ActionOutcome::Applied,"applied":[change],"excluded":[]
                })),
                Err(problem) => problem,
            };
            return JsonRpcResponse::ok(id, result);
        }
        match self
            .manage(SCENE_ACTIVATE, activation.payload, &what, args.caused_by)
            .await
        {
            Ok(result) => {
                let name_of = self.device_namer().await;
                JsonRpcResponse::ok(id, scene_result(scene, &result, &name_of))
            }
            Err(result) => JsonRpcResponse::ok(id, result),
        }
    }
}

/// The name a routine or scene was saved with, or a calm title from its id. A routine saved
/// before names were stored reads the way the app and `wrath routines` show it
/// (`flow-garage-motion` -> `Garage motion`).
pub(super) fn display_name(item: &Value) -> String {
    if let Some(name) = item
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        return name.to_owned();
    }
    let id = item.get("id").and_then(Value::as_str).unwrap_or_default();
    if id.starts_with(wrath_routines::routine_name::ROUTINE_ID_PREFIX) {
        return wrath_routines::routine_name::name_from_id(id);
    }
    let id = id
        .strip_prefix("flow-")
        .or_else(|| id.strip_prefix("scene-"))
        .unwrap_or(id);
    id.split(['-', '_', '.'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            chars
                .next()
                .map(|c| c.to_uppercase().chain(chars).collect::<String>())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// How many devices `scene` sets: a device kept as several settings (a switch held in the hub
/// is kept as a switch and as itself) is one device.
pub(super) fn scene_devices(scene: &Value) -> usize {
    scene
        .get("entries")
        .and_then(Value::as_array)
        .map_or(0, |entries| {
            entries
                .iter()
                .filter_map(|entry| entry.get("target_path").and_then(Value::as_str))
                .collect::<HashSet<_>>()
                .len()
        })
}

/// The paths `gone` (the routines engine's list, by scene id) names for `scene`.
pub(super) fn gone_paths(gone: &Value, scene: &Value) -> Vec<String> {
    scene
        .get("id")
        .and_then(Value::as_str)
        .and_then(|id| gone.get(id))
        .and_then(Value::as_array)
        .map(|paths| paths.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

/// A device's name from its path, for a device the hub no longer has:
/// `/helpers/old-switch` -> `Old switch`.
pub(super) fn name_from_path(path: &str) -> String {
    let words = path.rsplit('/').next().unwrap_or(path).replace(['-', '_', '.'], " ");
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = words.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_else(|| path.to_owned())
}

/// Why a scene left a device out, in words for an assistant.
pub(super) fn left_out_reason(reason: &str) -> String {
    match reason.trim() {
        "not allowed for the one who activated the scene" => {
            "this assistant may not change it directly either".to_owned()
        }
        "" => "it did not take the setting".to_owned(),
        other => other.to_owned(),
    }
}

/// What activating `scene` did, device by device: which it set, which it left out and why,
/// and which wait for a person's approval. `name_of` names a device by its path.
pub(super) fn scene_result(scene: &Value, result: &Value, name_of: &dyn Fn(&str) -> String) -> Value {
    let name = display_name(scene);
    let count = |key: &str| result.get(key).and_then(Value::as_u64).unwrap_or(0);
    let paths = |key: &str| -> Vec<String> {
        result
            .get(key)
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let (requested, confirmed) = (count("requested"), count("confirmed"));
    let devices = scene_devices(scene).max(usize::from(requested > 0));

    // Each device left out once, with every reason it gave.
    fn leave_out(left_out: &mut Vec<(String, Vec<String>)>, path: &str, reason: String) {
        match left_out.iter_mut().find(|(p, _)| p == path) {
            Some((_, reasons)) => {
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
            None => left_out.push((path.to_owned(), vec![reason])),
        }
    }
    let mut left_out: Vec<(String, Vec<String>)> = Vec::new();
    for path in paths("unresolved_paths") {
        leave_out(&mut left_out, &path, "it is no longer in the hub".to_owned());
    }
    for refused in result.get("refused").and_then(Value::as_array).into_iter().flatten() {
        if let Some(path) = refused.get("path").and_then(Value::as_str) {
            let reason = left_out_reason(refused.get("reason").and_then(Value::as_str).unwrap_or(""));
            leave_out(&mut left_out, path, reason);
        }
    }
    for path in paths("refused_paths") {
        if !left_out.iter().any(|(p, _)| *p == path) {
            leave_out(&mut left_out, &path, "it did not take the setting".to_owned());
        }
    }
    for path in paths("no_answer_paths") {
        let reason = "it did not answer in time, so it may or may not have changed".to_owned();
        leave_out(&mut left_out, &path, reason);
    }
    for path in paths("not_sent_paths") {
        leave_out(&mut left_out, &path, "the scene ran out of time before reaching it".to_owned());
    }
    let waiting: Vec<String> = paths("waiting_approval_paths")
        .iter()
        .filter(|path| !left_out.iter().any(|(p, _)| p == *path))
        .map(|path| name_of(path))
        .collect();
    let named: Vec<Value> = left_out
        .iter()
        .map(|(path, reasons)| json!({ "device": name_of(path), "reason": reasons.join("; ") }))
        .collect();
    let left_out_words = left_out
        .iter()
        .map(|(path, reasons)| format!("{} ({})", name_of(path), reasons.join("; ")))
        .collect::<Vec<_>>()
        .join(", ");
    let waiting_count = count("waiting_approval").max(waiting.len() as u64);
    let waiting_words = if waiting_count == 0 {
        String::new()
    } else if waiting.is_empty() {
        " Waiting for a person's approval. Do not ask again; only a person can allow it.".to_owned()
    } else {
        format!(
            " Waiting for a person's approval: {}. Do not ask again; only a person can allow it.",
            waiting.join(", ")
        )
    };
    // Settings were left out even when no device is named for them.
    let accounted = confirmed.saturating_add(waiting_count);
    let unnamed = left_out.is_empty() && accounted > 0 && accounted < requested;
    let not_confirmed = if unnamed { 1 } else { left_out.len() }.min(devices);
    let plural = |n: usize| if n == 1 { "device" } else { "devices" };
    let (status, message) = if requested == 0 && left_out.is_empty() {
        (
            "nothing_changed",
            format!("Nothing was changed: none of the devices in {name} could be reached."),
        )
    } else if confirmed == 0 && waiting_count == 0 {
        let why = if left_out_words.is_empty() {
            "no device in it confirmed the change".to_owned()
        } else {
            format!("every device was left out: {left_out_words}")
        };
        ("nothing_changed", format!("Nothing was changed by {name}: {why}."))
    } else if left_out.is_empty() && !unnamed && waiting_count > 0 {
        ("pending_approval", format!("{name}:{waiting_words}"))
    } else if left_out.is_empty() && !unnamed {
        ("ok", format!("Activated {name}: {devices} {} set.", plural(devices)))
    } else {
        let which = if left_out_words.is_empty() {
            "did not confirm every setting".to_owned()
        } else {
            format!("did not change: {left_out_words}")
        };
        (
            "partly_done",
            format!(
                "{name} was only partly activated: {not_confirmed} of its {devices} {} {which}.{waiting_words}",
                plural(devices)
            ),
        )
    };
    let mut body = json!({
        "status": status,
        "message": message,
        "devices": devices,
        "devices_not_confirmed": (not_confirmed + waiting.len()).min(devices),
        "outcome":match status {
            "ok" => ActionOutcome::Applied,
            "pending_approval" => ActionOutcome::ApprovalRequired,
            "partly_done" => ActionOutcome::Partial,
            _ => ActionOutcome::Refused,
        },
        "applied": paths("confirmed_paths").iter().map(|path|json!({"path":path,"device":name_of(path)})).collect::<Vec<_>>(),
        "excluded": named,
        "settings": {
            "requested": requested,
            "confirmed": confirmed,
            "waiting_approval": waiting_count,
            "rejected": count("rejected"),
            "no_answer": count("no_answer"),
            "not_sent": count("not_sent"),
        },
    });
    if let Some(undo) = result.get("undo") {
        body["undo"] = undo.clone();
    }
    if !named.is_empty() {
        body["left_out"] = json!(named);
    }
    if !waiting.is_empty() {
        body["waiting_for_approval"] = json!(waiting);
    }
    if confirmed == 0 && waiting_count == 0 {
        tool_error(&body)
    } else {
        tool_ok(&body)
    }
}

/// Keep the verdict, totals and gap disclosure even if only a few samples fit.
fn routine_result(mut value: Value) -> Value {
    let size = |body: &Value| json!(json_text(body)).to_string().len();
    if size(&value) > 6700 {
        let prefix = if value.get("simulation").is_some() {
            "/simulation"
        } else {
            ""
        };
        let sections = [
            "actions",
            "traces",
            "suppressed",
            "conflicts",
            "near_misses",
            "coincided_unrelated",
            "blast_radius/devices_touched",
        ]
        .map(|name| format!("{prefix}/{name}"));
        value["details_truncated"] = json!(true);
        while size(&value) > 6700 {
            let Some(key) = sections
                .iter()
                .filter(|k| {
                    value
                        .pointer(k)
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty())
                })
                .max_by_key(|k| value.pointer(k).map_or(0, size))
            else {
                break;
            };
            if let Some(rows) = value.pointer_mut(key).and_then(Value::as_array_mut) {
                rows.truncate(rows.len() / 2);
            }
        }
    }
    if size(&value) > 6700 {
        if value["proposal_id"].is_string() {
            value = json!({"proposal_id":value["proposal_id"],"mode":value["mode"],"details_truncated":true,
                "verdict":value["simulation"]["verdict"],"history_gap":value["simulation"]["history_gap"]});
        } else {
            return tool_error(
                &json!({"status":"too_large","message":"This routine is too large to show here."}),
            );
        }
    }
    tool_ok(&value)
}
