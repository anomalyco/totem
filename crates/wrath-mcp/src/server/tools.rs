use super::*;

fn resource_error(id: Value, error: &Value) -> JsonRpcResponse {
    let details = &error["structuredContent"];
    if let Some(message) = details["message"].as_str() {
        return JsonRpcResponse::err(id, ERR_INTERNAL, message, Some(json!({
            "code": details["code"], "cause": details["cause"],
        })));
    }
    JsonRpcResponse::err(id, ERR_INTERNAL, "The requested home resource is unavailable.", None)
}

impl McpServer {
    /// Returns static MCP tool definitions.
    ///
    /// Tool descriptions are intentionally 100% static so untrusted device names, paths or
    /// schema descriptions can never inject instructions into the model's tool metadata.
    /// Live discovery is exposed strictly through tool call results and MCP resources.
    pub(super) fn handle_tools_list(&self, id: Value) -> JsonRpcResponse {
        let no_args = json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        });
        let string = json!({"type":"string"});
        let boolean = json!({"type":"boolean"});
        let event_id = json!({"type":"string","format":"uuid"});
        let cause = json!({"oneOf":[event_id,{"type":"array","minItems":1,"maxItems":1,"items":event_id}]});
        let key = json!({"type":"string","minLength":1,"maxLength":128,"description":"Reuse only for exact retries."});
        let mut tools = vec![
            json!({"name":"home_status","description":"Rooms, health, overrides and approvals.","inputSchema":no_args}),
            json!({"name":"list_devices","description":"Find devices. Continue with next_cursor.",
                "inputSchema":{"type":"object","additionalProperties":false,"properties":{
                    "room":string,"kind":string,"hazard":{"enum":["normal","protected_load","critical"]},
                    "available":boolean,"has_issue":boolean,"overridden":boolean,"query":string,
                    "include_actions":boolean,"limit":{"type":"integer","default":40},"cursor":string
                }}}),
            json!({"name":"get_device","description":"Actions, limits and history by id, path or name.",
                "inputSchema":{"type":"object","additionalProperties":false,"properties":{
                    "device":string,"history":{"enum":["5m","1h","1d"]},"from":{"type":"string","format":"date-time"}
                },"required":["device"]}}),
            json!({"name":"control_device","description":"Preview or change one device. Units: Celsius, kelvin, percent.",
                "inputSchema":{"type":"object","additionalProperties":false,"required":["device","action"],"properties":{
                    "device":string,"action":{"type":"string","enum":CONTROL_ACTIONS},
                    "dry_run":boolean,"idempotency_key":key,"caused_by":cause,
                    "value":{"type":"number"},"option":string,"color":string,
                    "seconds":{"type":"integer","minimum":control::MIN_IDENTIFY_SECS,
                        "maximum":control::MAX_IDENTIFY_SECS,"default":control::DEFAULT_IDENTIFY_SECS}
                }}}),
            json!({"name":"list_scenes","description":"List scenes and optional members.",
                "inputSchema":{"type":"object","additionalProperties":false,"properties":{"room":string,"include_members":boolean,"cursor":string,"limit":{"type":"integer"}}}}),
            json!({"name":"activate_scene","description":"Run or preview a scene by id or name.",
                "inputSchema":{"type":"object","additionalProperties":false,"properties":{"scene":string,"dry_run":boolean,"caused_by":cause},"required":["scene"]}}),
            json!({"name":"undo_action","description":"Restore unchanged devices within five minutes.",
                "inputSchema":{"type":"object","additionalProperties":false,"required":["undo_token"],"properties":{"undo_token":string}}}),
            json!({"name":"request_approval","description":"Ask an admin for a protected change.",
                "inputSchema":{"type":"object","additionalProperties":false,"required":["device","action","reason"],
                    "properties":{"device":string,"action":string,"value":{"type":"number"},"option":string,"reason":string,"caused_by":cause}}}),
            json!({"name":"list_routines","description":"List routines and drafts.",
                "inputSchema":{"type":"object","additionalProperties":false,"properties":{"cursor":string,"limit":{"type":"integer"},
                    "lifecycle":{"enum":["active","paused","shadow","pending_approval"]}}}}),
            json!({"name":"get_routine","description":"Inspect a routine or draft by id.",
                "inputSchema":{"type":"object","required":["routine"],"additionalProperties":false,"properties":{"routine":string}}}),
            json!({"name":"simulate_routine","description":"Replay a routine or spec. See wrath://spec/flow-v1.",
                "inputSchema":{"type":"object","additionalProperties":false,"properties":{"routine":string,"spec":{"type":"object"},
                    "window":{"enum":["24h","7d"]},"synthetic_events":{"type":"array"},"initial_states":{"type":"array"}}}}),
            json!({"name":"propose_routine","description":"Replay seven days and stage for admin review.",
                "inputSchema":{"type":"object","additionalProperties":false,"required":["spec","reason"],"properties":{
                    "spec":{"type":"object"},"reason":string,"replaces":string,"mode":{"enum":["shadow","pending_approval"]},"caused_by":cause}}}),
            json!({"name":"explain_causality","description":"Trace a device or routine. Use 24h, 7d, RFC3339 or start/end.",
                "inputSchema":{"type":"object","additionalProperties":false,"properties":{"device":string,"routine":string,
                    "at_or_window":string,"window":{"enum":["24h","7d"]},"at":{"type":"string","format":"date-time"},"event_id":event_id}}}),
            json!({
                "name": "list_technical_paths",
                "description": "Advanced: list the technical paths and message types of everything this assistant may see. Prefer list_devices.",
                "inputSchema": no_args
            }),
            json!({
                "name": "list_message_types",
                "description": "Advanced: list the message types (schemas) this assistant may see, with their descriptions.",
                "inputSchema": no_args
            }),
            json!({
                "name": "show_my_access",
                "description": "Advanced: list the access rules this assistant's token holds.",
                "inputSchema": no_args
            }),
            json!({
                "name": "send_device_request",
                "description": "Advanced: send a raw request to a technical path and wait for the answer. Prefer control_device. If a person must approve it, returns status \"pending_approval\" with the approval id, and the request waits for them.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Technical path from list_technical_paths"
                        },
                        "schema": {
                            "type": "string",
                            "description": "Request message type in name@major form"
                        },
                        "payload": {
                            "type": "object",
                            "description": "Request body"
                        },
                        "deadline_ms": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 600000,
                            "default": 5000,
                            "description": "How long to wait for the answer, in milliseconds (1 to 600000)"
                        },
                        "timeout_ms": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 600000,
                            "description": "Same as deadline_ms"
                        },
                        "caused_by": {
                            "type": "string",
                            "format": "uuid",
                            "description": "Optional id of the event that led to this request"
                        }
                    },
                    "required": ["path", "schema", "payload"],
                    "additionalProperties": false
                }
            }),
        ];

        tools.retain(|tool| self.tool_enabled(tool["name"].as_str().unwrap_or_default()));
        JsonRpcResponse::ok(id, json!({ "tools": tools }))
    }

    fn tool_enabled(&self, name: &str) -> bool {
        self.access == ToolAccess::RawBus || !matches!(name, "hub_status" | "list_rooms" | "list_approvals" | "list_technical_paths" | "list_message_types" | "show_my_access" | "send_device_request")
    }

    pub(super) fn resource_enabled(&self, uri: &ResourceUri) -> bool {
        self.access == ToolAccess::RawBus || !matches!(uri, ResourceUri::Paths | ResourceUri::Schemas | ResourceUri::Grants)
    }

    pub(super) async fn handle_tools_call(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "A tools/call request needs params with the tool's name.",
                None,
            );
        };
        let call: ToolCallParams = match serde_json::from_value(params) {
            Ok(c) => c,
            Err(_) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    "A tools/call request needs the tool's name as text and its arguments as an object.",
                    None,
                );
            }
        };

        let mut args = call.arguments.unwrap_or_else(|| json!({}));
        if !args.is_object() {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "The tool arguments must be an object.",None);
        }
        // The hub tracks one immediate parent. Never silently discard a second
        // cause, or turn an invalid parent into an untainted root request.
        if matches!(call.name.as_str(), "activate_scene" | "control_device" | "request_approval" | "propose_routine") {
            if let Some(Value::Array(causes)) = args.get_mut("caused_by") {
                if causes.len() != 1 {
                    return JsonRpcResponse::ok(id,tool_error(&json!({"status":"invalid_arguments",
                        "message":"A request must have one immediate causal parent."})));
                }
                let cause = causes.remove(0);
                if !cause.is_string() {
                    return JsonRpcResponse::ok(id,tool_error(&json!({"status":"invalid_arguments",
                        "message":"The causal parent must be an event id."})));
                }
                args["caused_by"] = cause;
            }
        }

        // Earlier tool names keep working for assistants configured before the rename.
        let name = match call.name.as_str() {
            "explain_routine" | "explain_device_history" => "explain_causality",
            "home_health" => "home_status",
            "undo" => "undo_action",
            "wrath_list_paths" => "list_technical_paths",
            "wrath_list_schemas" => "list_message_types",
            "wrath_get_grants" => "show_my_access",
            "wrath_send_request" => "send_device_request",
            other => other,
        };

        if !self.tool_enabled(name) {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "This tool is unavailable. Call tools/list.", None);
        }
        match name {
            "home_status" | "hub_status" => self.exec_hub_status(id).await,
            "get_device" => self.exec_get_device(id, args).await,
            "list_devices" => self.exec_list_devices(id, args).await,
            "list_rooms" => match self.client.list_rooms().await {
                Ok(resp) => JsonRpcResponse::ok(id, tool_ok(&resp)),
                Err(err) => JsonRpcResponse::ok(id, self.client_err(&err)),
            },
            "undo_action" => self.exec_undo_action(id,args).await,
            "control_device" => self.exec_control_device(id, args, None).await,
            "request_approval" => {
                let reason = args.as_object_mut().and_then(|m| m.remove("reason"));
                let Some(Value::String(reason)) = reason else {
                    return JsonRpcResponse::ok(id, tool_error(&json!({"status":"invalid_arguments","message":"Give the administrator a reason."})));
                };
                match wrath_core::safety::ApprovalReason::parse(reason) {
                    Ok(reason) if ["dry_run","idempotency_key","color","seconds"].iter().all(|field| args.get(field).is_none()) =>
                        self.exec_control_device(id, args, Some(reason)).await,
                    _ => JsonRpcResponse::ok(id, tool_error(&json!({"status":"invalid_arguments","message":"Use a short single-line reason and an exact change."}))),
                }
            }
            "simulate_routine" | "get_routine" | "propose_routine" | "explain_causality" => self.exec_replay(id,name,args).await,
            "list_routines" => self.exec_list_routines(id,args).await,
            "list_scenes" => self.exec_list_scenes(id, args, None).await,
            "get_scene" => {
                let Some(scene) = args["scene"].as_str().filter(|_|args.as_object().is_some_and(|m|m.len()==1)) else {
                    return JsonRpcResponse::err(id,ERR_INVALID_PARAMS,"Give one scene name or id.",None);
                };
                self.exec_list_scenes(id, json!({}), Some(scene)).await
            }
            "activate_scene" => self.exec_activate_scene(id, args).await,
            "list_approvals" => self.exec_list_approvals(id).await,
            "list_technical_paths" => match self.client.list_paths().await {
                Ok(resp) => JsonRpcResponse::ok(id, tool_ok(&resp)),
                Err(err) => JsonRpcResponse::ok(id, self.client_err(&err)),
            },
            "list_message_types" => match self.client.list_schemas().await {
                Ok(resp) => JsonRpcResponse::ok(id, tool_ok(&resp)),
                Err(err) => JsonRpcResponse::ok(id, self.client_err(&err)),
            },
            "show_my_access" => match self.client.list_grants().await {
                Ok(resp) => JsonRpcResponse::ok(id, tool_ok(&resp)),
                Err(err) => JsonRpcResponse::ok(id, self.client_err(&err)),
            },
            "send_device_request" => self.exec_send_request(id, args).await,
            unknown => JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                format!("There is no tool called \"{}\". Call tools/list to see the tools.", echo(unknown)),
                None,
            ),
        }
    }

    async fn exec_hub_status(&self, id: Value) -> JsonRpcResponse {
        let (hub, integrations, waiting, rooms, inventory) = match tokio::try_join!(
            self.client.hub(), self.client.list_integrations(), self.client.list_approvals(),
            self.client.list_rooms(), self.index.read()
        ) {
            Ok(data) => data,
            Err(err) => return JsonRpcResponse::ok(id, self.client_err(&err)),
        };
        let integrations = integrations.integrations;
        let not_working = integrations
            .iter()
            .filter(|i| matches!(i.state, IntegrationState::Failed | IntegrationState::Retrying))
            .count();
        let mut body = json!({
            "hub": { "name": echo(&hub.name), "version": echo(&hub.version) },
            "hub_name":echo(&hub.name),"hub_version":echo(&hub.version),
            "status": if not_working == 0 { "ok" } else { "something needs attention" },
            "integration_count":integrations.len(),
            "integrations": integrations.iter().take(16).map(|i| json!({
                "id":i.id, "name": i.name,
                "state": i.state, "since_ms":i.since_ms, "retry_at_ms":i.retry_at_ms,
                "offline_devices":inventory.devices.iter().filter(|d| d.integration == i.id && !discovery::available(d)).count(),
            })).collect::<Vec<_>>(),
            "approvals_waiting": waiting.approvals.len(),
            "pending_approvals":waiting.approvals.iter().take(5).map(discovery::approval).collect::<Vec<_>>(),
        });
        // The hub shows integrations by name only to people who manage them. Its public
        // health still counts them, so an empty list is never passed off as "none".
        if integrations.is_empty() {
            if let Ok(health) = self.client.health().await {
                let counts = health.integrations;
                if counts.running + counts.failed > 0 {
                    body["status"] =
                        json!(if counts.failed == 0 { "ok" } else { "something needs attention" });
                    body["integrations_running"] = json!(counts.running);
                    body["integrations_not_working"] = json!(counts.failed);
                    body["integrations_note"] = json!(format!(
                        "This assistant cannot see the integrations by name. {} running, {} not working.",
                        counts.running, counts.failed
                    ));
                }
            }
        }
        inventory.digest(&rooms.rooms, &mut body);
        JsonRpcResponse::ok(id, tool_ok(&body))
    }

    async fn exec_list_devices(&self, id: Value, args: Value) -> JsonRpcResponse {
        let Ok(mut filter) = serde_json::from_value::<DeviceFilter>(args) else {
            return JsonRpcResponse::ok(id, tool_error(&json!({"status":"invalid_arguments","message":"Check the device filter names and values."})));
        };
        if let Some(asked) = filter.room.as_ref().filter(|s|find::normalize(s) != "no room") {
            if asked.len() > 512 {
                return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "Use a shorter room name.", None);
            }
            let rooms = match self.client.list_rooms().await {
                Ok(list) => list.rooms,
                Err(err) => return JsonRpcResponse::ok(id,self.client_err(&err)),
            };
            match find::find_room(&rooms,asked) {
                Found::One(room) => filter.room = Some(room.name.clone()),
                Found::Many(close) | Found::None(close) => {
                    let mut err = McpError::new(McpErrorCode::UnknownRoom, "Choose a room by name or id from home_status.".into());
                    err.did_you_mean = close.iter().take(5).map(|r|discovery::CandidateSuggestion {
                        id:r.id.clone(),label:echo(&r.name),
                    }).collect();
                    return JsonRpcResponse::ok(id, tool_error(&err));
                }
            }
        }
        let result = match self.index.read().await {
            Ok(inventory) => match inventory.page(&filter) {
                Ok(page) => tool_ok(&page),
                Err(err) => tool_error(&err),
            },
            Err(err) => self.client_err(&err),
        };
        JsonRpcResponse::ok(id,result)
    }

    async fn exec_get_device(&self, id: Value, args: Value) -> JsonRpcResponse {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            device: String,
            history: Option<wrath_protocol::StatisticsBucket>,
            from: Option<chrono::DateTime<chrono::Utc>>,
        }
        let Ok(args) = serde_json::from_value::<Args>(args) else {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "Use a device, optional history (5m, 1h or 1d) and an RFC3339 start time.", None);
        };
        if args.from.is_some() && args.history.is_none() {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "Choose a history interval with from.", None);
        }
        let inventory = match self.index.read().await {
            Ok(inventory) => inventory,
            Err(err) => return JsonRpcResponse::ok(id, self.client_err(&err)),
        };
        let d = match discovery::resolve(&inventory, &args.device, None) {
            Ok(d) => d,
            Err(err) => return JsonRpcResponse::ok(id, tool_error(&err)),
        };
        let mut detail = inventory.detail(d);
        if let Some(bucket) = args.history {
            let request = wrath_protocol::DeviceStatisticsRequest {
                device_id: Some(d.id), path: None, bucket, from: args.from, to: None, metric: None,
            };
            detail["history"] = match self.client.device_statistics(&request).await {
                Ok(mut history) => {
                    // Keep responses small even for meters with dozens of fields.
                    const MAX_POINTS: usize = 800;
                    if history.series.len() > MAX_POINTS {
                        history.series.truncate(MAX_POINTS);
                        history.truncated = true;
                    }
                    let limit = MAX_POINTS / history.series.len().max(1);
                    for series in &mut history.series {
                        if series.buckets.len() > limit {
                            series.buckets.drain(..series.buckets.len() - limit);
                            history.truncated = true;
                        }
                    }
                    json!(history)
                }
                Err(err) if err.api_code() == Some("recorder_disabled") => {
                    json!({"note":"The recorder is disabled."})
                }
                Err(err) => return JsonRpcResponse::ok(id, self.client_err(&err)),
            };
        }
        JsonRpcResponse::ok(id, tool_ok(&detail))
    }

    async fn exec_list_approvals(&self, id: Value) -> JsonRpcResponse {
        match self.client.list_approvals().await {
            // Words only: never the correlation id, payload hash or payload that answering
            // needs. Only a person answers approvals.
            Ok(list) => {
                let approvals: Vec<_> = list.approvals.iter().map(discovery::approval).collect();
                JsonRpcResponse::ok(id, tool_ok(&json!({ "approvals": approvals })))
            }
            Err(err) => JsonRpcResponse::ok(id, self.client_err(&err)),
        }
    }

    pub(super) fn handle_resources_list(&self, id: Value) -> JsonRpcResponse {
        let resources: Vec<_> = [
            (ResourceUri::Status,"Home status"),(ResourceUri::Directory,"Devices"),
            (ResourceUri::HomeApprovals,"Pending approvals"),(ResourceUri::HomeRoutines,"Routines"),
            (ResourceUri::Scenes,"Scenes"),(ResourceUri::Access,"Assistant access"),
            (ResourceUri::FlowSpec,"Routine schema and examples"),
            (ResourceUri::Paths,"Technical paths"),
            (ResourceUri::Schemas, "Message types"), (ResourceUri::Grants, "Access rules")
        ].into_iter().filter(|(uri, _)| self.resource_enabled(uri))
            .map(|(uri, name)| json!({"uri":uri.as_uri(),"name":name,"mimeType":"application/json"})).collect();
        JsonRpcResponse::ok(id, json!({"resources":resources}))
    }

    pub(super) async fn handle_resources_read(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let parsed = match parse_resource_uri_params("resources/read", &params) {
            Ok(uri) if !self.resource_enabled(&uri) => {
                return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "This resource is unavailable.", None);
            }
            Ok(uri) => uri,
            Err(message) => {
                return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, message, None);
            }
        };
        let uri_str = parsed.as_uri();

        let body = match parsed {
            ResourceUri::FlowSpec => JsonRpcResponse::ok(id.clone(),tool_ok(&wrath_adapter_flow::FlowSpec::authoring_guide())),
            ResourceUri::Status => self.exec_hub_status(id.clone()).await,
            ResourceUri::Directory | ResourceUri::Devices => self.exec_list_devices(id.clone(),json!({})).await,
            ResourceUri::HomeApprovals | ResourceUri::Approvals => self.exec_list_approvals(id.clone()).await,
            ResourceUri::HomeRoutines | ResourceUri::Routines => self.exec_list_routines(id.clone(),json!({})).await,
            ResourceUri::Scenes => self.exec_list_scenes(id.clone(),json!({"include_members":true}),None).await,
            ResourceUri::Room(name) => {
                let (inventory, rooms) = match tokio::try_join!(self.index.read(), self.client.list_rooms()) {
                    Ok(data) => data,
                    Err(err) => return resource_error(id, &self.client_err(&err)),
                };
                let Found::One(room) = find::find_room(&rooms.rooms,&name) else {
                    return JsonRpcResponse::err(id,ERR_INVALID_PARAMS,"Choose one room from home_status.",None);
                };
                let filter = DeviceFilter {room:Some(room.name.clone()),..Default::default()};
                let Ok(page) = inventory.page(&filter) else {
                    return JsonRpcResponse::err(id,ERR_INTERNAL,"The room is too large to display.",None);
                };
                JsonRpcResponse::ok(id.clone(),tool_ok(&json!({"room":inventory.room(room),"devices":page})))
            }
            ResourceUri::Routine(wanted) => JsonRpcResponse::ok(id.clone(),self.get_routine(&wanted).await),
            ResourceUri::Device(_) | ResourceUri::DeviceId(_) => {
                let inventory = match self.index.read().await {
                    Ok(data) => data,
                    Err(err) => return resource_error(id, &self.client_err(&err)),
                };
                let device = inventory.devices.iter().find(|d| match &parsed {
                    ResourceUri::Device(path) => d.path == *path,
                    ResourceUri::DeviceId(id) => d.id == *id,
                    _ => false,
                });
                let Some(d) = device else {
                    return JsonRpcResponse::err(id,ERR_INVALID_PARAMS,"Choose a device from list_devices.",None);
                };
                JsonRpcResponse::ok(id.clone(),tool_ok(&inventory.detail(d)))
            }
            ResourceUri::Access => {
                let (access, inventory) = match tokio::try_join!(self.client.list_grants(), self.index.read()) {
                    Ok(data) => data,
                    Err(err) => return resource_error(id, &self.client_err(&err)),
                };
                let mut gates = std::collections::BTreeSet::new();
                let mut budget = None;
                for d in &inventory.devices {
                    for command in inventory.commands(d) {
                        let plan = &command.plan;
                        if let Some(left) = plan.rate_remaining {
                            budget = Some(budget.map_or(left, |n:u32|n.min(left)));
                        }
                        let gate = match plan.gate {
                            wrath_core::safety::ActionGate::Allow => "allow",
                            wrath_core::safety::ActionGate::Ask {..} => "ask",
                            wrath_core::safety::ActionGate::Refuse {..} => "refuse",
                        };
                        gates.insert((plan.hazard,gate));
                    }
                }
                let matrix:Vec<_> = gates.into_iter().map(|(hazard,gate)|json!({"hazard":hazard,"gate":gate})).collect();
                JsonRpcResponse::ok(id.clone(),tool_ok(&json!({"role":access.role,"kind":access.kind,
                    "subscriber_class":access.subscriber_class,"critical_rule":access.critical_rule,
                    "grants":access.grants,"visible_gates":matrix,"rate_remaining":budget})))
            }
            other => {
                let result = match other {
                    ResourceUri::Rooms => self.client.list_rooms().await.map(|x|tool_ok(&x)),
                    ResourceUri::Integrations => self.client.list_integrations().await.map(|mut x|{
                        for integration in &mut x.integrations { integration.message = None; }
                        tool_ok(&x)
                    }),
                    ResourceUri::Paths => self.client.list_paths().await.map(|x|tool_ok(&x)),
                    ResourceUri::Schemas => self.client.list_schemas().await.map(|x|tool_ok(&x)),
                    ResourceUri::Grants => self.client.list_grants().await.map(|x|tool_ok(&x)),
                    _ => unreachable!(),
                };
                JsonRpcResponse::ok(id.clone(),result.unwrap_or_else(|err|self.client_err(&err)))
            }
        };
        let Some(result) = body.result else { return body };
        if result["isError"] == true {
            return resource_error(id, &result);
        }
        JsonRpcResponse::ok(id,json!({"contents":[{"uri":uri_str,"mimeType":"application/json",
            "text":result["content"][0]["text"]}]}))
    }
}

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}
