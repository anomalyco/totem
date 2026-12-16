//! The HTTP contract. Each operation supplies the router, client and OpenAPI
//! generator with the same method and path, including parameter names.

use crate::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteDef {
    pub method: Method,
    pub path: &'static str,
    /// Stable OpenAPI operation id.
    pub name: &'static str,
    pub client_exposed: bool,
}

// utoipa requires the verb as a keyword and the path as a literal.
macro_rules! method {
    (get) => { Method::Get };
    (post) => { Method::Post };
    (put) => { Method::Put };
    (patch) => { Method::Patch };
    (delete) => { Method::Delete };
}

macro_rules! routes {
    ($( $key:ident $verb:ident $path:literal => $name:ident { $($docs:tt)* } )*
     ; $($spec:tt)*) => {
        $(
            pub const $key: RouteDef = RouteDef {
                method: method!($verb),
                path: $path,
                name: stringify!($name),
                client_exposed: true,
            };

            #[allow(dead_code)]
            #[utoipa::path($verb, path = $path, $($docs)*)]
            fn $name() {}
        )*

        pub const ALL_ROUTES: &[RouteDef] = &[$($key),*];

        /// Complete OpenAPI 3.1 specification for the public API.
        #[derive(OpenApi)]
        #[openapi(paths($($name),*), $($spec)*)]
        pub struct ApiDoc;
    };
}

routes! {
    GET_HUB get "/v1/hub" => get_hub {
        tag = "system",
        responses(
            (status = 200, description = "Identifies the hub. Needs no access token.", body = HubInfoResponse),
            (status = 401, description = "No token is needed, but a token that is sent is checked: a wrong, expired or revoked one is refused", body = ApiErrorEnvelope)
        )
    }

    GET_HEALTH get "/v1/health" => get_health {
        tag = "system",
        responses(
            (status = 200, description = "Hub health: `degraded` when an integration has failed or is retrying. Needs no access token.", body = HealthResponse),
            (status = 401, description = "No token is needed, but a token that is sent is checked: a wrong, expired or revoked one is refused", body = ApiErrorEnvelope)
        )
    }

    LIST_INTEGRATIONS get "/v1/integrations" => list_integrations {
        tag = "home",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Status of every configured integration (empty when none have reported)", body = IntegrationsResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope)
        )
    }

    LIST_DEVICES get "/v1/devices" => list_devices {
        params(("policy" = Option<bool>, Query, description = "Include effective command gates and revisions")),
        tag = "home",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Devices visible to the caller, with their current state in words and values", body = DevicesResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope)
        )
    }

    CAMERA_SNAPSHOT get "/v1/devices/{id}/snapshot" => camera_snapshot {
        tag = "home",
        params(("id" = Uuid, Path, description = "Camera device id")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Current JPEG still, at most 4 MiB", body = inline(String),
                content_type = "image/jpeg", headers(("Cache-Control" = String, description = "no-store"))),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 404, description = "Camera or still unavailable to this caller", body = ApiErrorEnvelope)
        )
    }

    DEVICE_STATISTICS post "/v1/statistics" => device_statistics {
        tag = "home",
        security(("bearer_capability" = [])),
        request_body = DeviceStatisticsRequest,
        responses(
            (status = 200, description = "Numeric rollups from readable device metrics", body = DeviceStatisticsResponse),
            (status = 400, description = "Invalid device selector, metric or time window", body = ApiErrorEnvelope),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 404, description = "Device unavailable to this caller", body = ApiErrorEnvelope),
            (status = 503, description = "Recording disabled or unavailable", body = ApiErrorEnvelope)
        )
    }

    LIST_ROOMS get "/v1/rooms" => list_rooms {
        tag = "home",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Every room, empty ones included: the rooms people made in the order they were made, then the rooms devices suggest, by name", body = RoomsResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope)
        )
    }

    LIST_APPROVALS get "/v1/approvals" => list_approvals {
        tag = "grants",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Changes still waiting for approval that the caller asked for or may approve", body = ApprovalsResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope)
        )
    }

    GET_OPENAPI get "/v1/openapi.json" => get_openapi {
        tag = "system",
        responses(
            (status = 200, description = "OpenAPI 3.1 specification JSON. Needs no access token.", body = serde_json::Value),
            (status = 401, description = "No token is needed, but a token that is sent is checked: a wrong, expired or revoked one is refused", body = ApiErrorEnvelope)
        )
    }

    STREAM_EVENTS get "/v1/events" => stream_events {
        tag = "events",
        params(EventStreamQuery),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Server-Sent Events stream: `event: wrath` frames are EventFrame, `event: control` frames are StreamControl", content_type = "text/event-stream", body = EventFrame),
            (status = 400, description = "Invalid path_glob, schema, or delivery query parameter", body = ApiErrorEnvelope),
            (status = 401, description = "Missing, expired, or revoked capability token", body = ApiErrorEnvelope),
            (status = 403, description = "Requested filter exceeds capability token scope", body = ApiErrorEnvelope)
        )
    }

    EMIT_EVENT post "/v1/events" => emit_event {
        tag = "events",
        request_body = EmitEventRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 202, description = "Event accepted and routed by EventBus", body = EmitEventResponse),
            (status = 400, description = "Invalid path, unregistered schema, or causality loop", body = ApiErrorEnvelope),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope),
            (status = 403, description = "Denied by GrantTable or capability token scope; `not_owner` when the device belongs to an integration, which alone reports its facts", body = ApiErrorEnvelope),
            (status = 429, description = "Grant rate limit exceeded", body = ApiErrorEnvelope),
            (status = 503, description = "Reliable subscriber queue is full (backpressure)", body = ApiErrorEnvelope)
        )
    }

    SUBMIT_REQUEST post "/v1/requests" => submit_request {
        tag = "requests",
        params(
            ("Idempotency-Key" = Option<String>, Header, description = "Reuse the same key for retries of the same request, for five minutes on this hub boot"),
            ("X-Wrath-Expected-Device" = Option<Uuid>, Header, description = "Refuse if the path now resolves to another device")
        ),
        request_body = SubmitRequestBody,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Correlated Response, or a synthetic Rejection event when the device did not answer in time, nothing handles it, or the hub stopped a loop or too many changes", body = RequestResponse),
            (status = 400, description = "Invalid request body, unknown path, or unregistered schema", body = ApiErrorEnvelope),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope),
            (status = 403, description = "`not_allowed`: this access may not make that change, or no one approved it; also a reserved schema", body = ApiErrorEnvelope),
            (status = 409, description = "Device replaced, request still in flight, or key used for another change", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_payload`: the device does not take that payload", body = ApiErrorEnvelope),
            (status = 429, description = "Pending request or ask limit exceeded", body = ApiErrorEnvelope)
        )
    }

    PREVIEW_REQUEST post "/v1/requests/preview" => preview_request {
        tag = "requests",
        request_body = SubmitRequestBody, security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Current effective gate, limits and state revision without dispatch", body = safety::ActuationPlan),
            (status = 401, description = "A valid access token is required", body = ApiErrorEnvelope),
            (status = 403, description = "The target is outside this access", body = ApiErrorEnvelope)
        )
    }

    REQUEST_APPROVAL post "/v1/approvals" => request_approval {
        tag = "requests",
        request_body = RequestApproval, security(("bearer_capability" = [])),
        responses(
            (status = 202, description = "Change waiting for an administrator", body = ApprovalTicket),
            (status = 401, description = "A valid access token is required", body = ApiErrorEnvelope),
            (status = 403, description = "This change cannot be queued", body = ApiErrorEnvelope),
            (status = 409, description = "The device was replaced", body = ApiErrorEnvelope),
            (status = 429, description = "Too many pending requests", body = ApiErrorEnvelope),
            (status = 503, description = "Approval queue unavailable", body = ApiErrorEnvelope)
        )
    }

    UNDO_ACTION post "/v1/requests/undo" => undo_action {
        tag = "requests",
        request_body = UndoAction, security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Device outcomes", body = UndoReport),
            (status = 401, description = "A valid access token is required", body = ApiErrorEnvelope),
            (status = 404, description = "No live receipt for this caller", body = ApiErrorEnvelope)
        )
    }

    SET_PROTECTED_LOAD put "/v1/devices/{id}/protected-load" => set_protected_load {
        tag = "home",
        params(("id" = Uuid, Path, description = "The device UUID")),
        request_body = SetProtectedLoad, security(("bearer_capability" = [])),
        responses(
            (status = 204, description = "The owner's assignment was saved"),
            (status = 401, description = "A valid access token is required", body = ApiErrorEnvelope),
            (status = 403, description = "Only an owner may assign protection", body = ApiErrorEnvelope),
            (status = 404, description = "Unknown device", body = ApiErrorEnvelope)
        )
    }

    LIST_PATHS get "/v1/paths" => list_paths {
        tag = "discovery",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Thing paths visible to the authenticated principal", body = PathsResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope)
        )
    }

    LIST_SCHEMAS get "/v1/schemas" => list_schemas {
        tag = "discovery",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Schemas visible to the authenticated principal", body = SchemasResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope)
        )
    }

    LIST_GRANTS get "/v1/grants" => list_grants {
        tag = "grants",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Authenticated principal's active grants and epoch", body = GrantsResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope)
        )
    }

    SUBMIT_APPROVAL post "/v1/approvals/{id}" => submit_approval {
        tag = "grants",
        params(
            ("id" = Uuid, Path, description = "Pending Ask approval_id from grant.ask@1")
        ),
        request_body = ApprovalDecisionRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Approval decision recorded and applied", body = ApprovalDecisionResponse),
            (status = 400, description = "Mismatched correlation_id, payload_hash, or expired approval", body = ApiErrorEnvelope),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorEnvelope),
            (status = 403, description = "Principal not permitted to approve Ask requests", body = ApiErrorEnvelope),
            (status = 404, description = "Pending approval_id not found", body = ApiErrorEnvelope)
        )
    }

    CREATE_ROOM post "/v1/rooms" => create_room {
        tag = "home",
        request_body = CreateRoomRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 201, description = "The room, with no devices yet", body = RoomResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`not_allowed`: guests and agents cannot change rooms", body = ApiErrorEnvelope),
            (status = 409, description = "`room_exists`: a room has this name, letter case aside", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` with `field: name`: empty, longer than 40 characters, or holding control characters", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`: this hub keeps no rooms", body = ApiErrorEnvelope)
        )
    }

    RENAME_ROOM patch "/v1/rooms/{id}" => rename_room {
        tag = "home",
        params(("id" = String, Path, description = "Room id")),
        request_body = RenameRoomRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "The room with its new name and the same id", body = RoomResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`not_allowed`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_room`", body = ApiErrorEnvelope),
            (status = 409, description = "`room_exists`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` with `field: name`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    DELETE_ROOM delete "/v1/rooms/{id}" => delete_room {
        tag = "home",
        params(("id" = String, Path, description = "Room id")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Deleted; its devices are in no room", body = RemovedRoomResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`not_allowed`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_room`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    SET_DEVICE_ROOM put "/v1/devices/{id}/room" => set_device_room {
        tag = "home",
        params(("id" = uuid::Uuid, Path, description = "Device id")),
        request_body = DeviceRoomRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "The device in its new room, or in no room", body = DeviceResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`not_allowed`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_device` or `unknown_room`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` with `field: room` when it is missing", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    RENAME_DEVICE patch "/v1/devices/{id}" => rename_device {
        tag = "home",
        params(("id" = uuid::Uuid, Path, description = "Device id")),
        request_body = DeviceNameRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "The device with its new name, or its own name again", body = DeviceResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`not_allowed`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_device`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` with `field: name`: missing, empty, longer than 40 characters, or holding control characters", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    CATALOG get "/v1/integrations/catalog" => catalog {
        tag = "integrations",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Every integration the app can show, with what adding it takes", body = CatalogResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`: only the hub's own access token may manage integrations", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`: this hub cannot manage integrations", body = ApiErrorEnvelope)
        )
    }

    FOUND get "/v1/integrations/found" => found {
        tag = "integrations",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Supported devices seen on the home network", body = FoundResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    SETTINGS get "/v1/integrations/{id}/settings" => settings {
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id, for example `mqtt`")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Current values, without secrets", body = IntegrationSettings),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`: not known, or not added", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    ADD post "/v1/integrations/{id}" => add {
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id, for example `weather`")),
        request_body = AddIntegrationRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 201, description = "Added and started; the status is taken after the first attempt, or after 10 seconds at most", body = IntegrationChangeResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`", body = ApiErrorEnvelope),
            (status = 409, description = "`already_added`, `managed_by_config_file`, `watch_only`, `vault_off`, `needs_cloud_sign_in` or `pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `host_not_local`, with `field`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    CHANGE patch "/v1/integrations/{id}" => change {
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id")),
        request_body = ChangeIntegrationRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Changed, or turned off or on, and restarted", body = IntegrationChangeResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`", body = ApiErrorEnvelope),
            (status = 409, description = "`managed_by_config_file`, `watch_only`, `vault_off` or `pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `host_not_local`, with `field`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    REMOVE delete "/v1/integrations/{id}" => remove {
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Stopped, and its settings and saved secrets deleted", body = RemovedIntegrationResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`", body = ApiErrorEnvelope),
            (status = 409, description = "`managed_by_config_file`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    START_PAIRING post "/v1/integrations/{id}/pairing" => start_pairing {
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id, for example `hue`")),
        request_body = AddIntegrationRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 201, description = "Pairing started; poll it every second", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`", body = ApiErrorEnvelope),
            (status = 409, description = "`already_added`, `managed_by_config_file`, `watch_only`, `vault_off`, `needs_cloud_sign_in` or `pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `host_not_local`, with `field`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    GET_PAIRING get "/v1/integrations/pairing/{pairing_id}" => get_pairing {
        tag = "integrations",
        params(("pairing_id" = String, Path, description = "From the start of the pairing")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Where the pairing is", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`pairing_not_found`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    CONTINUE_PAIRING post "/v1/integrations/pairing/{pairing_id}" => continue_pairing {
        tag = "integrations",
        params(("pairing_id" = String, Path, description = "From the start of the pairing")),
        request_body = ContinuePairingRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 202, description = "Continue accepted; the hub is pairing", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`pairing_not_found`", body = ApiErrorEnvelope),
            (status = 409, description = "`pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `button_not_pressed`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    CANCEL_PAIRING delete "/v1/integrations/pairing/{pairing_id}" => cancel_pairing {
        tag = "integrations",
        params(("pairing_id" = String, Path, description = "From the start of the pairing")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Cancelled", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`pairing_not_found`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    HOMEKIT_PAIRING get "/v1/integrations/homekit/pairing" => homekit_pairing {
        tag = "integrations",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "The Apple Home pairing code and the data for its QR code", body = HomekitPairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`: Apple Home is not added", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    START_HOMEKIT_PAIRING post "/v1/integrations/homekit/pairing" => start_homekit_pairing {
        tag = "integrations",
        request_body = AddIntegrationRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 201, description = "The hub's Apple Home bridge added and ready to pair, so the Home app can add this hub (it takes the bridge's settings, `port` and `listen_address`, not an accessory's); poll it every second. The same call as `POST /v1/integrations/{id}/pairing` with `homekit` as the id. To control an Apple Home accessory from the hub, add `homekit_controller` instead", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 409, description = "`already_added`, `managed_by_config_file`, `watch_only`, `vault_off` or `pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `host_not_local`, with `field`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    }

    GET_ERROR_LOGS get "/v1/admin/error-logs" => get_error_logs {
        tag = "admin",
        params(ErrorLogsQuery),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Recent redacted local error log entries and plain-text export", body = ErrorLogsResponse),
            (status = 400, description = "`invalid_query`: limit is not a valid whole number", body = ApiErrorEnvelope),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`: only the hub owner or an admin may read local error logs", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`: this hub does not expose local error logs", body = ApiErrorEnvelope)
        )
    }

    CLEAR_ERROR_LOGS delete "/v1/admin/error-logs" => clear_error_logs {
        tag = "admin",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Local error log files cleared on disk", body = ErrorLogsClearResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`: only the hub owner or an admin may clear local error logs", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`: this hub does not expose local error logs", body = ApiErrorEnvelope),
            (status = 503, description = "`not_kept`: the hub could not write to its data folder", body = ApiErrorEnvelope)
        )
    }

    PUT_ERROR_LOG_SETTINGS put "/v1/admin/error-logs/settings" => put_error_log_settings {
        tag = "admin",
        request_body = ErrorLogSettingsRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Updated local error log collection setting", body = ErrorLogSettingsResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`: only the hub owner or an admin may change local error log settings", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`: this hub does not expose local error logs", body = ApiErrorEnvelope),
            (status = 503, description = "`not_kept`: the hub could not write to its data folder", body = ApiErrorEnvelope)
        )
    }
    ;
    info(
        title = "Wrath API",
        description = "Schema-first public client-server HTTP + SSE API for Wrath. Generated directly from wrath-core primitives."
    ),
    modifiers(&BearerSecurityAddon),
    components(schemas(
        // Protocol envelopes
        HubInfoResponse,
        HealthResponse,
        IntegrationCounts,
        IntegrationState,
        IntegrationStatus,
        IntegrationsResponse,
        PendingApproval,
        ApprovalsResponse,
        DeviceKind,
        Device,
        DevicesResponse,
        DeviceStatisticsRequest,
        DeviceStatisticsResponse,
        StatisticsBucket,
        MetricSeries,
        MetricBucket,
        Room,
        RoomsResponse,
        RoomSource,
        CreateRoomRequest,
        RenameRoomRequest,
        RoomResponse,
        RemovedRoomResponse,
        DeviceRoomRequest,
        SetProtectedLoad,
        DevicePolicy,
        CommandPolicy,
        safety::ActuationPlan,
        safety::ActionGate,
        safety::PolicyRefusal,
        safety::ValueClamp,
        safety::HumanOverrideLease,
        safety::HazardClass,
        safety::StateRevision,
        wrath_core::CriticalRule,
        DeviceNameRequest,
        DeviceResponse,
        EventFrame,
        StreamControl,
        EventStreamQuery,
        EmitEventRequest,
        EmitEventResponse,
        SubmitRequestBody,
        RequestApproval,
        ApprovalTicket,
        UndoAction,
        UndoReport,
        safety::ChangeReceipt,
        safety::UndoHandle,
        RequestResponse,
        PathsResponse,
        SchemasResponse,
        GrantsResponse,
        ApprovalDecisionRequest,
        ApprovalDecisionResponse,
        ApiErrorEnvelope,
        ApiErrorDetail,
        // Adding, changing and removing integrations from the app
        IntegrationConnection,
        AddMethod,
        CatalogState,
        FieldKind,
        SelectOption,
        FormField,
        CatalogStep,
        CatalogEntry,
        CatalogResponse,
        FoundItem,
        FoundResponse,
        AddIntegrationRequest,
        SettingsSource,
        IntegrationChangeResponse,
        ChangeIntegrationRequest,
        SecretState,
        IntegrationSettings,
        PairingState,
        PairingStep,
        PairingProblem,
        PairingIntegration,
        PairingResponse,
        ContinuePairingRequest,
        HomekitPairingResponse,
        RemovedIntegrationResponse,
        // Local-only redacted error logs
        ErrorLogEntry,
        ErrorLogsQuery,
        ErrorLogsResponse,
        ErrorLogSettingsRequest,
        ErrorLogSettingsResponse,
        ErrorLogsClearResponse,
        // Core primitives (derived directly from wrath-core, zero duplication)
        ThingId,
        wrath_core::Path,
        PathGlob,
        ThingRecord,
        SchemaName,
        SchemaPattern,
        SafetyClass,
        SubscriberClass,
        Schema,
        EventId,
        CorrelationId,
        BusId,
        Origin,
        Provenance,
        Causality,
        RejectionReason,
        EventKind,
        Event,
        PrincipalId,
        wrath_core::household::PrincipalRole,
        PrincipalKind,
        BusAction,
        EgressRule,
        SecretMode,
        SandboxCapability,
        GrantEffect,
        GrantTarget,
        RateLimit,
        GrantConstraints,
        Grant,
        GrantEpoch,
        GrantAskPayload,
        GrantApprovalPayload,
        StreamCapabilityToken,
        DeliveryClass,
        RouteFilter,
        RouteRole,
        AdapterManifest,
        AdapterStatus,
        AdapterHealth,
    ))
}
