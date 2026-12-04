//! Pure reading of the Flow Adapter's confirmed Scene changes.
//!
//! The routine engine keeps Scenes in memory. Every confirmed change it answers with
//! (`scene.capture.response@1` and `scene.rename.response@1` carry the Scene as stored,
//! `scene.remove.response@1` names the removed id) is turned here into the one change this
//! store has to make, so Scenes survive a hub restart exactly as the engine last held them.
//! Nothing that was refused, or that does not validate, is ever kept.

use serde_json::Value;
use totem_adapter_flow::{
    SceneCaptureResponse, SceneRemoveResponse, SceneRenameResponse, SceneSpec,
    SCENE_CAPTURE_RESPONSE_SCHEMA, SCENE_REMOVE_RESPONSE_SCHEMA, SCENE_RENAME_RESPONSE_SCHEMA,
};

/// The change one confirmed Scene response asks the store to make.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum SceneChange {
    /// Keep this Scene, replacing any stored Scene with the same id.
    Keep(Box<SceneSpec>),
    /// Forget the Scene with this id.
    Forget(String),
}

/// Schema names of the Scene responses this store follows.
pub(crate) const SCENE_RESPONSE_SCHEMAS: [&str; 3] = [
    SCENE_CAPTURE_RESPONSE_SCHEMA,
    SCENE_RENAME_RESPONSE_SCHEMA,
    SCENE_REMOVE_RESPONSE_SCHEMA,
];

/// Reads a Scene response payload. `None` when it is not a Scene response, was refused,
/// changed nothing, or carries a Scene that does not match its id or does not validate.
pub(crate) fn confirmed_scene_change(schema: &str, payload: &Value) -> Option<SceneChange> {
    match schema {
        SCENE_CAPTURE_RESPONSE_SCHEMA => {
            let response: SceneCaptureResponse = serde_json::from_value(payload.clone()).ok()?;
            kept(response.ok, &response.id, response.scene)
        }
        SCENE_RENAME_RESPONSE_SCHEMA => {
            let response: SceneRenameResponse = serde_json::from_value(payload.clone()).ok()?;
            kept(response.ok && response.renamed, &response.id, response.scene)
        }
        SCENE_REMOVE_RESPONSE_SCHEMA => {
            let response: SceneRemoveResponse = serde_json::from_value(payload.clone()).ok()?;
            (response.ok && response.removed && !response.id.is_empty())
                .then_some(SceneChange::Forget(response.id))
        }
        _ => None,
    }
}

fn kept(confirmed: bool, id: &str, scene: Option<SceneSpec>) -> Option<SceneChange> {
    let scene = scene.filter(|scene| confirmed && scene.id == id && scene.validate().is_ok())?;
    Some(SceneChange::Keep(Box::new(scene)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scene(id: &str, name: &str) -> Value {
        json!({
            "id": id,
            "name": name,
            "entries": [{
                "target_path": "/home/porch/light",
                "schema": "switch@1",
                "payload": { "on": true }
            }]
        })
    }

    #[test]
    fn a_confirmed_capture_keeps_the_scene_as_stored() {
        let change = confirmed_scene_change(
            SCENE_CAPTURE_RESPONSE_SCHEMA,
            &json!({ "ok": true, "id": "porch", "entries": 1, "scenes": 1, "scene": scene("porch", "Porch on") }),
        );
        let Some(SceneChange::Keep(kept)) = change else {
            panic!("expected the scene to be kept: {change:?}");
        };
        assert_eq!(kept.id, "porch");
        assert_eq!(kept.name, "Porch on");
        assert_eq!(kept.entries.len(), 1);
    }

    #[test]
    fn a_confirmed_rename_keeps_the_new_name() {
        let change = confirmed_scene_change(
            SCENE_RENAME_RESPONSE_SCHEMA,
            &json!({ "ok": true, "id": "porch", "renamed": true, "name": "Porch glow", "scene": scene("porch", "Porch glow") }),
        );
        assert!(matches!(change, Some(SceneChange::Keep(kept)) if kept.name == "Porch glow"));
    }

    #[test]
    fn a_confirmed_removal_forgets_the_scene() {
        let change = confirmed_scene_change(
            SCENE_REMOVE_RESPONSE_SCHEMA,
            &json!({ "ok": true, "id": "porch", "removed": true, "scenes": 0 }),
        );
        assert_eq!(change, Some(SceneChange::Forget("porch".to_string())));
    }

    #[test]
    fn refused_empty_mismatched_or_invalid_answers_change_nothing() {
        let cases = [
            (
                SCENE_CAPTURE_RESPONSE_SCHEMA,
                json!({ "ok": false, "id": "porch", "entries": 0, "scenes": 0, "error": "no", "scene": scene("porch", "Porch on") }),
            ),
            (
                SCENE_CAPTURE_RESPONSE_SCHEMA,
                json!({ "ok": true, "id": "porch", "entries": 1, "scenes": 1 }),
            ),
            (
                SCENE_CAPTURE_RESPONSE_SCHEMA,
                json!({ "ok": true, "id": "porch", "entries": 1, "scenes": 1, "scene": scene("other", "Other") }),
            ),
            (
                SCENE_CAPTURE_RESPONSE_SCHEMA,
                json!({ "ok": true, "id": "bad id!", "entries": 1, "scenes": 1, "scene": scene("bad id!", "Bad") }),
            ),
            (
                SCENE_RENAME_RESPONSE_SCHEMA,
                json!({ "ok": true, "id": "porch", "renamed": false, "scene": scene("porch", "Porch on") }),
            ),
            (
                SCENE_REMOVE_RESPONSE_SCHEMA,
                json!({ "ok": true, "id": "porch", "removed": false, "scenes": 1 }),
            ),
            (SCENE_REMOVE_RESPONSE_SCHEMA, json!({ "nonsense": true })),
            ("scene.activate.response@1", json!({ "ok": true, "id": "porch" })),
        ];
        for (schema, payload) in cases {
            assert_eq!(confirmed_scene_change(schema, &payload), None, "{schema}: {payload}");
        }
    }
}
