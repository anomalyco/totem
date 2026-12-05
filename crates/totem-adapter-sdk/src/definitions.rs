//! Registering the message definitions an adapter speaks, and not running without them.
//!
//! An adapter whose definition is refused cannot emit or accept those messages: it would run
//! half working, with nothing said. [`register_definitions`] registers each definition and,
//! when one is refused, stops the adapter with a reason that names it, unless the very same
//! definition is already in place (a host that registered it first, or a definition the
//! adapter may not register itself but finds already there).

use totem_core::{AdapterContext, CoreError, GrantTarget, PathGlob, Schema, SchemaPattern};

/// How long the token used to look a definition up lives, in seconds.
const LOOKUP_TOKEN_SECS: u64 = 30;

/// Registers every definition in `schemas`, stopping at the first one refused.
///
/// # Errors
///
/// [`CoreError::Adapter`] with a reason a person can read, naming the definition, when one is
/// defined differently already ([`clash`]) or refused and not already in place ([`refused`]).
pub fn register_definitions(
    ctx: &AdapterContext,
    schemas: impl IntoIterator<Item = Schema>,
) -> Result<(), CoreError> {
    for schema in schemas {
        register_definition(ctx, schema)?;
    }
    Ok(())
}

/// Registers one definition; see [`register_definitions`].
///
/// # Errors
///
/// As [`register_definitions`].
pub fn register_definition(ctx: &AdapterContext, schema: Schema) -> Result<(), CoreError> {
    match ctx.register_schema(schema.clone()) {
        Ok(()) => Ok(()),
        Err(CoreError::SchemaConflict(_)) => Err(clash(&schema.name.to_string())),
        Err(err) => {
            if already_in_place(ctx, &schema) {
                return Ok(());
            }
            tracing::debug!(definition = %schema.name, error = %err, "a message definition was refused");
            Err(refused(&schema.name.to_string()))
        }
    }
}

/// The reason for a definition that another part of the hub defines differently.
#[must_use]
pub fn clash(name: &str) -> CoreError {
    CoreError::Adapter(format!(
        "It cannot start: another part of the hub already defines {name} messages differently. Update the hub so both come from the same version"
    ))
}

/// The reason for a definition the hub would not take.
#[must_use]
pub fn refused(name: &str) -> CoreError {
    CoreError::Adapter(format!(
        "It cannot start: the hub did not let it define {name} messages, and they are not defined yet"
    ))
}

/// Whether exactly `schema` is already registered, as far as this adapter may see.
fn already_in_place(ctx: &AdapterContext, schema: &Schema) -> bool {
    let Ok(token) = ctx.mint_stream_token(
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Exact(schema.name.clone()),
        LOOKUP_TOKEN_SECS,
    ) else {
        return false;
    };
    let Ok(session) = ctx.open_session(&token) else {
        return false;
    };
    session
        .list_schemas()
        .is_ok_and(|schemas| schemas.iter().any(|existing| existing == schema))
}
