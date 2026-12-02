//! Tactile neutral materiality for Totem.
//!
//! Built directly on `rune_theme_opencode::kit(dark)` (pure neutral charcoal/alabaster,
//! zero blue/teal tint) with subtle physical skeuomorphism: machined top-edge specular
//! bevels (`border_gradient`), carved recessed control wells (`inset` shadow), layered
//! contact shadows, and warm tungsten-amber glass strictly on illuminated light dimmers.

use std::f32::consts::PI;

use rune::{Color, El, Shadow};
use rune_kit::Kit;

#[inline]
pub(crate) fn rgba(r: u8, g: u8, b: u8, a: f32) -> Color {
    Color::p3a(
        f32::from(r) / 255.0,
        f32::from(g) / 255.0,
        f32::from(b) / 255.0,
        a,
    )
}

/// Returns the pure neutral `rune_theme_opencode` kit (zero color cast).
pub fn kit(dark: bool) -> &'static Kit {
    rune_theme_opencode::kit(dark)
}

/// Clean neutral obsidian/alabaster ground (no colored glow or blue cast).
pub fn obsidian_shell(node: El, dark: bool) -> El {
    let k = kit(dark);
    node.fill(k.c.bg_base)
}

/// Clean neutral deep rail surface.
pub fn glass_rail(node: El, dark: bool) -> El {
    let k = kit(dark);
    node.fill(k.c.bg_deep)
}

/// Tactile neutral card surface: machined top-edge specular hairline bevel (`border_gradient`),
/// whisper-subtle surface sheen, and layered physical contact shadow.
pub fn glass_slab(node: El, dark: bool, radius: f32) -> El {
    let k = kit(dark);
    if dark {
        node.radius(radius)
            .fill(k.c.layer_01)
            .gradient(rgba(255, 255, 255, 0.028), rgba(0, 0, 0, 0.06))
            .border_gradient(1.0, rgba(255, 255, 255, 0.11), rgba(255, 255, 255, 0.03))
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(255, 255, 255, 0.055),
                inset: true,
            })
            .shadow(1.0, 2.0, rgba(0, 0, 0, 0.45))
            .shadow(8.0, 20.0, rgba(0, 0, 0, 0.28))
    } else {
        node.radius(radius)
            .fill(k.c.white)
            .gradient(rgba(255, 255, 255, 0.45), rgba(0, 0, 0, 0.02))
            .border_gradient(1.0, rgba(255, 255, 255, 0.95), rgba(0, 0, 0, 0.10))
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(255, 255, 255, 0.85),
                inset: true,
            })
            .shadow(1.0, 2.0, rgba(0, 0, 0, 0.05))
            .shadow(6.0, 18.0, rgba(0, 0, 0, 0.055))
    }
}

/// Recessed physical control well (slider tracks, segmented shells, thermostat steppers).
pub fn glass_well(node: El, dark: bool, radius: f32) -> El {
    let k = kit(dark);
    if dark {
        node.radius(radius)
            .fill(rgba(10, 10, 11, 0.92))
            .border_gradient(1.0, rgba(0, 0, 0, 0.55), rgba(255, 255, 255, 0.09))
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.5,
                blur: 4.0,
                spread: 0.0,
                color: rgba(0, 0, 0, 0.58),
                inset: true,
            })
    } else {
        node.radius(radius)
            .fill(k.c.layer_03)
            .border_gradient(1.0, rgba(0, 0, 0, 0.12), rgba(255, 255, 255, 0.85))
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 3.0,
                spread: 0.0,
                color: rgba(0, 0, 0, 0.08),
                inset: true,
            })
    }
}

/// Warm tungsten-amber tactile glass fill for illuminated light dimmers.
pub fn aqua_light_fill(node: El, dark: bool, radius: f32) -> El {
    let base = rune_theme_opencode::scale("amber", dark, 8);
    if dark {
        node.radius(radius)
            .fill(base)
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(255, 232, 184, 0.32)),
                    (0.35, rgba(240, 168, 56, 0.08)),
                    (1.0, rgba(96, 52, 8, 0.30)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(255, 240, 204, 0.34),
                inset: true,
            })
    } else {
        node.radius(radius)
            .fill(base)
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(255, 246, 224, 0.38)),
                    (0.45, rgba(240, 174, 62, 0.0)),
                    (1.0, rgba(132, 74, 12, 0.22)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(255, 252, 240, 0.50),
                inset: true,
            })
    }
}

/// Brushed neutral steel-graphite tactile fill for covers, garage doors, and blinds.
pub fn sapphire_cover_fill(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .fill(rgba(96, 98, 104, 0.85))
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(255, 255, 255, 0.22)),
                    (0.45, rgba(160, 162, 168, 0.05)),
                    (1.0, rgba(28, 30, 34, 0.35)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(255, 255, 255, 0.24),
                inset: true,
            })
    } else {
        node.radius(radius)
            .fill(rgba(116, 120, 128, 0.82))
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(255, 255, 255, 0.28)),
                    (1.0, rgba(40, 42, 48, 0.22)),
                ],
            )
    }
}

/// Subtle warm bevel rim on an illuminated dimmer track.
pub fn active_aqua_rim(node: El, dark: bool) -> El {
    let rim = rune_theme_opencode::scale("amber", dark, 7);
    node.border_gradient(1.0, rgba(255, 224, 168, 0.32), rim.alpha(0.55))
}

/// Subtle neutral bevel rim on an open cover/blind track.
pub fn active_sapphire_rim(node: El, dark: bool) -> El {
    if dark {
        node.border_gradient(1.0, rgba(255, 255, 255, 0.22), rgba(255, 255, 255, 0.08))
    } else {
        node.border_gradient(1.0, rgba(0, 0, 0, 0.20), rgba(0, 0, 0, 0.12))
    }
}

/// Tactile primary pill button: crisp neutral monochrome with beveled top edge.
pub fn crystal_pill_primary(node: El, dark: bool, radius: f32) -> El {
    let k = kit(dark);
    if dark {
        node.radius(radius)
            .fill(k.c.bg_inverse)
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(255, 255, 255, 0.22)),
                    (1.0, rgba(0, 0, 0, 0.10)),
                ],
            )
            .border_gradient(1.0, rgba(255, 255, 255, 0.70), rgba(200, 200, 200, 0.35))
            .shadow(1.0, 4.0, rgba(0, 0, 0, 0.38))
    } else {
        node.radius(radius)
            .fill(k.c.bg_inverse)
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(255, 255, 255, 0.16)),
                    (1.0, rgba(0, 0, 0, 0.16)),
                ],
            )
            .border_gradient(1.0, rgba(255, 255, 255, 0.25), rgba(0, 0, 0, 0.45))
            .shadow(1.0, 4.0, rgba(0, 0, 0, 0.16))
    }
}

/// Tactile secondary neutral pill button with beveled top rim and contact shadow.
pub fn glass_pill_secondary(node: El, dark: bool, radius: f32) -> El {
    let k = kit(dark);
    if dark {
        node.radius(radius)
            .fill(k.c.layer_02)
            .gradient(rgba(255, 255, 255, 0.045), rgba(0, 0, 0, 0.10))
            .border_gradient(1.0, rgba(255, 255, 255, 0.14), rgba(255, 255, 255, 0.04))
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(255, 255, 255, 0.06),
                inset: true,
            })
            .shadow(1.0, 3.0, rgba(0, 0, 0, 0.36))
    } else {
        node.radius(radius)
            .fill(k.c.white)
            .gradient(rgba(255, 255, 255, 0.55), rgba(0, 0, 0, 0.03))
            .border_gradient(1.0, rgba(255, 255, 255, 0.98), rgba(0, 0, 0, 0.14))
            .shadow(1.0, 3.0, rgba(0, 0, 0, 0.07))
    }
}

/// Tactile active nav pill / segmented tab: neutral raised graphite/porcelain bevel.
pub fn glass_active_lens(node: El, dark: bool, radius: f32) -> El {
    let k = kit(dark);
    if dark {
        node.radius(radius)
            .fill(k.c.layer_03)
            .gradient(rgba(255, 255, 255, 0.05), rgba(0, 0, 0, 0.08))
            .border_gradient(1.0, rgba(255, 255, 255, 0.14), rgba(255, 255, 255, 0.04))
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(255, 255, 255, 0.07),
                inset: true,
            })
            .shadow(1.0, 3.0, rgba(0, 0, 0, 0.30))
    } else {
        node.radius(radius)
            .fill(k.c.white)
            .gradient(rgba(255, 255, 255, 0.75), rgba(0, 0, 0, 0.02))
            .border_gradient(1.0, rgba(255, 255, 255, 0.98), rgba(0, 0, 0, 0.12))
            .shadow(1.0, 3.0, rgba(0, 0, 0, 0.07))
    }
}

/// Neutral hairline separator between rows or panes.
pub fn glass_hairline(dark: bool) -> Color {
    kit(dark).c.border_muted
}

/// Calm neutral/brand accent text color (no cyan/blue cast).
pub fn aqua_text(dark: bool) -> Color {
    kit(dark).c.text_base
}
