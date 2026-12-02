//! **Obsidian & Glacial Aqua** design system for Totem.
//!
//! Material language: polished volcanic obsidian / smoked onyx stone with a restrained
//! architectural backlight, beveled sapphire-crystal glass slabs (`border_gradient` top
//! specular catch-lights + `backdrop_blur` + layered contact shadows), and Beer–Lambert
//! translucent glacial-aqua crystal strictly where physical light or power is active.
//!
//! Every view consumes tokens and material combinators from this module rather than
//! scattering raw hex literals across UI code.

use std::f32::consts::PI;
use std::sync::OnceLock;

use rune::{Color, El, Shadow};
use rune_kit::{Kit, StateColors};

#[inline]
pub(crate) fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::p3(f32::from(r) / 255.0, f32::from(g) / 255.0, f32::from(b) / 255.0)
}

#[inline]
pub(crate) fn rgba(r: u8, g: u8, b: u8, a: f32) -> Color {
    Color::p3a(
        f32::from(r) / 255.0,
        f32::from(g) / 255.0,
        f32::from(b) / 255.0,
        a,
    )
}

/// Returns the cached Obsidian & Glacial Aqua [`Kit`] for dark or light appearance.
///
/// Builds on `rune_theme_opencode::kit(dark)` for typography, metrics, motion, and glyphs,
/// replacing the palette with calibrated cool-obsidian (`h ≈ 205°`) and glacial-aqua tokens
/// so every `rune-kit` primitive (`Switch`, `Button`, `TextInput`, `Dialog`) inherits the
/// exact same materiality.
pub fn kit(dark: bool) -> &'static Kit {
    static KITS: [[OnceLock<Kit>; 2]; 2] = [const { [const { OnceLock::new() }; 2] }; 2];
    let srgb = rune::theme::blends_srgb();
    KITS[dark as usize][srgb as usize].get_or_init(|| {
        let mut k = rune_theme_opencode::kit(dark).clone();
        if dark {
            apply_obsidian_dark(&mut k);
        } else {
            apply_glacial_light(&mut k);
        }
        k
    })
}

fn apply_obsidian_dark(k: &mut Kit) {
    // Ground & smoked obsidian glass layers (cool volcanic onyx, h ≈ 205°).
    k.c.page = rgb(5, 9, 11);
    k.c.bg_base = rgb(6, 11, 13);
    k.c.bg_deep = rgba(4, 8, 10, 0.88);
    k.c.layer_01 = rgba(12, 21, 24, 0.76);
    k.c.layer_02 = rgba(17, 29, 34, 0.80);
    k.c.layer_03 = rgba(24, 41, 47, 0.86);
    k.c.layer_04 = rgba(32, 54, 62, 0.90);

    // Primary luminous glacial-aqua crystal accent (deep Beer-Lambert sea-glass, never loud neon).
    k.c.bg_accent = rgb(20, 142, 144);
    k.c.bg_inverse = rgb(22, 138, 142);
    k.c.bg_contrast = rgb(16, 128, 130);
    k.c.bg_button_neutral = rgba(20, 34, 39, 0.86);
    k.c.bg_icon_button_contrast = rgba(24, 42, 48, 0.90);

    // Inks (porcelain-ice / brushed titanium / smoked slate — capped L ≤ 0.93 to prevent bloom).
    k.c.text_base = rgb(232, 243, 244);
    k.c.text_muted = rgb(144, 171, 176);
    k.c.text_faint = rgb(92, 118, 124);
    k.c.text_inverse = rgb(238, 253, 252);
    k.c.text_contrast = rgb(236, 250, 250);
    k.c.text_accent = rgb(122, 238, 230);

    k.c.icon_base = rgb(214, 234, 236);
    k.c.icon_muted = rgb(130, 158, 164);
    k.c.icon_faint = rgb(78, 104, 110);
    k.c.icon_inverse = rgb(238, 253, 252);
    k.c.icon_contrast = rgb(236, 250, 250);
    k.c.icon_accent = rgb(112, 234, 226);

    // Translucent sapphire-glass borders (visible band α 0.06..0.22).
    k.c.border_muted = rgba(155, 228, 226, 0.085);
    k.c.border_base = rgba(168, 238, 235, 0.145);
    k.c.border_strong = rgba(182, 246, 242, 0.24);
    k.c.border_focus = rgba(104, 238, 230, 0.72);

    // Interactive glass overlays.
    k.c.hover = rgba(165, 242, 238, 0.065);
    k.c.pressed = rgba(165, 242, 238, 0.115);
    k.c.contrast_hover = rgba(200, 255, 252, 0.14);
    k.c.contrast_pressed = rgba(200, 255, 252, 0.22);
    k.c.scrim = rgba(2, 6, 8, 0.72);

    // Switch / toggle knobs: brushed silver-crystal.
    k.c.knob = rgb(198, 214, 218);
    k.c.knob_on = rgb(240, 254, 253);

    // Semantic state triples (staggered luminance + CVD-safe).
    k.c.success = StateColors {
        bg: rgba(18, 108, 98, 0.24),
        fg: rgb(118, 238, 214),
        border: rgba(92, 222, 200, 0.30),
        icon: rgb(118, 238, 214),
    };
    k.c.warning = StateColors {
        bg: rgba(162, 114, 24, 0.22),
        fg: rgb(248, 198, 104),
        border: rgba(242, 184, 82, 0.30),
        icon: rgb(248, 198, 104),
    };
    k.c.danger = StateColors {
        bg: rgba(156, 38, 44, 0.24),
        fg: rgb(252, 148, 142),
        border: rgba(244, 112, 110, 0.34),
        icon: rgb(252, 148, 142),
    };
    k.c.info = StateColors {
        bg: rgba(20, 120, 134, 0.24),
        fg: rgb(122, 232, 236),
        border: rgba(96, 218, 226, 0.30),
        icon: rgb(122, 232, 236),
    };

    // Legacy / kit-internal surface aliases aligned to obsidian glass.
    k.c.surface_base = k.c.layer_01;
    k.c.surface_weak = k.c.bg_deep;
    k.c.surface_hover = k.c.hover;
    k.c.surface_raised = k.c.layer_02;
    k.c.surface_raised_base = k.c.layer_02;
    k.c.surface_raised_hover = k.c.layer_03;
    k.c.surface_float = rgba(13, 24, 28, 0.92);
    k.c.border_weak = k.c.border_muted;
    k.c.border_hover = k.c.border_strong;
    k.c.border_active = k.c.border_focus;
    k.c.text_strong = k.c.text_base;
    k.c.text_weak = k.c.text_muted;
    k.c.std_border = k.c.border_base;
    k.c.std_icon = k.c.icon_base;
}

fn apply_glacial_light(k: &mut Kit) {
    // Frosted glacial alabaster crystal (early-2000s architectural glass in daylight).
    k.c.page = rgb(233, 242, 244);
    k.c.bg_base = rgb(236, 244, 246);
    k.c.bg_deep = rgba(224, 236, 239, 0.88);
    k.c.layer_01 = rgba(252, 255, 255, 0.78);
    k.c.layer_02 = rgba(241, 248, 250, 0.86);
    k.c.layer_03 = rgba(226, 239, 242, 0.92);
    k.c.layer_04 = rgba(210, 229, 234, 0.96);

    k.c.bg_accent = rgb(10, 128, 128);
    k.c.bg_inverse = rgb(11, 34, 40);
    k.c.bg_contrast = rgb(10, 120, 122);
    k.c.bg_button_neutral = rgba(255, 255, 255, 0.88);
    k.c.bg_icon_button_contrast = rgba(255, 255, 255, 0.92);

    k.c.text_base = rgb(11, 27, 31);
    k.c.text_muted = rgb(68, 96, 103);
    k.c.text_faint = rgb(112, 140, 147);
    k.c.text_inverse = rgb(242, 252, 252);
    k.c.text_contrast = rgb(242, 252, 252);
    k.c.text_accent = rgb(8, 114, 116);

    k.c.icon_base = rgb(18, 42, 48);
    k.c.icon_muted = rgb(78, 108, 115);
    k.c.icon_faint = rgb(126, 152, 158);
    k.c.icon_inverse = rgb(242, 252, 252);
    k.c.icon_contrast = rgb(242, 252, 252);
    k.c.icon_accent = rgb(8, 118, 120);

    k.c.border_muted = rgba(14, 58, 66, 0.09);
    k.c.border_base = rgba(14, 58, 66, 0.15);
    k.c.border_strong = rgba(14, 58, 66, 0.24);
    k.c.border_focus = rgba(10, 134, 136, 0.65);

    k.c.hover = rgba(10, 82, 88, 0.055);
    k.c.pressed = rgba(10, 82, 88, 0.105);
    k.c.contrast_hover = rgba(255, 255, 255, 0.14);
    k.c.contrast_pressed = rgba(255, 255, 255, 0.22);
    k.c.scrim = rgba(8, 24, 28, 0.34);

    k.c.knob = rgb(255, 255, 255);
    k.c.knob_on = rgb(255, 255, 255);

    k.c.success = StateColors {
        bg: rgba(14, 128, 116, 0.12),
        fg: rgb(10, 104, 94),
        border: rgba(14, 128, 116, 0.26),
        icon: rgb(10, 104, 94),
    };
    k.c.warning = StateColors {
        bg: rgba(176, 112, 10, 0.12),
        fg: rgb(134, 80, 4),
        border: rgba(176, 112, 10, 0.26),
        icon: rgb(134, 80, 4),
    };
    k.c.danger = StateColors {
        bg: rgba(182, 34, 42, 0.11),
        fg: rgb(154, 24, 32),
        border: rgba(182, 34, 42, 0.26),
        icon: rgb(154, 24, 32),
    };
    k.c.info = StateColors {
        bg: rgba(10, 124, 136, 0.12),
        fg: rgb(8, 102, 114),
        border: rgba(10, 124, 136, 0.26),
        icon: rgb(8, 102, 114),
    };

    k.c.surface_base = k.c.layer_01;
    k.c.surface_weak = k.c.bg_deep;
    k.c.surface_hover = k.c.hover;
    k.c.surface_raised = k.c.layer_02;
    k.c.surface_raised_base = k.c.layer_02;
    k.c.surface_raised_hover = k.c.layer_03;
    k.c.surface_float = rgba(255, 255, 255, 0.94);
    k.c.border_weak = k.c.border_muted;
    k.c.border_hover = k.c.border_strong;
    k.c.border_active = k.c.border_focus;
    k.c.text_strong = k.c.text_base;
    k.c.text_weak = k.c.text_muted;
    k.c.std_border = k.c.border_base;
    k.c.std_icon = k.c.icon_base;
}

/// Applies the backlit obsidian stone canvas wash to the root shell.
///
/// A diffused glacial-aqua architectural backlight emerges softly behind polished dark onyx
/// (no harsh neon bloom, strictly atmospheric depth).
pub fn obsidian_shell(node: El, dark: bool) -> El {
    if dark {
        node.fill(rgb(6, 10, 12)).radial_gradient(
            [0.54, -0.06],
            [920.0, 440.0],
            [
                (0.0, rgba(72, 224, 218, 0.135)),
                (0.32, rgba(24, 146, 148, 0.065)),
                (0.68, rgba(10, 64, 72, 0.025)),
                (1.0, rgba(6, 10, 12, 0.0)),
            ],
        )
    } else {
        node.fill(rgb(235, 243, 245)).radial_gradient(
            [0.54, -0.08],
            [920.0, 440.0],
            [
                (0.0, rgba(82, 224, 220, 0.22)),
                (0.38, rgba(116, 222, 224, 0.09)),
                (1.0, rgba(235, 243, 245, 0.0)),
            ],
        )
    }
}

/// Applies the smoked obsidian navigation monolith material to the left rail.
pub fn glass_rail(node: El, dark: bool) -> El {
    if dark {
        node.fill(rgba(5, 9, 11, 0.84))
            .backdrop_blur(24.0)
            .radial_gradient(
                [0.45, 0.0],
                [260.0, 260.0],
                [
                    (0.0, rgba(92, 236, 228, 0.085)),
                    (0.55, rgba(22, 118, 122, 0.025)),
                    (1.0, rgba(5, 9, 11, 0.0)),
                ],
            )
    } else {
        node.fill(rgba(226, 238, 241, 0.78))
            .backdrop_blur(24.0)
            .radial_gradient(
                [0.45, 0.0],
                [260.0, 260.0],
                [
                    (0.0, rgba(255, 255, 255, 0.60)),
                    (1.0, rgba(226, 238, 241, 0.0)),
                ],
            )
    }
}

/// Applies the smoked sapphire-crystal glass slab treatment to cards & panels:
/// frosted backdrop blur, subtle vertical refraction sheen, machined Royal Oak bevel rim
/// (`border_gradient` with top catch-light), inner top hairline glint, and physical contact shadow.
pub fn glass_slab(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .fill(rgba(11, 19, 22, 0.74))
            .backdrop_blur(20.0)
            .gradient(
                rgba(176, 244, 240, 0.055),
                rgba(3, 7, 9, 0.14),
            )
            .border_gradient(
                1.0,
                rgba(196, 250, 246, 0.21),
                rgba(92, 162, 168, 0.055),
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(218, 254, 250, 0.085),
                inset: true,
            })
            .shadow(1.0, 2.0, rgba(0, 0, 0, 0.62))
            .shadow(12.0, 30.0, rgba(0, 0, 0, 0.44))
    } else {
        node.radius(radius)
            .fill(rgba(252, 255, 255, 0.74))
            .backdrop_blur(20.0)
            .gradient(
                rgba(255, 255, 255, 0.48),
                rgba(214, 234, 238, 0.14),
            )
            .border_gradient(
                1.0,
                rgba(255, 255, 255, 0.96),
                rgba(18, 86, 94, 0.14),
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(255, 255, 255, 0.85),
                inset: true,
            })
            .shadow(1.0, 2.0, rgba(8, 36, 42, 0.06))
            .shadow(10.0, 26.0, rgba(8, 36, 42, 0.075))
    }
}

/// Recessed onyx control well (slider tracks, segmented control shells, inset trays).
pub fn glass_well(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .fill(rgba(5, 10, 12, 0.86))
            .border_gradient(
                1.0,
                rgba(0, 0, 0, 0.48),
                rgba(164, 240, 236, 0.14),
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.5,
                blur: 4.0,
                spread: 0.0,
                color: rgba(0, 0, 0, 0.62),
                inset: true,
            })
    } else {
        node.radius(radius)
            .fill(rgba(218, 233, 237, 0.72))
            .border_gradient(
                1.0,
                rgba(10, 52, 60, 0.14),
                rgba(255, 255, 255, 0.85),
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 3.0,
                spread: 0.0,
                color: rgba(10, 46, 54, 0.10),
                inset: true,
            })
    }
}

/// Beer–Lambert backlit glacial-aqua crystal fill for illuminated light dimmers.
pub fn aqua_light_fill(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .fill(rgba(16, 134, 134, 0.76))
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(166, 254, 246, 0.56)),
                    (0.22, rgba(54, 212, 206, 0.58)),
                    (0.68, rgba(16, 132, 134, 0.68)),
                    (1.0, rgba(8, 76, 82, 0.82)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(220, 255, 252, 0.42),
                inset: true,
            })
    } else {
        node.radius(radius)
            .fill(rgba(22, 156, 156, 0.84))
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(168, 252, 246, 0.55)),
                    (0.28, rgba(46, 194, 190, 0.65)),
                    (1.0, rgba(12, 126, 130, 0.86)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(240, 255, 254, 0.60),
                inset: true,
            })
    }
}

/// Backlit glacial-sapphire steel crystal fill for covers, garage doors, and blinds.
pub fn sapphire_cover_fill(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .fill(rgba(24, 114, 160, 0.76))
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(168, 236, 255, 0.48)),
                    (0.24, rgba(56, 174, 224, 0.54)),
                    (0.72, rgba(22, 108, 158, 0.68)),
                    (1.0, rgba(12, 62, 98, 0.84)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(218, 246, 255, 0.36),
                inset: true,
            })
    } else {
        node.radius(radius)
            .fill(rgba(32, 132, 186, 0.84))
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(176, 236, 255, 0.52)),
                    (0.30, rgba(52, 164, 214, 0.66)),
                    (1.0, rgba(18, 102, 152, 0.86)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(240, 250, 255, 0.55),
                inset: true,
            })
    }
}

/// Restrained backlit aura applied to an active/lit control track (never on idle controls).
pub fn active_aqua_rim(node: El, dark: bool) -> El {
    if dark {
        node.border_gradient(
            1.0,
            rgba(168, 254, 248, 0.44),
            rgba(36, 174, 172, 0.22),
        )
        .shadow(0.0, 14.0, rgba(62, 228, 220, 0.18))
    } else {
        node.border_gradient(
            1.0,
            rgba(14, 144, 144, 0.42),
            rgba(10, 112, 116, 0.26),
        )
        .shadow(0.0, 10.0, rgba(24, 184, 182, 0.14))
    }
}

/// Restrained backlit sapphire rim for open covers/blinds.
pub fn active_sapphire_rim(node: El, dark: bool) -> El {
    if dark {
        node.border_gradient(
            1.0,
            rgba(168, 234, 255, 0.40),
            rgba(40, 146, 202, 0.20),
        )
        .shadow(0.0, 14.0, rgba(62, 184, 238, 0.16))
    } else {
        node.border_gradient(
            1.0,
            rgba(24, 130, 184, 0.40),
            rgba(18, 102, 152, 0.26),
        )
        .shadow(0.0, 10.0, rgba(42, 162, 220, 0.14))
    }
}

/// Backlit crystal pill surface for primary actions & active segmented tabs.
pub fn crystal_pill_primary(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .fill(rgba(16, 128, 132, 0.86))
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(164, 252, 246, 0.42)),
                    (0.28, rgba(40, 182, 182, 0.36)),
                    (1.0, rgba(8, 72, 78, 0.72)),
                ],
            )
            .border_gradient(
                1.0,
                rgba(202, 254, 250, 0.48),
                rgba(32, 152, 156, 0.22),
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(226, 255, 253, 0.32),
                inset: true,
            })
            .shadow(2.0, 12.0, rgba(46, 210, 206, 0.18))
    } else {
        node.radius(radius)
            .fill(rgb(12, 124, 126))
            .linear_gradient(
                PI,
                [
                    (0.0, rgba(162, 250, 244, 0.30)),
                    (0.50, rgba(16, 134, 136, 0.0)),
                    (1.0, rgba(4, 58, 64, 0.24)),
                ],
            )
            .border_gradient(
                1.0,
                rgba(186, 252, 248, 0.50),
                rgba(6, 72, 78, 0.40),
            )
            .shadow(2.0, 10.0, rgba(10, 110, 114, 0.22))
    }
}

/// Smoked glass pill surface for secondary buttons & inactive pills.
pub fn glass_pill_secondary(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .fill(rgba(18, 31, 36, 0.78))
            .gradient(
                rgba(180, 246, 242, 0.06),
                rgba(4, 9, 11, 0.12),
            )
            .border_gradient(
                1.0,
                rgba(192, 248, 244, 0.22),
                rgba(92, 166, 170, 0.06),
            )
            .shadow(1.0, 4.0, rgba(0, 0, 0, 0.42))
    } else {
        node.radius(radius)
            .fill(rgba(255, 255, 255, 0.84))
            .gradient(
                rgba(255, 255, 255, 0.60),
                rgba(218, 236, 240, 0.16),
            )
            .border_gradient(
                1.0,
                rgba(255, 255, 255, 0.98),
                rgba(16, 76, 84, 0.16),
            )
            .shadow(1.0, 4.0, rgba(8, 38, 44, 0.07))
    }
}

/// Active sidebar navigation pill / active segmented tab: subtle backlit sapphire-glass lens.
pub fn glass_active_lens(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .fill(rgba(26, 66, 72, 0.56))
            .gradient(
                rgba(154, 250, 244, 0.11),
                rgba(10, 42, 48, 0.18),
            )
            .border_gradient(
                1.0,
                rgba(176, 252, 246, 0.30),
                rgba(52, 148, 152, 0.08),
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: rgba(214, 255, 252, 0.14),
                inset: true,
            })
    } else {
        node.radius(radius)
            .fill(rgba(255, 255, 255, 0.88))
            .gradient(
                rgba(255, 255, 255, 0.85),
                rgba(208, 240, 242, 0.25),
            )
            .border_gradient(
                1.0,
                rgba(255, 255, 255, 0.98),
                rgba(12, 114, 118, 0.18),
            )
            .shadow(1.0, 4.0, rgba(8, 52, 58, 0.08))
    }
}

/// Hairline glass separator between rows or panes.
pub fn glass_hairline(dark: bool) -> Color {
    if dark {
        rgba(164, 236, 234, 0.08)
    } else {
        rgba(14, 62, 70, 0.085)
    }
}

/// Accent crystal text color for illuminated states (`On · 72%`, active headings).
pub fn aqua_text(dark: bool) -> Color {
    if dark {
        rgb(122, 238, 230)
    } else {
        rgb(8, 116, 118)
    }
}
