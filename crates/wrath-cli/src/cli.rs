//! `clap` command-line interface definitions for `wrath`.

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use uuid::Uuid;

/// Exit codes, shown at the end of `wrath --help`.
pub const EXIT_CODES: &str = "Exit codes: 0 done, 1 failed, 2 usage, 3 can't reach the hub, \
4 not signed in or not allowed, 5 not found. `wrath dev adapter` keeps its own: 64 usage, 2 a \
package asks for more than before, 3 a revoked package.";

const ABOUT: &str = "Control your Wrath home from the terminal.";

const LONG_ABOUT: &str = "Control your Wrath home from the terminal.

On the hub's own machine no flags are needed: wrath finds the hub's address and access \
token the same way wrathd finds its configuration. Elsewhere, pass --url and --token (or \
set WRATH_URL and WRATH_TOKEN). Name devices the way the app does, by name or as \
Room/Name, in any case.";

/// `wrath`: everyday control of a Wrath home, plus `wrath dev` for developers.
#[derive(Debug, Parser)]
#[command(
    name = "wrath",
    version,
    about = ABOUT,
    long_about = LONG_ABOUT,
    after_help = EXIT_CODES
)]
pub struct Cli {
    /// Server address (for hub commands: WRATH_URL or the hub on this machine)
    #[arg(long, global = true, value_name = "URL")]
    pub url: Option<String>,

    /// Access token (for hub commands: WRATH_TOKEN or the local hub's token)
    #[arg(long, global = true)]
    pub token: Option<String>,

    /// The hub's configuration file, used to find its address and token
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Display temperatures in fahrenheit (default) or celsius
    #[arg(long, global = true, env = "WRATH_TEMP_UNIT", value_parser = parse_temp_unit)]
    pub temp_unit: Option<wrath_routines::format::TempUnit>,

    /// Print JSON instead of text, for scripts (errors too)
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

fn parse_temp_unit(value: &str) -> Result<wrath_routines::format::TempUnit, &'static str> {
    wrath_routines::format::TempUnit::from_key(&value.to_ascii_lowercase())
        .ok_or("choose fahrenheit or celsius")
}

/// Everyday commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the hub, its version, its integrations and anything that needs attention
    Status,

    /// List devices and their state; inspect, move, rename or identify one
    Devices(DevicesArgs),

    /// Show recorded numeric readings for a device
    History(HistoryArgs),

    /// List rooms; add, rename or remove one
    Rooms(RoomsArgs),

    /// Turn a device on
    On(DeviceArgs),

    /// Turn a device off
    Off(DeviceArgs),

    /// Turn a device on if it is off, off if it is on
    Toggle(DeviceArgs),

    /// Change a setting, for example: wrath set kitchen light brightness 40
    #[command(
        after_help = "Settings: brightness (0 to 100), color (hex like #FF6A00, rgb(255, 106, 0), \
or name like orange), temperature (degrees C), position (0 to 100, percent open), volume (0 to \
100), speed (0 to 100), color-temp (kelvin).\n\nNumbers, choices, counters and timers that live \
in the hub: value (a number), option (one of its options, next or previous), count (up, down or \
reset), timer (start, pause, resume, cancel, finish, or a time such as 5m to start it for). For \
example: wrath set \"House mode\" option away"
    )]
    Set(SetArgs),

    /// Lock a lock
    Lock(DeviceArgs),

    /// Unlock a lock
    Unlock(DeviceArgs),

    /// Open a door, shade, blind or valve
    Open(DeviceArgs),

    /// Close a door, shade, blind or valve
    Close(DeviceArgs),

    /// Arm the alarm: home, away or night
    Arm(ArmArgs),

    /// Disarm the alarm
    Disarm(OptionalDeviceArgs),

    /// List or inspect routines, make one from a sentence, or run, turn off or remove one
    Routines(RoutinesArgs),

    /// List, save, activate, rename or remove scenes
    Scenes(ScenesArgs),

    /// List changes waiting for your approval, or allow or deny one
    Approvals(ApprovalsArgs),

    /// List integrations and whether they are working; add, change, turn off or remove one
    Integrations(IntegrationsArgs),

    /// Follow what happens in the home as it happens (Ctrl-C to stop)
    Watch(HomeWatchArgs),

    /// Show, export, clear or toggle the hub's local error logs
    Logs(crate::logs::LogsArgs),

    /// Print a shell completion script, for example: wrath completions zsh
    Completions(CompletionsArgs),

    /// Commission, inspect, list, share and remove native Matter devices
    Matter(crate::matter::MatterArgs),

    /// Sign in to Sunrun via one-time code and seal tokens in the hub vault
    Sunrun(crate::sunrun::SunrunArgs),

    /// Test, install, list and remove plugins: plugin.toml and codec.js (needs no hub)
    Plugins(crate::plugins::PluginsArgs),

    /// Preview a migration to Wrath without changing either home
    #[command(subcommand)]
    Import(ImportCommand),

    /// Developer tools: the raw API, events, access rules and integration packages
    Dev(DevArgs),
}

#[derive(Debug, Subcommand)]
pub enum ImportCommand {
    /// Inspect Home Assistant (read only). Give --url and set WRATH_HA_TOKEN or pass --token
    #[command(override_usage = "wrath import ha --url <HA_URL> [--token <TOKEN>] [--write-rooms <PATH>] [--force] [--json]")]
    Ha {
        /// Save the starter rooms.toml to a local file
        #[arg(long, value_name = "PATH")]
        write_rooms: Option<PathBuf>,

        /// Replace an existing file
        #[arg(long, requires = "write_rooms")]
        force: bool,
    },
}

/// Arguments for `wrath history`.
#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// The device: its name, Room/Name or path
    #[arg(required = true, num_args = 1.., value_name = "DEVICE")]
    pub device: Vec<String>,

    /// Group readings into UTC buckets of 5m, 1h or 1d
    #[arg(long, default_value = "1h", value_parser = parse_bucket)]
    pub bucket: wrath_protocol::StatisticsBucket,

    /// First bucket start to include
    #[arg(long, value_name = "RFC3339")]
    pub from: Option<DateTime<Utc>>,

    /// Exclude buckets starting at or after this time (default: now)
    #[arg(long, value_name = "RFC3339")]
    pub to: Option<DateTime<Utc>>,

    /// Only this numeric property, for example kwh
    #[arg(long, value_name = "NAME")]
    pub metric: Option<String>,
}

fn parse_bucket(raw: &str) -> Result<wrath_protocol::StatisticsBucket, serde_json::Error> {
    serde_json::from_value(raw.into())
}

fn parse_kind(raw: &str) -> Result<wrath_protocol::DeviceKind, serde_json::Error> {
    serde_json::from_value(raw.to_ascii_lowercase().replace('-', "_").into())
}

/// Arguments for `wrath devices`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct DevicesArgs {
    #[command(subcommand)]
    pub command: Option<DevicesCommand>,

    /// Only devices in this room ("No room" for devices in none)
    #[arg(long)]
    pub room: Option<String>,

    /// Only devices that are offline or not answering
    #[arg(long)]
    pub unavailable: bool,

    /// Only devices of this kind, such as light, thermostat, lock, cover or sensor
    #[arg(long, value_parser = parse_kind)]
    pub kind: Option<wrath_protocol::DeviceKind>,

    /// Search device names, rooms and paths, ignoring case
    #[arg(long = "match", value_name = "TEXT")]
    pub matching: Option<String>,
}

/// `wrath devices` subcommands.
#[derive(Debug, Subcommand)]
pub enum DevicesCommand {
    /// Inspect a device and its current reading
    Show {
        #[arg(required = true, num_args = 1.., value_name = "DEVICE")]
        device: Vec<String>,
    },
    /// Move a device to a room, for example: wrath devices move Guest mode --to Office
    Move {
        /// The device: its name, or Room/Name
        #[arg(required = true, num_args = 1.., value_name = "DEVICE")]
        device: Vec<String>,

        /// The room to move it to
        #[arg(long, value_name = "ROOM", required_unless_present = "no_room", conflicts_with = "no_room")]
        to: Option<String>,

        /// Take it out of every room
        #[arg(long)]
        no_room: bool,
    },
    /// Give a device a name, for example: wrath devices rename Guest mode --to Visitors
    Rename {
        /// The device: its name, or Room/Name
        #[arg(required = true, num_args = 1.., value_name = "DEVICE")]
        device: Vec<String>,

        /// Its new name
        #[arg(long, value_name = "NAME", required_unless_present = "own_name", conflicts_with = "own_name")]
        to: Option<String>,

        /// Give it back its own name
        #[arg(long)]
        own_name: bool,
    },
    /// Blink or flash a device so you can find it, for example: wrath devices identify Kitchen lamp
    Identify {
        /// The device: its name, or Room/Name
        #[arg(required = true, num_args = 1.., value_name = "DEVICE")]
        device: Vec<String>,

        /// How long to blink or flash, in seconds (1 to 60) [default: 10]
        #[arg(
            long,
            value_name = "SECONDS",
            value_parser = clap::value_parser!(u16).range(
                i64::from(wrath_client::home::control::MIN_IDENTIFY_SECS)
                    ..=i64::from(wrath_client::home::control::MAX_IDENTIFY_SECS)
            ),
        )]
        seconds: Option<u16>,
    },
}

/// Arguments for `wrath rooms`.
#[derive(Debug, Args)]
pub struct RoomsArgs {
    #[command(subcommand)]
    pub command: Option<RoomsCommand>,
}

/// `wrath rooms` subcommands.
#[derive(Debug, Subcommand)]
pub enum RoomsCommand {
    /// Add a room, for example: wrath rooms add Dining room
    Add {
        /// The room's name
        #[arg(required = true, num_args = 1.., value_name = "NAME")]
        name: Vec<String>,
    },
    /// Rename a room, for example: wrath rooms rename Office --to Study
    Rename {
        /// The room's name
        #[arg(required = true, num_args = 1.., value_name = "ROOM")]
        room: Vec<String>,

        /// Its new name
        #[arg(long, value_name = "NAME")]
        to: String,
    },
    /// Remove a room; the devices in it are then in no room
    Remove {
        /// The room's name
        #[arg(required = true, num_args = 1.., value_name = "ROOM")]
        room: Vec<String>,

        /// Remove it without asking, even when devices are in it
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// How long a command waits for a device to answer.
#[derive(Debug, Args)]
pub struct WaitArgs {
    /// Seconds to wait for the device to answer, or for someone to approve the change [default:
    /// 60, or 300 for a lock, garage door, cover, valve or the alarm, which may wait for
    /// approval and then for the device to confirm it]
    #[arg(long, value_name = "SECONDS")]
    pub wait: Option<u64>,

    /// Confirm changes to locks, garage doors, alarms, critical covers and valves, or
    /// protected loads. Scripts must pass --yes for these changes.
    #[arg(long)]
    pub yes: bool,
}

/// A device named in one or more words.
#[derive(Debug, Args)]
pub struct DeviceArgs {
    /// The device: its name, or Room/Name
    #[arg(required = true, num_args = 1.., value_name = "DEVICE")]
    pub device: Vec<String>,

    #[command(flatten)]
    pub wait: WaitArgs,
}

/// An optional device, for commands with a sensible default.
#[derive(Debug, Args)]
pub struct OptionalDeviceArgs {
    /// The alarm, when the home has more than one
    #[arg(value_name = "DEVICE")]
    pub device: Vec<String>,

    #[command(flatten)]
    pub wait: WaitArgs,
}

/// Arguments for `wrath set`.
#[derive(Debug, Args)]
pub struct SetArgs {
    /// The device, then the setting, then the value
    #[arg(required = true, num_args = 2.., value_name = "DEVICE SETTING VALUE")]
    pub words: Vec<String>,

    #[command(flatten)]
    pub wait: WaitArgs,
}

/// How to arm an alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliArmMode {
    /// People are home: doors and windows only
    Home,
    /// Nobody is home
    Away,
    /// Everyone is in bed
    Night,
}

/// Arguments for `wrath arm`.
#[derive(Debug, Args)]
pub struct ArmArgs {
    /// home, away or night
    #[arg(value_enum)]
    pub mode: CliArmMode,

    /// The alarm, when the home has more than one
    #[arg(value_name = "DEVICE")]
    pub device: Vec<String>,

    #[command(flatten)]
    pub wait: WaitArgs,
}

/// Arguments for `wrath routines`.
#[derive(Debug, Args)]
pub struct RoutinesArgs {
    #[command(subcommand)]
    pub command: Option<RoutinesCommand>,
}

/// `wrath routines` subcommands.
#[derive(Debug, Subcommand)]
pub enum RoutinesCommand {
    /// Inspect a routine, its steps and its last run
    Show {
        #[arg(required = true, num_args = 1.., value_name = "ROUTINE")]
        routine: Vec<String>,
    },
    /// Run a routine's actions now, without waiting for what starts it
    Run {
        /// The routine's name
        #[arg(required = true, num_args = 1.., value_name = "ROUTINE")]
        routine: Vec<String>,

        /// Only run it if its conditions are met right now
        #[arg(long)]
        check_conditions: bool,
    },
    /// Make a routine from a sentence, like "At sunset, turn on the porch light"
    Add {
        /// The sentence, in quotes
        #[arg(required = true, num_args = 1.., value_name = "SENTENCE")]
        sentence: Vec<String>,

        /// Its name; without it, the routine is named from what it does
        #[arg(long, value_name = "NAME")]
        name: Option<String>,

        /// Save it without asking
        #[arg(long)]
        yes: bool,
    },
    /// Delete a routine
    Remove {
        /// The routine's name
        #[arg(required = true, num_args = 1.., value_name = "ROUTINE")]
        routine: Vec<String>,

        /// Remove it without asking
        #[arg(long)]
        yes: bool,
    },
    /// Turn a routine on, so it runs when its trigger happens
    On {
        /// The routine's name
        #[arg(required = true, num_args = 1.., value_name = "ROUTINE")]
        routine: Vec<String>,
    },
    /// Turn a routine off; it is kept, and does not run until it is turned on
    Off {
        /// The routine's name
        #[arg(required = true, num_args = 1.., value_name = "ROUTINE")]
        routine: Vec<String>,
    },
    /// Give a routine a new name, keeping what it does and its history, for example:
    /// wrath routines rename "Porch light at sunset" --to "Evening porch"
    Rename {
        /// The routine's current name
        #[arg(required = true, num_args = 1.., value_name = "ROUTINE")]
        routine: Vec<String>,

        /// The new name
        #[arg(long, value_name = "NAME")]
        to: String,
    },
}

/// Arguments for `wrath scenes`.
#[derive(Debug, Args)]
pub struct ScenesArgs {
    #[command(subcommand)]
    pub command: Option<ScenesCommand>,
}

/// `wrath scenes` subcommands.
#[derive(Debug, Subcommand)]
pub enum ScenesCommand {
    /// Inspect saved settings or the source of an integration scene
    Show {
        #[arg(required = true, num_args = 1.., value_name = "SCENE")]
        scene: Vec<String>,
    },
    /// Save current settings or specify what the scene should do
    Save {
        /// The new scene's name
        #[arg(required = true, num_args = 1.., value_name = "NAME")]
        name: Vec<String>,
        /// Set a device or room: on, off, brightness:10, color-temp:2700 or color:orange. Repeat for more settings
        #[arg(long, value_name = "TARGET=ACTION", conflicts_with = "room")]
        set: Vec<String>,
        /// Capture only this room's current settings. Repeat for more rooms
        #[arg(long, value_name = "ROOM")]
        room: Vec<String>,
    },
    /// Activate a scene
    Activate {
        /// The scene's name
        #[arg(required = true, num_args = 1.., value_name = "SCENE")]
        scene: Vec<String>,
    },
    /// Give a scene a new name, keeping its settings
    Rename {
        /// The scene's current name
        #[arg(required = true, num_args = 1.., value_name = "SCENE")]
        scene: Vec<String>,

        /// The new name
        #[arg(long, value_name = "NAME")]
        to: String,
    },
    /// Delete a scene. Routines that set it stop setting anything until they are changed
    Remove {
        /// The scene's name
        #[arg(required = true, num_args = 1.., value_name = "SCENE")]
        scene: Vec<String>,
    },
}

/// Arguments for `wrath integrations`.
#[derive(Debug, Args)]
pub struct IntegrationsArgs {
    #[command(subcommand)]
    pub command: Option<IntegrationsCommand>,
}

/// Settings for an integration's form, given on the command line.
#[derive(Debug, Clone, Default, Args)]
pub struct SettingArgs {
    /// A setting, as KEY=VALUE (repeatable). For one of several devices, number it:
    /// devices.1.host=192.168.1.21
    #[arg(long = "set", value_name = "KEY=VALUE")]
    pub set: Vec<String>,

    /// A password or key read from an environment variable, as KEY=VARIABLE (repeatable)
    #[arg(long = "secret-env", value_name = "KEY=VARIABLE")]
    pub secret_env: Vec<String>,

    /// A password or key read from standard input, one line
    #[arg(long = "secret-stdin", value_name = "KEY")]
    pub secret_stdin: Option<String>,
}

/// The integration a command is about.
#[derive(Debug, Clone, Args)]
pub struct IntegrationName {
    /// The integration: its name or id, for example "Philips Hue" or hue
    #[arg(required = true, num_args = 1.., value_name = "INTEGRATION")]
    pub integration: Vec<String>,
}

/// `wrath integrations` subcommands.
#[derive(Debug, Subcommand)]
pub enum IntegrationsCommand {
    /// List what this hub can add, or search it: wrath integrations available lights
    Available {
        /// Words to search for in names, categories and descriptions
        #[arg(value_name = "WORDS")]
        words: Vec<String>,
    },

    /// List supported devices the hub found on your network
    Found,

    /// Add an integration, for example: wrath integrations add sun --set latitude=52.37 --set longitude=4.90
    #[command(after_help = "Pass secrets with --secret-env KEY=VARIABLE or --secret-stdin KEY, \
or omit them to be prompted. Run wrath integrations available <name> to see an integration's \
settings.")]
    Add {
        /// The integration: its name or id. Leave it out with --found.
        #[arg(value_name = "INTEGRATION")]
        integration: Vec<String>,

        /// Start from a device the hub found, by the id `wrath integrations found` shows
        #[arg(long, value_name = "ID")]
        found: Option<String>,

        #[command(flatten)]
        settings: SettingArgs,
    },

    /// Finish a pending pairing after completing the device prompt
    Continue {
        /// The pairing id that `wrath integrations add` printed
        #[arg(value_name = "PAIRING")]
        pairing: String,
    },

    /// Stop a pairing that has not finished
    Cancel {
        /// The pairing id that `wrath integrations add` printed
        #[arg(value_name = "PAIRING")]
        pairing: String,
    },

    /// Show an integration's settings (passwords and keys are never shown)
    Settings(IntegrationName),

    /// Change an integration's settings: wrath integrations change weather --set latitude=48.85
    #[command(after_help = "A saved password or key is replaced by giving it again with \
--secret-env KEY=VARIABLE or --secret-stdin KEY, and forgotten with --clear KEY, for example \
--clear devices.1.password. One device of a list is removed with --remove devices.Kitchen (or \
its number, devices.2), and one is added with --add, for example --add devices.name=Kitchen \
--add devices.host=192.168.1.21; give its password as devices.new.password. Numbers are the \
ones wrath integrations settings <name> shows.")]
    Change {
        #[command(flatten)]
        name: IntegrationName,

        #[command(flatten)]
        settings: SettingArgs,

        /// Forget a saved password or key, as KEY (repeatable): devices.1.password
        #[arg(long = "clear", value_name = "KEY")]
        clear: Vec<String>,

        /// Remove one device of a list, by its name or number, as LIST.DEVICE (repeatable):
        /// devices.Kitchen or devices.2
        #[arg(long = "remove", value_name = "LIST.DEVICE")]
        remove: Vec<String>,

        /// Add one device to the end of a list, as LIST.KEY=VALUE (repeatable: every --add for
        /// one list makes one device): devices.name=Kitchen
        #[arg(long = "add", value_name = "LIST.KEY=VALUE")]
        add: Vec<String>,
    },

    /// Turn an integration off, keeping its settings
    Off(IntegrationName),

    /// Turn an integration that was turned off back on
    On(IntegrationName),

    /// Remove an integration, its settings, saved passwords and devices
    Remove {
        #[command(flatten)]
        name: IntegrationName,

        /// Remove it without asking first
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Show the code that adds this hub to the Apple Home app
    AppleHome,
}

/// Arguments for `wrath approvals`.
#[derive(Debug, Args)]
pub struct ApprovalsArgs {
    #[command(subcommand)]
    pub command: Option<ApprovalsCommand>,
}

/// `wrath approvals` subcommands.
#[derive(Debug, Subcommand)]
pub enum ApprovalsCommand {
    /// Allow a change that is waiting for approval
    Allow {
        /// The approval's id, as shown by `wrath approvals` (the first characters are enough)
        id: String,
    },
    /// Deny a change that is waiting for approval
    Deny {
        /// The approval's id, as shown by `wrath approvals` (the first characters are enough)
        id: String,
        /// Why, kept with the decision
        #[arg(long)]
        reason: Option<String>,
    },
}

/// Arguments for `wrath watch`.
#[derive(Debug, Args)]
pub struct HomeWatchArgs {
    /// Only activity in this room
    #[arg(long)]
    pub room: Option<String>,

    /// Stop after this many lines
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
}

/// Arguments for `wrath completions`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// bash, zsh, fish, elvish or powershell
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

/// Arguments for `wrath dev`.
#[derive(Debug, Args)]
pub struct DevArgs {
    #[command(subcommand)]
    pub command: DevCommand,
}

/// Developer commands: the raw API, unchanged.
#[derive(Debug, Subcommand)]
pub enum DevCommand {
    /// Print the hub's raw health response
    Health,

    /// Print the hub's OpenAPI 3.1 description
    Openapi,

    /// List the technical paths this token can see
    Paths,

    /// List the message schemas this token can see
    Schemas,

    /// Stream raw events over Server-Sent Events
    Watch(WatchArgs),

    /// Publish a raw event as this token
    Emit(EmitArgs),

    /// Send a raw request and wait for its answer
    Request(RequestArgs),

    /// List this token's access rules
    Grants,

    /// Answer a pending approval by its exact technical details
    Approve(ApproveArgs),

    /// Author, verify, diff, search and sign integration packages (offline; needs no hub)
    Adapter(AdapterArgs),
}

/// Arguments for `wrath adapter`.
#[derive(Debug, Args)]
pub struct AdapterArgs {
    #[command(subcommand)]
    pub command: AdapterCommand,
}

/// `wrath adapter` subcommands.
#[derive(Debug, Subcommand)]
pub enum AdapterCommand {
    /// Scaffold a PsychoScript plugin project (`plugin.toml`, `codec.js` and `tests/replies.toml`).
    New(AdapterNewArgs),

    /// Run every local trust gate over a package manifest and its compiled artifact.
    Verify(AdapterVerifyArgs),

    /// Print the capability diff between two manifest versions.
    Diff(AdapterDiffArgs),

    /// Search a signed registry index (fail-closed without `--trusted-keys`).
    Search(AdapterSearchArgs),

    /// Generate an Ed25519 signing keypair for local or CI signing.
    Keygen(AdapterKeygenArgs),

    /// Sign a package manifest, revocation list or registry index.
    Sign(AdapterSignArgs),
}

/// Transport shape of the plugin to scaffold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AdapterKind {
    /// Devices on your own network over HTTP.
    LanHttp,
    /// Devices on your own network over UDP datagrams.
    Udp,
    /// Devices through a cloud HTTPS API with a vault-sealed API key.
    CloudHttp,
}

impl AdapterKind {
    /// Canonical lowercase name used in generated markers and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LanHttp => "lan-http",
            Self::Udp => "udp",
            Self::CloudHttp => "cloud-http",
        }
    }
}

impl std::fmt::Display for AdapterKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Arguments for `wrath dev adapter new`.
#[derive(Debug, Args)]
pub struct AdapterNewArgs {
    /// Plugin id: one lowercase path segment (`a-z`, `0-9`, `-`, at most 32 bytes).
    pub name: String,

    /// Transport shape of the plugin to scaffold.
    #[arg(long, value_enum, default_value_t = AdapterKind::LanHttp)]
    pub kind: AdapterKind,

    /// Parent directory the project directory is created in (defaults to the current directory).
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Replace an existing project directory (never replaces anything by default).
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `wrath adapter verify`.
#[derive(Debug, Args)]
pub struct AdapterVerifyArgs {
    /// Path to the `AdapterPackageManifest` JSON.
    pub manifest: PathBuf,

    /// Path to the compiled adapter artifact (`.wasm` component or sandboxed process bundle).
    pub wasm: PathBuf,

    /// Path to the `TrustedKeyRing` JSON (required unless `--allow-unsigned-local`).
    #[arg(long)]
    pub trusted_keys: Option<PathBuf>,

    /// Path to the signed `RevocationList` JSON (required unless `--allow-unsigned-local`).
    #[arg(long)]
    pub revocations: Option<PathBuf>,

    /// Minimum accepted revocation list version (monotone rollback floor).
    #[arg(long, default_value_t = 1)]
    pub min_list_version: u64,

    /// Run every gate that does not need a signature, and report exactly which gates were skipped.
    ///
    /// A preflight run is never publishable: it exists so an author can iterate locally.
    #[arg(long)]
    pub allow_unsigned_local: bool,
}

/// Arguments for `wrath adapter diff`.
#[derive(Debug, Args)]
pub struct AdapterDiffArgs {
    /// Older `AdapterPackageManifest` or `wrath-core` `AdapterManifest` JSON.
    pub old_manifest: PathBuf,

    /// Newer `AdapterPackageManifest` or `wrath-core` `AdapterManifest` JSON.
    pub new_manifest: PathBuf,

    /// Optional JSON array of `wrath_core::Schema` descriptors for safety-class lookup.
    #[arg(long)]
    pub schemas: Option<PathBuf>,

    /// Exit with code 2 when the diff is classified `escalation_required`.
    #[arg(long)]
    pub fail_on_escalation: bool,
}

/// Trust tier filter for `wrath adapter search`, and the value of `wrath adapter keygen
/// --trust-tier` (the tiers a generated key is allowed to sign).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliTrustTier {
    /// First-party adapter maintained alongside Wrath.
    Core,
    /// Vendor- or maintainer-verified adapter.
    Verified,
    /// Community adapter that passed the automated gates.
    SandboxedCommunity,
    /// Local developer build; never installable from a remote registry.
    LocalUnverified,
}

/// Runtime filter for `wrath adapter search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRuntimeKind {
    /// WebAssembly component in a zero-ambient-authority sandbox.
    WasmComponent,
    /// Out-of-process OS-sandboxed executable.
    SandboxedProcess,
}

/// Arguments for `wrath adapter search`.
#[derive(Debug, Args)]
pub struct AdapterSearchArgs {
    /// Free-text query matched against id, name, description and tags.
    pub query: String,

    /// Path to the signed `RegistryIndex` JSON.
    #[arg(long)]
    pub index: PathBuf,

    /// Path to the `TrustedKeyRing` JSON used to verify the index (fail-closed: required).
    #[arg(long)]
    pub trusted_keys: PathBuf,

    /// Minimum accepted registry index version (monotone rollback floor).
    #[arg(long, default_value_t = 1)]
    pub min_index_version: u64,

    /// Minimum accepted embedded revocation list version (monotone rollback floor).
    #[arg(long, default_value_t = 1)]
    pub min_list_version: u64,

    /// Filter by trust tier.
    #[arg(long, value_enum)]
    pub trust_tier: Option<CliTrustTier>,

    /// Filter by execution runtime.
    #[arg(long, value_enum)]
    pub runtime: Option<CliRuntimeKind>,

    /// Filter by exact tag.
    #[arg(long)]
    pub tag: Option<String>,

    /// Filter by emitted or accepted schema (name or family).
    #[arg(long)]
    pub schema: Option<String>,

    /// Include packages revoked by the index's embedded revocation list.
    #[arg(long)]
    pub include_revoked: bool,
}

/// Signing role granted to a generated key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliKeyRole {
    /// May sign adapter package manifests.
    Package,
    /// May sign revocation lists.
    Revocation,
    /// May sign registry indexes.
    Index,
}

/// Kind of object being signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignTargetKind {
    /// An `AdapterPackageManifest`.
    Package,
    /// A `RevocationList`.
    RevocationList,
    /// A `RegistryIndex`.
    Index,
}

impl SignTargetKind {
    /// Canonical lowercase name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::RevocationList => "revocation-list",
            Self::Index => "index",
        }
    }
}

impl std::fmt::Display for SignTargetKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Arguments for `wrath adapter keygen`.
#[derive(Debug, Args)]
pub struct AdapterKeygenArgs {
    /// Key identifier (for example `registry-ci-2026`).
    #[arg(long)]
    pub key_id: String,

    /// Output path for the private keypair JSON (created `0600`, never overwritten).
    #[arg(long)]
    pub out_private: PathBuf,

    /// Output path for the public `TrustedKeyRing` JSON.
    #[arg(long)]
    pub out_public: PathBuf,

    /// Optional description attached to the public key entry.
    #[arg(long)]
    pub description: Option<String>,

    /// Explicit signing roles granted to this key (required; at least one role must be named).
    #[arg(long = "role", value_enum, required = true)]
    pub roles: Vec<CliKeyRole>,

    /// Trust tiers this key may sign (required whenever `--role package` is used).
    #[arg(long = "trust-tier", value_enum)]
    pub trust_tiers: Vec<CliTrustTier>,
}

/// Arguments for `wrath adapter sign`.
#[derive(Debug, Args)]
pub struct AdapterSignArgs {
    /// Path to the private keypair JSON produced by `wrath adapter keygen`.
    #[arg(long)]
    pub key: PathBuf,

    /// Path to the unsigned (or previously signed) JSON input.
    #[arg(long)]
    pub input: PathBuf,

    /// Optional output path (writes to stdout when omitted).
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Object type being signed.
    #[arg(long, value_enum, default_value_t = SignTargetKind::Package)]
    pub kind: SignTargetKind,

    /// Artifact path (for `--kind package`): computes SHA-256 and byte length before signing.
    #[arg(long)]
    pub artifact: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// Path glob filter (defaults to `/**`).
    #[arg(long, default_value = "/**")]
    pub pattern: String,

    /// Schema pattern filter (`*`, `family`, or `family@major`; defaults to `*`).
    #[arg(long, default_value = "*")]
    pub schema: String,

    /// Delivery class (`latest` or `reliable`).
    #[arg(long)]
    pub delivery: Option<String>,

    /// Do not replay in-memory retained events on connect.
    #[arg(long)]
    pub no_retained: bool,

    /// Stop cleanly after receiving N event frames.
    #[arg(long)]
    pub limit: Option<usize>,
}

#[derive(Debug, Args)]
pub struct EmitArgs {
    /// Target absolute Thing path (e.g. `/zones/alpha/sensor-1`).
    #[arg(long)]
    pub path: String,

    /// Versioned schema name (e.g. `reading@1`).
    #[arg(long)]
    pub schema: String,

    /// Event payload as JSON (e.g. `'{"value":42}'`).
    #[arg(long)]
    pub payload: String,

    /// Optional causal parent EventId UUID.
    #[arg(long)]
    pub caused_by: Option<Uuid>,

    /// Optional idempotency key for reliable routes.
    #[arg(long)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Args)]
pub struct RequestArgs {
    /// Target absolute Thing path (e.g. `/zones/alpha/unit-1`).
    #[arg(long)]
    pub path: String,

    /// Versioned request schema name (e.g. `unit.cmd@1`).
    #[arg(long)]
    pub schema: String,

    /// Request payload as JSON (e.g. `'{"mode":"eco"}'`).
    #[arg(long)]
    pub payload: String,

    /// Request deadline in milliseconds (clamped to 1..=600000).
    #[arg(long, default_value_t = 5_000)]
    pub timeout_ms: u64,

    /// Optional causal parent EventId UUID.
    #[arg(long)]
    pub caused_by: Option<Uuid>,
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// Pending approval UUID from `grant.ask@1`.
    pub approval_id: Uuid,

    /// Correlation UUID matching the suspended request.
    #[arg(long)]
    pub correlation_id: Uuid,

    /// Canonical SHA-256 hex payload hash from `grant.ask@1`.
    #[arg(long)]
    pub payload_hash: String,

    /// Exact RFC 3339 expiry timestamp from `grant.ask@1` (bound to the pending Ask).
    #[arg(long)]
    pub expires_at: DateTime<Utc>,

    /// Deny the suspended request instead of approving it.
    #[arg(long)]
    pub deny: bool,

    /// Optional human-readable approval or denial reason.
    #[arg(long)]
    pub reason: Option<String>,

    /// Skip the interactive confirmation prompt (for non-interactive automation).
    #[arg(long, short = 'y')]
    pub yes: bool,
}
