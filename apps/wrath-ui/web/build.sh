#!/usr/bin/env bash
# Builds the web app into apps/wrath-ui/dist (or the directory given as the first argument).
#
# Needs the wasm32-unknown-unknown target and the wasm-bindgen CLI at the exact version in
# Cargo.lock. The output is plain static files: serve the folder from any static file server,
# or point the hub at it so the app connects to the hub that serves it.
set -euo pipefail

# The release job receives the output of a different build. Check both ends
# against the same list and ship only files in this build's service worker.
required_web_assets=(index.html manifest.webmanifest sw.js app.js app_bg.wasm
                     apple-touch-icon.png icon-192.png icon-512.png icon.png favicon.png)
check_web_assets() {
    local asset
    for asset in "${required_web_assets[@]}"; do
        [[ -f $1/$asset && -s $1/$asset ]] || { echo "Missing web asset: $1/$asset" >&2; exit 1; }
    done
}

if [[ ${1:-} == --package ]]; then
    check_web_assets "$2"
    python3 - "$2" "$3" "${required_web_assets[@]}" <<'PY'
import json, pathlib, shutil, sys

root, out = map(pathlib.Path, sys.argv[1:3])
with (root / 'sw.js').open() as worker:
    line = worker.readline().strip()
files = set(json.loads(line.removeprefix('const files = ').removesuffix(';')))
files.discard('./')
files.add('sw.js')
missing = set(sys.argv[3:]) - files
if missing:
    sys.exit(f"Missing from web bundle: {sorted(missing)}")
if not any(name.startswith('Inter-') and name.endswith('.ttf') for name in files):
    sys.exit("Missing Inter fonts in web bundle")
for name in sorted(files):
    path = pathlib.Path(name)
    if path.is_absolute() or '..' in path.parts or (root / path).resolve() != root.resolve() / path:
        sys.exit(f"Invalid web asset: {name}")
    (out / path).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(root / path, out / path)
PY
    exit 0
fi

ui_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${1:-$ui_dir/dist}
target_dir=$ui_dir/target/web
cargo=${CARGO:-cargo}

version=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/"/, "", $3); print $3; exit }' "$ui_dir/Cargo.lock")
if ! command -v wasm-bindgen >/dev/null 2>&1 || [[ $(wasm-bindgen --version) != "wasm-bindgen $version" ]]; then
    echo "The web build needs wasm-bindgen $version:" >&2
    echo "  cargo install wasm-bindgen-cli --version $version --locked" >&2
    exit 2
fi
if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx wasm32-unknown-unknown; then
    echo "The web build needs the wasm target: rustup target add wasm32-unknown-unknown" >&2
    exit 2
fi

# Small, release-optimised wasm without local paths baked into panic messages.
CARGO_PROFILE_RELEASE_OPT_LEVEL=${CARGO_PROFILE_RELEASE_OPT_LEVEL:-s} \
CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO:-thin} \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
CARGO_PROFILE_RELEASE_DEBUG=0 \
CARGO_PROFILE_RELEASE_STRIP=debuginfo \
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/home --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
CARGO_TARGET_DIR=$target_dir \
    "$cargo" build --locked --manifest-path "$ui_dir/Cargo.toml" --lib --release --target wasm32-unknown-unknown

wasm=$target_dir/wasm32-unknown-unknown/release/wrath_ui.wasm
staging=$(mktemp -d "$target_dir/wrath-web.XXXXXX")
trap 'rm -rf "$staging"' EXIT

wasm-bindgen --target web --no-typescript --remove-name-section --out-dir "$staging" --out-name app "$wasm"
cp "$ui_dir/web/"{index.html,manifest.webmanifest} "$staging/"
cp "$ui_dir/assets/wrath-icon-512.png" "$staging/icon-512.png"
# Pre-sized copies of the same artwork keep Linux builds independent of image tools.
cp "$ui_dir/web/"{apple-touch-icon.png,icon-192.png} "$staging/"
cp "$ui_dir/assets/wrath-icon-64.png" "$staging/icon.png" 2>/dev/null \
    || cp "$ui_dir/assets/wrath-icon-512.png" "$staging/icon.png"

cp "$staging/icon.png" "$staging/favicon.png"

# Rune draws its first frames with a cut-down Inter and then fetches the full faces from beside
# app.js; ship them so text in every language renders once the page has loaded.
rune_dir=$(CARGO_TARGET_DIR=$target_dir "$cargo" metadata --manifest-path "$ui_dir/Cargo.toml" \
    --format-version 1 --filter-platform wasm32-unknown-unknown 2>/dev/null \
    | python3 -c 'import json,sys
m = json.load(sys.stdin)
p = next((p for p in m["packages"] if p["name"] == "rune"), None)
print(p["manifest_path"].rsplit("/", 1)[0] if p else "")')
for face in Inter-Regular.ttf Inter-Medium.ttf Inter-SemiBold.ttf; do
    if [[ -n $rune_dir && -f $rune_dir/assets/web/$face ]]; then
        cp "$rune_dir/assets/web/$face" "$staging/"
    fi
done

# Enumerate only this clean staging directory. wasm-bindgen's JS module names vary by build.
python3 - "$staging" "$ui_dir/web/sw.js" <<'PY'
import hashlib, json, pathlib, sys

root, worker = map(pathlib.Path, sys.argv[1:])
files = sorted(p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file())
assets = 'const files = ' + json.dumps(['./', *files]) + ';\n'
digest = hashlib.sha256(assets.encode())
for path in files:
    digest.update(hashlib.sha256((root / path).read_bytes()).digest())
version = "const version = '" + digest.hexdigest()[:16] + "';\n"
(root / 'sw.js').write_text(assets + version + worker.read_text())
PY

check_web_assets "$staging"
mkdir -p "$out"
rm -f "$out"/app.js "$out"/app_bg.wasm "$out"/index.html "$out"/icon.png "$out"/Inter-*.ttf
rm -rf "$out"/snippets
cp -R "$staging"/. "$out"/
size=$(wc -c < "$out/app_bg.wasm" | tr -d ' ')
echo "Built the web app in $out (app_bg.wasm: $((size / 1024)) KiB)"
