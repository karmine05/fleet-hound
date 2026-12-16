#!/bin/sh
# Fleet Hound: remove one IDE extension from this host (macOS and Linux).
# One generic script: the server fills in the parameters below per run and
# sends it as a one-off Fleet script. Nothing is saved in Fleet.
#
# Stores:
#   vscode    VS Code-family editors (VS Code, Insiders, VSCodium, Cursor,
#             Windsurf/Devin, Trae, Antigravity, code-server, Kiro)
#   jetbrains JetBrains IDE plugins (directory or .jar under plugins/)
#   atom      Atom packages under ~/.atom/packages
EXT_ID='__EXT_ID__'
EXT_STORE='__EXT_STORE__'
BLOCK='__BLOCK__'
# Path prefix for tests only; always empty in production.
ROOT=''

OS=$(uname -s)
LOG=$(mktemp) || exit 1
ERR=$(mktemp) || exit 1
trap 'rm -f "$LOG" "$ERR"' EXIT
BLOCK_STATE='not_requested'

# One home directory per line: real users plus root.
homes() {
    if [ "$OS" = "Darwin" ]; then
        for h in "$ROOT"/Users/*; do
            [ -d "$h" ] && [ "${h##*/}" != "Shared" ] && printf '%s\n' "$h"
        done
        [ -d "$ROOT/var/root" ] && printf '%s\n' "$ROOT/var/root"
    else
        awk -F: '($3 >= 1000 || $3 == 0) && $6 != "" {print $6}' "$ROOT/etc/passwd" | sort -u |
            while IFS= read -r h; do
                [ -d "$ROOT$h" ] && printf '%s\n' "$ROOT$h"
            done
    fi
}

# These folders belong to users and this script runs as root, so a planted
# link must never steer a delete. True when no directory between home ($1) and
# the target ($2) is a symbolic link.
no_link_parents() {
    p=$(dirname "$2")
    while [ "$p" != "$1" ] && [ "$p" != "/" ] && [ "$p" != "." ]; do
        [ -L "$p" ] && return 1
        p=$(dirname "$p")
    done
    return 0
}

# Runs a command as uid $1, gid $2. Deleting as the folder's owner closes the
# check-then-delete race.
run_as() {
    uid=$1
    gid=$2
    shift 2
    if [ "$uid" = "$(id -u)" ]; then
        "$@"
    elif [ "$OS" = "Darwin" ]; then
        sudo -n -u "#$uid" "$@"
    elif command -v setpriv >/dev/null 2>&1; then
        setpriv --reuid="$uid" --regid="$gid" --clear-groups "$@"
    elif command -v runuser >/dev/null 2>&1; then
        runuser -u "$(id -nu "$uid")" -- "$@"
    else
        echo "cannot drop privileges to uid $uid"
        return 126
    fi
}

# remove_path HOME TARGET. rm -rf unlinks a link itself and never follows links
# inside the tree.
remove_path() {
    [ -e "$2" ] || [ -L "$2" ] || return 0
    if ! no_link_parents "$1" "$2"; then
        echo "skipped (symbolic link in path): $2"
        return 0
    fi
    if [ "$OS" = "Darwin" ]; then ids=$(stat -f '%u %g' "$1"); else ids=$(stat -c '%u %g' "$1"); fi
    # shellcheck disable=SC2086 # ids is "uid gid": two words on purpose
    if [ -n "$ids" ] && run_as $ids rm -rf -- "$2"; then
        printf '%s\n' "$2" >>"$LOG"
        echo "removed: $2"
    else
        printf '%s\n' "$2" >>"$ERR"
        echo "FAILED to remove: $2"
    fi
}

# Extensions directories of every VS Code-family editor, relative to a home.
vscode_extension_roots() {
    printf '%s\n' \
        .vscode/extensions .vscode-insiders/extensions .vscode-oss/extensions \
        .vscode-server/extensions .vscode-server-insiders/extensions \
        .vscodium/extensions .vscodium-server/extensions \
        .vscodium-insiders/extensions .vscodium-server-insiders/extensions \
        .cursor/extensions .cursor-server/extensions \
        .windsurf/extensions .windsurf-server/extensions .devin/extensions \
        .trae/extensions .trae-server/extensions .trae-cn/extensions \
        .antigravity/extensions .antigravity-ide/extensions .antigravity-server/extensions \
        .kiro/extensions .local/share/code-server/extensions
}

remove_vscode() {
    homes | while IFS= read -r home; do
        vscode_extension_roots | while IFS= read -r rel; do
            base="$home/$rel"
            [ -d "$base" ] && [ ! -L "$base" ] || continue
            # Extension folders are <publisher>.<name>-<version>[-<platform>].
            # A version starts with a digit, so acme.tool-* never matches
            # another extension named acme.tool-other.
            for dir in "$base/$EXT_ID" "$base/$EXT_ID"-[0-9]*; do
                [ -e "$dir" ] || [ -L "$dir" ] || continue
                leaf=${dir##*/}
                case "$leaf" in
                "$EXT_ID" | "$EXT_ID"-[0-9]*) remove_path "$home" "$dir" ;;
                esac
            done
        done
    done
}

# JetBrains plugin roots: <home>/Library/Application Support/JetBrains/<product>/plugins
# on macOS and ~/.local/share/JetBrains/<product>/plugins (or ~/.config) on Linux.
jetbrains_plugin_dirs() {
    if [ "$OS" = "Darwin" ]; then
        printf '%s\n' "$1/Library/Application Support/JetBrains"/*/plugins
    else
        printf '%s\n' "$1/.local/share/JetBrains"/*/plugins "$1/.config/JetBrains"/*/plugins
    fi
}

remove_jetbrains() {
    homes | while IFS= read -r home; do
        jetbrains_plugin_dirs "$home" | while IFS= read -r dir; do
            [ -d "$dir" ] && [ ! -L "$dir" ] || continue
            remove_path "$home" "$dir/$EXT_ID"
        done
    done
}

remove_atom() {
    homes | while IFS= read -r home; do
        remove_path "$home" "$home/.atom/packages/$EXT_ID"
    done
}

# VS Code enterprise policy: allowed-extensions map. Adding "<id>": false is
# always restrictive, so it never widens an existing allowlist; unknown keys
# are preserved.
block_vscode() {
    dir="$ROOT/etc/vscode"
    file="$dir/policy.json"
    mkdir -p "$dir" || { BLOCK_STATE='failed'; return; }
    if [ ! -f "$file" ]; then
        printf '{"AllowedExtensions":{"*":true,"%s":false}}\n' "$EXT_ID" >"$file.tmp" &&
            chmod 644 "$file.tmp" && mv "$file.tmp" "$file" &&
            BLOCK_STATE='written' || BLOCK_STATE='failed'
    elif command -v python3 >/dev/null 2>&1; then
        if python3 - "$file" "$EXT_ID" <<'PY'
import json, os, sys
path, ext = sys.argv[1], sys.argv[2]
with open(path) as f:
    doc = json.load(f)
if not isinstance(doc, dict):
    sys.exit(2)
allowed = doc.get("AllowedExtensions")
if allowed is None:
    allowed = {}
    doc["AllowedExtensions"] = allowed
if not isinstance(allowed, dict):
    sys.exit(2)
allowed[ext] = False
tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, path)
PY
        then
            BLOCK_STATE='written'
            echo "policy written: $file"
        else
            echo "block skipped: $file is not a VS Code policy object with an AllowedExtensions object"
            BLOCK_STATE='skipped_existing_policy'
        fi
    else
        echo "block skipped: $file exists and python3 is not available to merge it"
        BLOCK_STATE='skipped_existing_policy'
    fi
}

case "$EXT_STORE" in
vscode) remove_vscode ;;
jetbrains) remove_jetbrains ;;
atom) remove_atom ;;
*)
    echo "FH_RESULT=error"
    echo "unsupported store: $EXT_STORE"
    exit 2
    ;;
esac

if [ "$BLOCK" = "1" ]; then
    if [ "$EXT_STORE" != "vscode" ]; then
        BLOCK_STATE='unsupported_store'
    elif [ "$OS" = "Darwin" ]; then
        # A mandatory VS Code policy on macOS needs an MDM configuration
        # profile (com.microsoft.VSCode AllowedExtensions).
        BLOCK_STATE='unsupported_on_macos'
    else
        block_vscode
    fi
fi

removed=$(wc -l <"$LOG" | tr -d ' ')
failed=$(wc -l <"$ERR" | tr -d ' ')
echo "FH_REMOVED=$removed"
echo "FH_BLOCK=$BLOCK_STATE"
if [ "$failed" -gt 0 ]; then
    echo "FH_RESULT=error"
    exit 1
fi
if [ "$removed" -gt 0 ]; then
    echo "FH_RESULT=removed"
else
    echo "FH_RESULT=not_found"
fi
exit 0
