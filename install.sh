#!/usr/bin/env bash
#
# Install pwforge as a single command.
#
#   ./install.sh                        -> ~/.local/bin/pwforge
#   sudo ./install.sh /usr/local/bin    -> system-wide
#   ./install.sh --force                -> replace an existing pwforge (backup kept)
#   ./install.sh --uninstall            -> remove ~/.local/bin/pwforge
#
set -euo pipefail

SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_FILE="$SOURCE_DIR/pwforge.py"

TARGET_DIR=""
FORCE=0
UNINSTALL=0

for arg in "$@"; do
    case "$arg" in
        --force) FORCE=1 ;;
        --uninstall) UNINSTALL=1 ;;
        -h|--help)
            echo "usage: ./install.sh [--force] [--uninstall] [TARGET_DIR]"
            exit 0 ;;
        -*)
            echo "install: unknown option $arg" >&2
            exit 2 ;;
        *)
            TARGET_DIR="$arg" ;;
    esac
done

TARGET_DIR="${TARGET_DIR:-$HOME/.local/bin}"
TARGET_FILE="$TARGET_DIR/pwforge"

if [[ "$UNINSTALL" -eq 1 ]]; then
    if [[ -f "$TARGET_FILE" ]]; then
        rm -f "$TARGET_FILE"
        echo "removed    $TARGET_FILE"
    else
        echo "nothing to remove in $TARGET_DIR"
    fi
    exit 0
fi

if [[ ! -f "$SOURCE_FILE" ]]; then
    echo "install: pwforge.py not found next to install.sh" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "install: python3 is required but was not found" >&2
    exit 1
fi

mkdir -p "$TARGET_DIR"

if [[ -e "$TARGET_FILE" ]]; then
    if cmp -s "$SOURCE_FILE" "$TARGET_FILE"; then
        echo "up to date $TARGET_FILE"
        exit 0
    fi
    if [[ "$FORCE" -ne 1 ]]; then
        echo "install: $TARGET_FILE already exists." >&2
        echo "         refusing to overwrite it." >&2
        echo "         re-run with --force to keep a backup and replace it." >&2
        exit 1
    fi
    BACKUP="$TARGET_FILE.bak-$(date +%Y%m%d-%H%M%S)"
    mv "$TARGET_FILE" "$BACKUP"
    echo "backed up  $BACKUP"
fi

install -m 0755 "$SOURCE_FILE" "$TARGET_FILE"
echo "installed  $TARGET_FILE"

case ":$PATH:" in
    *":$TARGET_DIR:"*)
        echo "run        pwforge" ;;
    *)
        echo
        echo "note: $TARGET_DIR is not on your PATH."
        echo "add this to ~/.bashrc or ~/.zshrc:"
        echo "  export PATH=\"$TARGET_DIR:\$PATH\""
        echo "then open a new terminal (or run: source ~/.bashrc)." ;;
esac
