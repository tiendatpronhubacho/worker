#!/usr/bin/env bash
# Install Group 1 (Frontend & UI/UX) as external Git submodules and tooling.
# Upstream source stays in its own Git repository; this project tracks only submodule pointers.
set -Eeuo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "ERROR: Run this script from inside a Git repository." >&2
  exit 1
}
cd "$ROOT_DIR"

WITH_PYTHON=0
WITH_BROWSERS=0
for arg in "$@"; do
  case "$arg" in
    --with-python) WITH_PYTHON=1 ;;
    --with-browsers) WITH_BROWSERS=1 ;;
    -h|--help)
      cat <<'HELP'
Usage: ./setup.sh [--with-python] [--with-browsers]

Default:
  - Add Group 1 upstream repositories as shallow Git submodules under .agents/external/
  - Install the local frontend tooling package (GSAP + Playwright Test)

Optional:
  --with-python    Install screenshot-to-code backend dependencies using Poetry.
                   This may download a substantial Python dependency set.
  --with-browsers  Download Playwright Chromium browser binaries.

The script does not execute upstream install scripts or postinstall commands beyond
the package manager's normal dependency installation. Review upstream code before use.
HELP
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

command -v git >/dev/null 2>&1 || { echo "ERROR: git is required." >&2; exit 1; }

add_submodule() {
  local repo="$1"
  local path="$2"

  if git -C "$ROOT_DIR" config -f .gitmodules --get-regexp "^submodule\\..*\\.path$" 2>/dev/null \
      | awk -v p="$path" '$2 == p { found=1 } END { exit !found }'; then
    echo "SKIP: already registered: $path"
    return
  fi

  if [[ -e "$ROOT_DIR/$path" ]]; then
    echo "ERROR: $path exists but is not registered as the expected submodule." >&2
    echo "Move or inspect it manually; refusing to overwrite." >&2
    exit 1
  fi

  mkdir -p "$(dirname "$ROOT_DIR/$path")"
  echo "ADD: $repo -> $path"
  git -C "$ROOT_DIR" -c protocol.version=2 submodule add --depth 1 "$repo" "$path"
}

echo "== Group 1: external skill repositories =="
add_submodule "https://github.com/pbakaus/impeccable.git" ".agents/external/impeccable"
add_submodule "https://github.com/Leonxlnx/taste-skill.git" ".agents/external/taste-skill"
add_submodule "https://github.com/nextlevelbuilder/ui-ux-pro-max-skill.git" ".agents/external/ui-ux-pro-max-skill"
add_submodule "https://github.com/greensock/gsap-skills.git" ".agents/external/gsap-skills"
add_submodule "https://github.com/abi/screenshot-to-code.git" ".agents/external/screenshot-to-code"

git submodule update --init --depth 1 -- \
  .agents/external/impeccable \
  .agents/external/taste-skill \
  .agents/external/ui-ux-pro-max-skill \
  .agents/external/gsap-skills \
  .agents/external/screenshot-to-code

echo "== Install JavaScript tooling =="
TOOLING_DIR="$ROOT_DIR/.agents/skills/frontend-tooling"
if [[ ! -f "$TOOLING_DIR/package.json" ]]; then
  echo "ERROR: Missing $TOOLING_DIR/package.json" >&2
  exit 1
fi
command -v npm >/dev/null 2>&1 || { echo "ERROR: npm is required for frontend tooling." >&2; exit 1; }
npm install --prefix "$TOOLING_DIR"

if [[ "$WITH_PYTHON" -eq 1 ]]; then
  echo "== Install screenshot-to-code Python backend dependencies =="
  command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required." >&2; exit 1; }
  command -v poetry >/dev/null 2>&1 || {
    python3 -m pip install --user poetry
    export PATH="$HOME/.local/bin:$PATH"
  }
  poetry --directory "$ROOT_DIR/.agents/external/screenshot-to-code/backend" install --only main
else
  echo "INFO: Python backend dependencies were not installed."
  echo "      Re-run with --with-python only if you intend to run screenshot-to-code."
fi

if [[ "$WITH_BROWSERS" -eq 1 ]]; then
  echo "== Install Playwright Chromium =="
  PLAYWRIGHT_BIN="$TOOLING_DIR/node_modules/.bin/playwright"
  [[ -x "$PLAYWRIGHT_BIN" ]] || { echo "ERROR: Playwright binary not found; npm install may have failed." >&2; exit 1; }
  "$PLAYWRIGHT_BIN" install chromium
fi

echo
echo "Setup completed."
echo "Review .gitmodules and the submodule commit pins before committing."
echo "External upstream repositories are not relicensed by the root LICENSE."
