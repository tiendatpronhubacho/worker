#!/usr/bin/env bash
# Developer-only bootstrap. Never include .agents in the iOS target or Worker bundle.
set -Eeuo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "ERROR: Run this script from inside a Git repository." >&2
  exit 1
}
cd "$ROOT_DIR"

PROFILE="ui"
WITH_PYTHON=0
WITH_BROWSERS=0
for arg in "$@"; do
  case "$arg" in
    --profile=ui) PROFILE="ui" ;;
    --profile=skills) PROFILE="skills" ;;
    --with-python) WITH_PYTHON=1 ;;
    --with-browsers) WITH_BROWSERS=1 ;;
    -h|--help)
      echo "Usage: bash setup.sh [--profile=ui|skills] [--with-python] [--with-browsers]"
      exit 0
      ;;
    *) echo "ERROR: Unknown option: $arg" >&2; exit 2 ;;
  esac
done

command -v git >/dev/null 2>&1 || { echo "ERROR: git is required." >&2; exit 1; }

add_submodule() {
  local repo="$1"
  local name="$2"
  local path=".agents/external/$name"

  if git config -f .gitmodules --get-regexp '^submodule\..*\.path$' 2>/dev/null |
      awk -v p="$path" '$2 == p { found=1 } END { exit !found }'; then
    echo "SKIP already registered: $path"
    return
  fi
  if [[ -e "$ROOT_DIR/$path" ]]; then
    echo "ERROR: $path exists but is not registered as a submodule; refusing overwrite." >&2
    exit 1
  fi
  mkdir -p "$(dirname "$ROOT_DIR/$path")"
  echo "ADD $repo -> $path"
  git -c protocol.version=2 submodule add --depth 1 "https://github.com/$repo.git" "$path"
}

# The two profiles contain only skill-oriented repositories. Reference-only and
# excluded entries in REPOSITORY_MANIFEST.json are intentionally never installed.
if [[ "$PROFILE" == "ui" ]]; then
  add_submodule "pbakaus/impeccable" "impeccable"
  add_submodule "leonxlnx/taste-skill" "taste-skill"
  add_submodule "nextlevelbuilder/ui-ux-pro-max-skill" "ui-ux-pro-max-skill"
  add_submodule "greensock/gsap-skills" "gsap-skills"
  add_submodule "abi/screenshot-to-code" "screenshot-to-code"
else
  add_submodule "pbakaus/impeccable" "impeccable"
  add_submodule "leonxlnx/taste-skill" "taste-skill"
  add_submodule "nextlevelbuilder/ui-ux-pro-max-skill" "ui-ux-pro-max-skill"
  add_submodule "greensock/gsap-skills" "gsap-skills"
  add_submodule "abi/screenshot-to-code" "screenshot-to-code"
  add_submodule "msitarzewski/agency-agents" "agency-agents"
  add_submodule "affaan-m/ecc" "ecc"
  add_submodule "mattpocock/skills" "mattpocock-skills"
  add_submodule "obra/superpowers" "superpowers"
  add_submodule "addyosmani/agent-skills" "addyosmani-agent-skills"
  add_submodule "juliusbrussee/caveman" "caveman"
  add_submodule "vercel-labs/skills" "vercel-skills"
fi

git submodule update --init --depth 1

TOOLING_DIR="$ROOT_DIR/.agents/skills/frontend-tooling"
if [[ -f "$TOOLING_DIR/package.json" ]]; then
  command -v npm >/dev/null 2>&1 || { echo "ERROR: npm is required." >&2; exit 1; }
  npm install --prefix "$TOOLING_DIR"
fi

if [[ "$WITH_PYTHON" -eq 1 ]]; then
  command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required." >&2; exit 1; }
  command -v poetry >/dev/null 2>&1 || {
    python3 -m pip install --user poetry
    export PATH="$HOME/.local/bin:$PATH"
  }
  poetry --directory "$ROOT_DIR/.agents/external/screenshot-to-code/backend" install --only main
fi

if [[ "$WITH_BROWSERS" -eq 1 ]]; then
  PLAYWRIGHT_BIN="$TOOLING_DIR/node_modules/.bin/playwright"
  [[ -x "$PLAYWRIGHT_BIN" ]] || { echo "ERROR: Install frontend tooling first." >&2; exit 1; }
  "$PLAYWRIGHT_BIN" install chromium
fi

echo "Bootstrap finished: $PROFILE"
echo "Review .gitmodules and upstream commit pins before committing."
echo "This script does not install reference-only or excluded projects."
