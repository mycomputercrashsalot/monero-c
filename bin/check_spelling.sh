#!/usr/bin/env bash
# Checks git files with codespell, using the workspace cSpell.words as its ignore list. The version is read from the spelling workflow.
#
#   ./bin/check_spelling.sh        reports the typos, and fails when there are some
#   ./bin/check_spelling.sh -w     fixes the ones that have a single correction
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
workflow="$root/.github/workflows/spelling.yml"

version=$(sed -n 's/^ *CODESPELL_VERSION: *//p' "$workflow")
if [ -z "$version" ]; then
    echo "Could not read the version of codespell from $workflow" >&2
    exit 1
fi

venv="$root/.cache/codespell-$version"
if [ ! -x "$venv/bin/codespell" ]; then
    rm -rf "$venv"
    python3 -m venv "$venv"
    "$venv/bin/pip" install --quiet --disable-pip-version-check "codespell==$version"
fi

workspace_words=$(python3 - "$root/.vscode/settings.json" <<'PY'
import json
import re
import sys

settings_path = sys.argv[1]
with open(settings_path, encoding="utf-8") as settings_file:
    settings = settings_file.read()

match = re.search(r'"cSpell\.words"\s*:\s*(\[[^\]]*\])', settings)
if match is None:
    print(f"Could not read cSpell.words from {settings_path}", file=sys.stderr)
    sys.exit(1)

words = json.loads(match.group(1))
if not words or not all(isinstance(word, str) and "," not in word for word in words):
    print(f"cSpell.words must contain comma-free words in {settings_path}", file=sys.stderr)
    sys.exit(1)

print(",".join(words))
PY
)

# the files of git, without the submodules, without the vendored upstream trees (liboqs,
# liboqs-sig, pqclean: their spelling is upstream's and the pins stay byte-identical), and
# without what the build and the tests leave around
cd "$root"
git ls-files -z | grep -zv '^external/\|^src/utils/liboqs/\|^src/utils/liboqs-sig/\|^src/utils/pqclean/' | xargs -0 "$venv/bin/codespell" "--ignore-words-list=$workspace_words" "$@"
# codespell says nothing when it finds none
echo "codespell $version: no typos"
