#!/bin/sh
# Zero-sibling check: with this repository and nothing else from Bulletproof (no conductor, no bpcd,
# no other plugin, bulletproof-compliance not pip-installed), the plugin as the catalog installs it
# turns a build's own evidence into the control-mapped report, and says what is missing when there
# is no evidence. Needs only sh, git and Python 3.12+, plus network access to the Python package
# index for bpc's pinned dependencies. CI runs it on a clean runner (.github/workflows/compliance.yml,
# job zero-sibling); it runs the same way on a laptop:  sh tools/zero_sibling_report_check.sh
set -eu

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/bpc-zero-sibling.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
fail() {
  printf 'zero-sibling: FAIL: %s\n' "$*" >&2
  exit 1
}

for tool in bpc bpcd bpc-hook; do
  if command -v "$tool" >/dev/null 2>&1; then
    fail "$tool is already on PATH ($(command -v "$tool")); run this where bulletproof-compliance is not installed"
  fi
done

tag=$(awk '$1 == "tag" { print $2; exit }' "$repo_root/plugin/bpc.lock")
[ -n "$tag" ] || fail "plugin/bpc.lock names no tag"

# 1. The plugin as the catalog installs it: the plugin/ directory alone.
plugin="$work/plugins/cache/bulletproof/bulletproof-compliance/$tag"
mkdir -p "$(dirname -- "$plugin")"
cp -R "$repo_root/plugin" "$plugin"

# 2. The release the lock pins, served from a local repository: this tree's source at the lock's tag.
#    (On GitHub that tag holds the released tree; a pull request's tree is not released yet.)
release="$work/release"
mkdir -p "$release"
(cd "$repo_root" && git ls-files -z -- pyproject.toml deploy/constraints.txt src) \
  | (cd "$repo_root" && xargs -0 tar cf -) | (cd "$release" && tar xf -)
git -C "$release" init -q
git -C "$release" -c user.name=ci -c user.email=ci@example.invalid -c commit.gpgsign=false add -A
git -C "$release" -c user.name=ci -c user.email=ci@example.invalid -c commit.gpgsign=false commit -q -m release
git -C "$release" -c tag.gpgsign=false tag "$tag"

export HOME="$work/home" XDG_DATA_HOME="$work/data" BPC_BOOTSTRAP_REPOSITORY="file://$release"
mkdir -p "$HOME"
golden="$repo_root/tests/buildreport/golden/sample-build.md"
sample="$repo_root/tests/buildreport/fixtures/sample-build"

# 3. First use: the launcher fetches the pinned tag, checks its digest, installs, and makes the report.
"$plugin/bin/bpc" report --build 7d0c4c1e-2b7a-4f7e-9a51-3f7f1e0a9b42 --path "$sample" --out "$work/report.md" \
  2>"$work/first.err" || { cat "$work/first.err" >&2; fail "the first run did not make the report"; }
grep -q 'matches the pinned sha256' "$work/first.err" || fail "the first run did not check the pinned digest"
diff -u "$golden" "$work/report.md" || fail "the report differs from the committed golden"
echo "zero-sibling: first run installed bpc from the pinned tag and wrote the report; it matches the golden"

# 4. Later runs start bpc directly: no install output.
"$plugin/bin/bpc" report --path "$sample" --format json --out "$work/report.json" 2>"$work/second.err"
if grep -q 'first use' "$work/second.err"; then fail "the second run installed again"; fi
echo "zero-sibling: second run started bpc directly"

# 5. No evidence: exit 3 and a list of what is missing.
mkdir -p "$work/empty-project"
set +e
"$plugin/bin/bpc" report --build b-404 --path "$work/empty-project" 2>"$work/missing.err"
status=$?
set -e
[ "$status" -eq 3 ] || { cat "$work/missing.err" >&2; fail "no evidence exited $status, not 3"; }
grep -q 'no conductor evidence found for build b-404' "$work/missing.err" || fail "no evidence message missing"
grep -q 'conductor-state.json: written by the conductor while it builds (missing)' "$work/missing.err" \
  || fail "the missing list does not name conductor-state.json"
echo "zero-sibling: an empty project exits 3 and lists what is missing:"
sed 's/^/  | /' "$work/missing.err"
echo "zero-sibling: PASS"
