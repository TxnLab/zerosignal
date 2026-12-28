#!/usr/bin/env bash
# Runs release.sh against a scratch repo and a bare "remote", with fake gh, npm, go and
# curl. A pushed go/ tag can't be moved and a Discord post is public, so the guards on
# both are pinned here; on the real repo they would only ever be met once.
#
# Usage: release.test.sh [path/to/release.sh]
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
script=${1:-$here/release.sh}
[ -f "$script" ] || { echo "no script at $script" >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/release-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
fails=0

mkdir -p "$work/bin"
printf '#!/bin/sh\nexit 0\n' >"$work/bin/gh"
# What is live is whatever has a file in $work/live, and curl records what it was
# given instead of posting it. Like the real one, it reports an HTTP error only when
# asked to.
mkdir -p "$work/live"
cat >"$work/bin/npm" <<EOF
#!/bin/sh
[ -z "\$DISCORD_WEBHOOK_TOKEN" ] || touch "$work/leaked"
f=\$(echo "\$2" | tr / _)
[ -f "$work/live/\$f" ] || exit 1
echo "\${2##*@}"
EOF
cat >"$work/bin/go" <<EOF
#!/bin/sh
[ -f "$work/live/go" ] || exit 1
echo "\$3"
EOF
cat >"$work/bin/curl" <<EOF
#!/bin/sh
echo "\$*" >"$work/curl.args"
while [ \$# -gt 0 ]; do [ "\$1" = -K ] && cat "\$2" >"$work/curl.config"; shift; done
cat >"$work/curl.body"
[ ! -f "$work/discord-down" ] || ! grep -q -e --fail-with-body "$work/curl.args"
EOF
chmod +x "$work"/bin/*
unset DISCORD_WEBHOOK_ID DISCORD_WEBHOOK_TOKEN
export PATH="$work/bin:$PATH" YES=1 REMOTE=origin
export GIT_AUTHOR_NAME=t GIT_COMMITTER_NAME=t
export GIT_AUTHOR_EMAIL=t@users.noreply.github.com GIT_COMMITTER_EMAIL=t@users.noreply.github.com

check() { # check <name> <pass|fail> <command...>
  local name=$1 want=$2 got
  shift 2
  if "$@" >"$work/out" 2>&1; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    printf 'ok       %-40s want=%s\n' "$name" "$want"
  else
    printf 'FAIL     %-40s want=%s got=%s\n' "$name" "$want" "$got"
    sed 's/^/         | /' "$work/out"
    fails=$((fails + 1))
  fi
}
expect() { # expect <name> <condition...>
  if "${@:2}"; then printf 'ok       %s\n' "$1"; else printf 'FAIL     %s\n' "$1"; fails=$((fails + 1)); fi
}

# A repo shaped like this one at 0.1.0, released as go/ts/sdk v0.1.0.
git init -q -b main "$work/seed"
cd "$work/seed" || exit 2
mkdir -p ts sdk scripts
printf '{\n    "name": "@txnlab/zs-proto",\n    "version": "0.1.0"\n}\n' >ts/package.json
printf '{\n    "name": "@txnlab/zerosignal",\n    "version": "0.1.0",\n    "dependencies": {"@txnlab/zs-proto": "workspace:*"}\n}\n' >sdk/package.json
printf '# log\n\n### a change (unreleased)\n\ntext (unreleased)\n\n### older (0.1.0)\n' >CHANGELOG.md
cp "$here/check-lockstep.sh" scripts/
cp "$script" scripts/release.sh
git add -A && git commit -qm "ts, sdk: 0.1.0"
git tag go/v0.1.0 && git tag ts/v0.1.0 && git tag sdk/v0.1.0
git clone -q --bare "$work/seed" "$work/remote.git"
git clone -q "$work/remote.git" "$work/repo"
cd "$work/repo" || exit 2
rel=./scripts/release.sh
merge() { git -C "$work/remote.git" update-ref refs/heads/main "refs/heads/$1"; }
remote_tag() { git -C "$work/remote.git" rev-parse --verify --quiet "refs/tags/$1^{commit}"; }
later_commit() { # adds a commit on the remote's main, as another merged PR would
  git -C "$work/seed" fetch -q "$work/remote.git" main && git -C "$work/seed" reset -q --hard FETCH_HEAD
  echo "$1" >>"$work/seed/notes" && git -C "$work/seed" add notes && git -C "$work/seed" commit -qm "$1"
  git -C "$work/seed" push -q "$work/remote.git" HEAD:main
}

check "prepare refuses a version not above main" fail $rel prepare 0.1.0
check "prepare refuses a lower version" fail $rel prepare 0.0.9
check "prepare refuses a leading zero" fail $rel prepare 0.02.0
# More than a Discord post holds, and older than the changes looked for below.
for i in $(seq 60); do
  git -C "$work/seed" commit -q --allow-empty -m "zs: older change $i, with a title about as long as the ones this repo's pull requests have"
done
git -C "$work/seed" push -q "$work/remote.git" HEAD:main
later_commit "zs: a fix in this release (#7)"
later_commit "tee: trust a node; ts, sdk: 0.1.9 (#8)"
later_commit "build(deps-dev): bump vite (#9)"
later_commit "ZeroSignal SDK 0.1.8 (#10)"
later_commit "ZeroSignal SDK 0.1.7: trust another node (#11)"
check "prepare 0.2.0" pass $rel prepare 0.2.0
expect "both package.json files say 0.2.0" grep -q '"version": "0.2.0"' ts/package.json
expect "sdk/package.json says 0.2.0" grep -q '"version": "0.2.0"' sdk/package.json
expect "the ### heading is relabelled" grep -q '^### a change (0.2.0)$' CHANGELOG.md
expect "prose saying (unreleased) is left alone" grep -q '^text (unreleased)$' CHANGELOG.md
expect "the branch is on the remote" test -n "$(git -C "$work/remote.git" rev-parse --verify --quiet refs/heads/release/v0.2.0)"
check "prepare refuses a branch that exists" fail $rel prepare 0.2.0

check "tag before the merge pushes nothing" pass $rel tag
expect "no 0.2.0 tag before the merge" test -z "$(remote_tag go/v0.2.0)"

merge release/v0.2.0
version_commit=$(git -C "$work/remote.git" rev-parse main)
later_commit "a PR merged after the release PR"
check "tag after a later merge" pass $rel tag
for t in go/v0.2.0 ts/v0.2.0 sdk/v0.2.0; do
  expect "$t is on the version commit, not main's tip" test "$(remote_tag $t)" = "$version_commit"
done
check "tag again is a no-op" pass $rel tag

# Nothing is posted until all three can be installed. The packages go live one
# approval at a time, so each state on the way is a refusal.
mkdir -p go
live=("$work/live/go" "$work/live/@txnlab_zs-proto@0.2.0" "$work/live/@txnlab_zerosignal@0.2.0")
touch "${live[@]}"
check "announce refuses without the webhook" fail $rel announce 0.2.0
printf 'DISCORD_WEBHOOK_ID=42\nDISCORD_WEBHOOK_TOKEN=s3cret\n' >.env.release
for f in "${live[@]}"; do
  rm "$f"
  check "announce refuses without ${f##*/}" fail $rel announce 0.2.0
  touch "$f"
done
check "announce posts nothing without a yes" fail env YES= $rel announce 0.2.0 </dev/null
expect "none of those reached Discord" test ! -e "$work/curl.args"
check "announce, with main's version" pass $rel announce
expect "it goes to the webhook" grep -q 'webhooks/42/s3cret' "$work/curl.config"
expect "the token is not in curl's arguments" test -z "$(grep s3cret "$work/curl.args")"
posted=$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).embeds[0].description' "$work/curl.body")
says() { [[ $posted == *"$1"* ]]; }
silent_on() { ! says "$1"; }
expect "it names the version" says "ZeroSignal SDK v0.2.0"
expect "it lists a change, linked to its PR" says "- zs: a fix in this release ([#7](https://github.com/TxnLab/zerosignal/pull/7))"
expect "it drops the version bump from another PR's title" says "- tee: trust a node ([#8]("
expect "it leaves out the version commit" silent_on "ts, sdk:"
expect "nor one titled by its PR" silent_on "SDK 0.1.8"
expect "it keeps what such a title goes on to say" says "- trust another node ([#11]("
expect "it cuts a long list short" says "more"$'\n'
expect "it fits Discord's 4096 characters" test "${#posted}" -le 4096
expect "it leaves out dependency bumps" silent_on "bump vite"
expect "it leaves out what merged after the release" silent_on "merged after the release PR"
expect "it links the changes since the last release" says "/compare/go/v0.1.0...go/v0.2.0"
check "announce, with a webhook in the environment" pass env DISCORD_WEBHOOK_ID=7 DISCORD_WEBHOOK_TOKEN=t3st $rel announce 0.2.0
expect "it wins over .env.release" grep -q 'webhooks/7/t3st' "$work/curl.config"
expect "and npm never sees the token" test ! -e "$work/leaked"
touch "$work/discord-down"
check "announce fails when Discord refuses the post" fail $rel announce 0.2.0

# An annotated tag at the right commit counts as present: ls-remote names the tag
# object unless asked for its peeled ^{} line.
git -C "$work/remote.git" tag -d ts/v0.2.0 >/dev/null
git -C "$work/remote.git" tag -a -m note ts/v0.2.0 "$version_commit"
git tag -d ts/v0.2.0 >/dev/null
check "an annotated tag at the right commit" pass $rel tag

# A tag already on another commit stops everything.
check "prepare 0.3.0" pass $rel prepare 0.3.0
merge release/v0.3.0
git -C "$work/remote.git" tag go/v0.3.0 "$version_commit"
check "tag refuses a go tag on another commit" fail $rel tag
expect "and pushes nothing" test -z "$(remote_tag ts/v0.3.0)"

if [ "$fails" -gt 0 ]; then echo "release.test.sh: $fails failed" >&2; exit 1; fi
