#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# The sync check of a vendored VOS verifier kit, as a consumer runs it
# (VOS's `docs/design/spaces-pallet.md` §3.1). Kept outside the kit, under
# the consumer's review (e.g. Kreivo's `scripts/vos-sync.sh`, CODEOWNERS),
# since a change to the kit could replace the kit's own tool: this one
# pins VOS's canonical repository, checks that the tag the kit's `VENDOR`
# names is the one the consumer expects and is there, takes the `vos-kit`
# tool's source from that tag, builds it `--locked` on the tag's own lock
# and runs it.
#
#   vos-sync.sh <kit directory> <expected tag> [<a local VOS clone>]
#
# The expected tag is the consumer's, kept outside the kit under the same
# review as this script (e.g. Kreivo's `scripts/vos-verifier.tag`), so a
# kit vendored at another tag, an older one before a fix among them, is
# refused, and a re-pin is a reviewed change outside the kit. VOS's tags
# are not signed: push access to VOS's canonical repository is what this
# check's trust rests on. The kit ships no lock file for its crates: the
# consumer's build resolves their dependencies on the consumer's own lock.
# Without a clone it clones VOS bare, without blobs, into a scratch
# directory under $VOS_SYNC_SCRATCH (default: $TMPDIR), removed after.
# Needs bash, git, tar and a Rust toolchain (cargo, 1.88 or later), which
# fetches the tool's dependencies from crates.io.
set -euo pipefail

VOS_URL="https://codeberg.org/Virto/VOS.git"
TOOL="proof/kit/tool"

fail() {
    echo "vos-sync: $*" >&2
    exit 1
}

[ $# -ge 2 ] && [ $# -le 3 ] || fail "usage: vos-sync.sh <kit directory> <expected tag> [<a local VOS clone>]"
kit=$1
expected=$2
[ -f "$kit/VENDOR" ] || fail "$kit has no VENDOR file"
tag=$(sed -n 's/^tag = "\(.*\)"$/\1/p' "$kit/VENDOR")
[[ "$tag" =~ ^[A-Za-z0-9._/][A-Za-z0-9._/-]*$ ]] || fail "VENDOR names no tag a kit is vendored from"
[ "$tag" = "$expected" ] || fail "VENDOR names tag $tag, expected $expected"

base=${VOS_SYNC_SCRATCH:-${TMPDIR:-/tmp}}
mkdir -p "$base"
scratch=$(mktemp -d "$base/vos-sync.XXXXXX")
trap 'rm -rf "$scratch"' EXIT

if [ $# -eq 3 ]; then
    repo=$3
else
    git clone --quiet --bare --filter=blob:none -- "$VOS_URL" "$scratch/vos.git"
    repo=$scratch/vos.git
fi
GIT_NO_LAZY_FETCH=1 git -C "$repo" rev-parse --verify --quiet "refs/tags/$tag^{commit}" >/dev/null \
    || fail "VOS holds no tag $tag"
mkdir "$scratch/tool"
git -C "$repo" archive "refs/tags/$tag" -- "$TOOL" | tar -x -C "$scratch/tool" \
    || fail "VOS's tag $tag has no $TOOL"
[ -f "$scratch/tool/$TOOL/Cargo.toml" ] || fail "VOS's tag $tag has no $TOOL"
# A target directory of its own, the tag's tool its one build: cargo keys a
# workspace root's build by its path relative to itself, so in a shared one
# a binary built from other sources (a kit's own tool) could pass as the
# tag's, fresh. The sync's own build of the tag's tool uses it too.
export CARGO_TARGET_DIR="$scratch/target" VOS_KIT_TARGET_DIR="$scratch/target"
# Built and run from the scratch directory, so no `.cargo/config.toml` of
# the consumer's tree (a build target, a source replacement) applies to
# the tool's build.
kit=$(cd "$kit" && pwd)
repo=$(cd "$repo" && pwd)
cd "$scratch"
cargo run --quiet --locked --manifest-path "$scratch/tool/$TOOL/Cargo.toml" -- \
    sync "$kit" --vos "$repo" --scratch "$scratch/work"
