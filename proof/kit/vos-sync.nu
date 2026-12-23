#!/usr/bin/env nu
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The sync check of a vendored VOS verifier kit, as a consumer runs it
# (VOS's `tools/kreivo/README.md` §2). Kept outside the kit, under
# the consumer's review (e.g. Kreivo's `scripts/vos-sync.nu`, CODEOWNERS),
# since a change to the kit could replace the kit's own tool: this one
# pins VOS's canonical repository, checks that the tag the kit's `VENDOR`
# names is the one the consumer expects and is there, takes the `vos-kit`
# tool's source from that tag, builds it `--locked` on the tag's own lock
# and runs it.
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
# Needs nu (0.116 or later), git, tar and a Rust toolchain (cargo, 1.88 or
# later), which fetches the tool's dependencies from crates.io.

const VOS_URL = "https://codeberg.org/Virto/VOS.git"
const TOOL = "proof/kit/tool"

# Written plainly: nu wraps an error's message at the terminal's width.
def refuse [why: string] {
    print --stderr $"vos-sync: ($why)"
    exit 1
}

# Checks a vendored VOS verifier kit against the tag it names.
def main [
    kit: path # the kit's directory
    expected: string # the tag it must be vendored from
    clone?: path # a local VOS clone, in place of VOS's repository
] {
    # From the caller's directory: the check changes its own.
    let kit = ($kit | path expand)
    let clone = if $clone != null { $clone | path expand }
    let vendor = ($kit | path join VENDOR)
    if ($vendor | path type) != "file" { refuse $"($kit) has no VENDOR file" }
    let tags = (open --raw $vendor | lines | parse --regex '^tag = "(?<tag>.*)"$' | get tag)
    if ($tags | length) != 1 or ($tags.0 !~ '^[A-Za-z0-9._/][A-Za-z0-9._/-]*$') {
        refuse "VENDOR names no tag a kit is vendored from"
    }
    let tag = $tags.0
    if $tag != $expected { refuse $"VENDOR names tag ($tag), expected ($expected)" }

    let base = ($env.VOS_SYNC_SCRATCH? | default --empty ($env.TMPDIR? | default --empty "/tmp") | path expand)
    mkdir $base
    let scratch = (mktemp --directory --tmpdir-path $base vos-sync.XXXXXX)
    let refusal = try { sync $kit $tag $clone $scratch } catch {|error| $error.msg } finally { rm --recursive --force $scratch }
    if $refusal != null { refuse $refusal }
}

# The kit against the tag by the tag's own tool, in `scratch`: why not, or
# nothing where they agree.
def sync [kit: path, tag: string, clone: any, scratch: path] {
    let repo = if $clone != null { $clone } else {
        let bare = ($scratch | path join vos.git)
        ^git clone --quiet --bare --filter=blob:none -- $VOS_URL $bare
        $bare
    }
    let found = (with-env { GIT_NO_LAZY_FETCH: "1" } {
        ^git -C $repo rev-parse --verify --quiet $"refs/tags/($tag)^{commit}" | complete
    })
    if $found.exit_code != 0 { return $"VOS holds no tag ($tag)" }
    let source = ($scratch | path join tool)
    mkdir $source
    let without = $"VOS's tag ($tag) has no ($TOOL)"
    try { ^git -C $repo archive $"refs/tags/($tag)" -- $TOOL | ^tar -x -C $source } catch { return $without }
    let manifest = ($source | path join $TOOL Cargo.toml)
    if not ($manifest | path exists) { return $without }
    # A target directory of its own, the tag's tool its one build: cargo keys
    # a workspace root's build by its path relative to itself, so in a shared
    # one a binary built from other sources (a kit's own tool) could pass as
    # the tag's, fresh. The sync's own build of the tag's tool uses it too.
    let target = ($scratch | path join target)
    # Built and run from the scratch directory, so no `.cargo/config.toml` of
    # the consumer's tree (a build target, a source replacement) applies to
    # the tool's build.
    cd $scratch
    with-env { CARGO_TARGET_DIR: $target, VOS_KIT_TARGET_DIR: $target } {
        ^cargo run --quiet --locked --manifest-path $manifest -- sync $kit --vos $repo --scratch ($scratch | path join work)
    }
    null
}
