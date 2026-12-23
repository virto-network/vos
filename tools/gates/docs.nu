# The docs' checks (`just doc-check`), from the repository's root. Fails when
# - a path `proof/SECURITY.md` names (in backticks, braces expanded), but
#   those in other trees (`foreign`), is no file or directory under the
#   proving stack's directories (`stack`) or the root, nor the end of one
#   under them (the doc gives some relative to their crate's);
# - a Rust source on a production check path (`audited`) is named by
#   `proof/SECURITY.md` neither by its path, nor by a directory of its
#   crate, nor by a name no other file under the stack has, and is no
#   test's, vector's or harness's (`unaudited`): its trust boundary places
#   every production crate;
# - a fuzz target of `proof/fuzz` goes unnamed in `proof/SECURITY.md`;
# - a relative link of a tracked Markdown doc names no path;
# - a system chip (`agent/system-chips`) has no README of its own;
# - a doc gives `proof/fixtures/wrap.proof` another length than the
#   file's, or no doc says "`wrap.proof` is N bytes";
# - an `olanod/stwo` revision a tracked file names is not the root
#   manifest's pin, or `proof/SECURITY.md` records no audit at it;
# - a label of `docs/design/light-node.md` (an attack or a failure it
#   answers: A4, B8) is not listed in its §8 with the sections that name it.

# The proving stack's directory, which `proof/SECURITY.md`'s paths are
# relative to, and the machine's, which holds the kit's anchor and
# Poseidon2.
const stack = [proof pvm]

# The first components of the paths `proof/SECURITY.md` names in other
# trees: Stwo's files (its panic table) and the tests' build directory.
const foreign = [air pcs vcs_lifted target]

# The Rust sources on a production check path, from the root: the
# verifier kit's five crates, the JAM statements service, the device
# verifier, the segment's native verifier and the column derives.
const audited = [pvm/anchor/src proof/statement/src proof/wrap-verifier/src
    proof/recursion-air/src pvm/poseidon2/src proof/statement/service/src proof/device/src
    proof/prover/src/standalone.rs proof/prover/derive/src]
# Of those, the tests', the vectors' and the harnesses' files.
const unaudited = [pvm/anchor/src/suite.rs pvm/anchor/src/tests.rs pvm/anchor/src/vectors.rs
    proof/statement/src/fixtures.rs]

# `a/{b,c}.rs` as `a/b.rs` and `a/c.rs`.
def expand [token: string]: nothing -> list<string> {
    let found = ($token | parse -r '^(?P<head>[^{]*)\{(?P<parts>[^{}]*)\}(?P<tail>.*)$')
    if ($found | is-empty) { return [$token] }
    let at = $found.0
    $at.parts | split row ',' | each {|part| expand $"($at.head)($part)($at.tail)" } | flatten
}

# `path` from the root, `..` resolved.
def normal [path: string]: nothing -> string {
    $env.PWD | path join $path | path expand --no-symlink | path relative-to $env.PWD
}

def audit [] {
    let under = ($stack | each {|dir| glob $"($dir)/**/*" --exclude ['**/target/**'] } | flatten
        | path relative-to $env.PWD)
    let tokens = (open --raw proof/SECURITY.md
        | parse -r '`(?P<t>[A-Za-z0-9_.{},/-]+\.(?:rs|md|toml|sh)|[A-Za-z0-9_.{},/-]+/)`'
        | get t | each {|token| expand $token } | flatten | uniq)
    # Where a token may name a path: under each of the stack's directories,
    # and from the root.
    let at = {|token| $stack ++ [.] | each {|base| normal ($base | path join $token) } }
    let missing = ($tokens | where {|path| ($path | str contains '/') and ($path | path split | first) not-in $foreign and not (
        (do $at $path | any {|candidate| $candidate | path exists })
        or ($under | any {|known| ($known | str ends-with $"/($path | str trim -r -c '/')") }))
    } | each {|path| $"proof/SECURITY.md names ($path), which does not exist" })
    # A crate's directory: the nearest holding a manifest.
    let crate = {|file| mut dir = ($file | path dirname)
        while not ($dir | path join Cargo.toml | path exists) { $dir = ($dir | path dirname) }
        $dir }
    let files = ($audited | each {|entry| if ($entry | path type) == file { [$entry] } else {
        glob $"($entry)/**/*.rs" --exclude ['**/target/**'] | path relative-to $env.PWD } } | flatten | uniq)
    if ($files | is-empty) { return ['no Rust source on the production check paths: `audited` names none'] }
    let named = ($files | where {|file| $file in $unaudited or ($tokens | any {|path|
        if ($path | str ends-with '/') {
            do $at $path | any {|dir| ($dir | path exists) and ($file | str starts-with $"($dir)/") and ($dir | str starts-with (do $crate $file)) }
        } else if ($path | str contains '/') {
            $file in (do $at $path) or ($file | str ends-with $"/($path)")
        } else {
            ($file | path basename) == $path and ($under | where {|known| ($known | path basename) == $path } | length) == 1
        } }) })
    $missing ++ ($files | where {|file| $file not-in $named }
        | each {|file| $"proof/SECURITY.md does not name ($file), on a production check path" })
}

def fuzz_targets [] {
    let security = (open --raw proof/SECURITY.md)
    open proof/fuzz/Cargo.toml | get bin.name | where {|target| not ($security | str contains $"`($target)`") }
        | each {|target| $"proof/SECURITY.md names no fuzz target ($target)" }
}

def links [docs: list<string>] {
    # The tracked files and their directories: a link resolves in a clone.
    let tracked = (git ls-files | lines)
    let known = ($tracked ++ ($tracked | each {|file| let parts = ($file | path split | drop 1)
        $parts | enumerate | each {|at| $parts | first ($at.index + 1) | path join } } | flatten) | uniq)
    $docs | each {|doc| open --raw $doc | str replace -a -r '(?s)```.*?```' ''
        | lines | each {|line| $line | str replace -a -r '`[^`]*`' ''
            | parse -r '\[[^\]]*\]\((?P<target>[^()\s]+)(?:\s+"[^"]*")?\)' | get target } | flatten
        | where {|target| not ($target =~ '^([a-z][a-z0-9+.-]*:|#)') }
        | each {|target| let path = ($target | split row '#' | first)
            let resolved = if ($path | str starts-with '/') { $path | str substring 1.. } else {
                $doc | path dirname | path join $path }
            let normal = (try { $resolved | path expand --no-symlink | path relative-to $env.PWD } catch { $resolved })
            if $normal in $known { null } else { $"($doc): links ($target), which is no tracked path" } }
    } | flatten
}

# A newcomer reads what a system chip is for in its README.
def chip_readmes [] {
    let tracked = (git ls-files agent/system-chips | lines)
    let chips = ($tracked | parse -r '^(?P<dir>agent/system-chips/[^/]+)/Cargo\.toml$' | get dir)
    $chips | where {|dir| $"($dir)/README.md" not-in $tracked } | each {|dir| $"($dir) has no README.md" }
}

def wrap_length [docs: list<string>] {
    let length = (ls proof/fixtures/wrap.proof | get size.0 | into int)
    let said = ($docs | each {|doc| open --raw $doc
        | parse -r '`wrap\.proof`\s+is\s+(?P<n>\d{1,3}(?:,\d{3})*)\s+bytes' | get n
        | each {|n| { doc: $doc, n: ($n | str replace -a ',' '' | into int) } } } | flatten)
    let given = ($docs | each {|doc| open --raw $doc | lines | enumerate | where {|row| $row.item | str contains 'wrap.proof' }
        | each {|row| $row.item | parse -r '\b(?P<n>\d{1,3}(?:,\d{3})+|\d{4,}) ?(?:bytes|B)\b' | get n
            | each {|n| { doc: $"($doc):($row.index + 1)", n: ($n | str replace -a ',' '' | into int) } } } | flatten } | flatten)
    let none = if ($said | is-empty) { [$"no doc says \"`wrap.proof` is ($length) bytes\": the check holds nothing"] } else { [] }
    $none ++ ($said ++ $given | where n != $length | each {|row| $"($row.doc): gives wrap.proof ($row.n) bytes, the file has ($length)" })
}

def stwo_pin [] {
    let pin = (open Cargo.toml | get workspace.dependencies.stwo.rev)
    let moved = (git grep -n 'olanod/stwo' | lines | each {|line|
        $line | parse -r '(?:rev ?= ?"?|\?rev=|/blob/|olanod/stwo at `|pin `)(?P<rev>[0-9a-f]{7,40})' | get rev
        | where {|rev| not ($pin | str starts-with $rev) } | each {|rev| $"($line | split row ':' | first 2 | str join ':'): names olanod/stwo at ($rev), the pin is ($pin)" }
    } | flatten)
    let audited = (open --raw proof/SECURITY.md | parse -r "audited at the fork's revision `(?P<rev>[0-9a-f]{8,40})`" | get rev)
    $moved ++ (if ($audited | is-empty) or ($audited | any {|rev| not ($pin | str starts-with $rev) }) {
        [$"proof/SECURITY.md records no audit of Stwo's verify path at the pin ($pin | str substring 0..7)"] } else { [] })
}

def labels [] {
    let doc = 'docs/design/light-node.md'
    let sections = (open --raw $doc | split row --regex '\n#{2,3} ' | each {|text|
        let number = ($text | parse -r '^(?P<n>\d+(?:\.\d+)?)\.? ' | get n)
        if ($number | is-empty) { null } else { { number: $number.0, text: $text } } })
    let named = ($sections | where number != '8' | each {|section| $section.text
        | parse -r '(?:^|[^A-Za-z0-9′])(?P<label>[ABCDFGHL][1-9][0-9]?)(?![A-Za-z0-9])' | get label | uniq
        | each {|label| $"($label) in §($section.number)" } } | flatten)
    let listed = ($sections | where number == '8' | get text | str join | lines
        | parse -r '^\| (?P<label>[A-Z]\d+) \| [^|]+ \| (?P<at>[^|]+) \|$'
        | each {|row| $row.at | split row ', ' | each {|at| $"($row.label) in ($at)" } } | flatten)
    if ($listed | is-empty) { return [$"($doc): §8 lists no label"] }
    (($named | where {|at| $at not-in $listed } | each {|at| $"($doc): names ($at), which §8 does not list" })
        ++ ($listed | where {|at| $at not-in $named } | each {|at| $"($doc): §8 lists ($at), which does not name it" }))
}

def main [] {
    let docs = (git ls-files '*.md' | lines)
    let failures = (audit) ++ (fuzz_targets) ++ (links $docs) ++ (chip_readmes) ++ (wrap_length $docs) ++ (stwo_pin) ++ (labels)
    for failure in $failures { print -e $failure }
    if ($failures | is-not-empty) { error make --unspanned { msg: $"($failures | length) docs failures" } }
    print "SECURITY.md's paths exist and place every production crate and name every fuzz target, every relative link resolves, every system chip has a README, the docs give wrap.proof its length, every copy of the Stwo pin is the root's, the light node's labels are listed where they are named"
}
