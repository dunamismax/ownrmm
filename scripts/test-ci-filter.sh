#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/ci-filter.sh selects the jobs it should. It checks each rule
# on its own paths, that every file tracked in this repository has a rule,
# that every file the Rust sources embed starts the Rust jobs, and, in scratch
# repositories, that --base falls back to every job whenever the comparison
# cannot be trusted or cannot be made. It reads the working tree as it is, so
# another session's unfinished edits do not change what it proves. It runs
# offline in a few seconds, needs bash, git and perl, and CI runs it before it
# trusts the filter's answer.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILTER="$ROOT/scripts/ci-filter.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-ci-filter.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

cases=0
failures=0

# Turns three true/false words (rust, web, ops) into the filter's output on one line.
as_output() {
  local r w o
  read -r r w o <<< "$1"
  printf 'rust=%s web=%s ops=%s ' "$r" "$w" "$o"
}

# Expects the filter's answer for the given paths (the remaining arguments,
# one path each) to be `rust web ops`, written as three true/false words.
expect_jobs() {
  local label="$1" want="$2" got
  shift 2
  cases=$((cases + 1))
  got="$(printf '%s\n' "$@" | "$FILTER" 2> /dev/null | tr '\n' ' ')"
  want="$(as_output "$want")"
  if [[ "$got" == "$want" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: $want"
    echo "      got:    $got"
  fi
}

nothing="false false false"
everything="true true true"

# Prose: no job.
expect_jobs "prose at the root" "$nothing" README.md BUILD.md AGENTS.md CONTRIBUTING.md LICENSE
expect_jobs "docs, specs and the license ledger" "$nothing" docs/build-history.md docs/spec/protocol.md licenses/rust-crates.md
expect_jobs "a scoped manual inside a crate" "$nothing" crates/ownrmm-agent/AGENTS.md web/AGENTS.md
expect_jobs "no path at all" "$nothing" ""

# One area each.
expect_jobs "a crate source file" "true false false" crates/ownrmm-server/src/main.rs
expect_jobs "a crate manifest" "true false false" crates/ownrmm-db/Cargo.toml
expect_jobs "a migration" "true false false" crates/ownrmm-db/migrations/0001_tenants.sql
expect_jobs "the root manifest" "true false false" Cargo.toml
expect_jobs "the lockfile" "true false false" Cargo.lock
expect_jobs "the toolchain pin" "true false false" rust-toolchain.toml
expect_jobs "the formatter settings" "true false false" rustfmt.toml
expect_jobs "the root clippy settings" "true false false" clippy.toml
expect_jobs "a pure crate's clippy settings" "true false false" crates/ownrmm-policy/clippy.toml
expect_jobs "sqlx's offline metadata" "true false false" .sqlx/query-abc.json
expect_jobs "a console source file" "false true false" web/src/routes/+page.svelte
expect_jobs "the console's Node pin" "false true false" web/.node-version
expect_jobs "the console's lockfile" "false true false" web/pnpm-lock.yaml
expect_jobs "the public site" "false true false" site/src/routes/+page.svelte
expect_jobs "a repository script" "false false true" scripts/ci-filter.sh
expect_jobs "a deploy script" "false false true" deploy/update.sh
expect_jobs "an installer file" "false false true" installer/windows/install.ps1

# More than one area.
expect_jobs "the wire types reach both sides" "true true false" crates/ownrmm-proto/src/lib.rs
expect_jobs "the workspace check is run by the Rust gate" "true false true" scripts/check-workspace.sh
expect_jobs "the workspace check's own test" "true false true" scripts/test-check-workspace.sh
expect_jobs "the sqlx metadata check is run by the Rust gate" "true false true" scripts/sqlx-prepare.sh
expect_jobs "the installer of the tool it needs" "true false true" scripts/ci-install-sqlx-cli.sh
expect_jobs "sqlx's offline metadata" "true false false" .sqlx/query-0000.json
expect_jobs "a migration" "true false false" crates/ownrmm-db/migrations/0001_platform.sql
expect_jobs "the provisioning templates" "true false false" crates/ownrmm-db/provision/cluster.sql
# Files outside crates/ that Rust code embeds: a test in the crate compares
# each with the code, so the Rust gate answers for them too.
expect_jobs "the tenancy spec, whose permission table authz.rs embeds" "true false false" docs/spec/multi-tenancy.md
expect_jobs "the generated API types, which api.rs embeds" "true true false" web/src/lib/api/types.ts
expect_jobs "the console's header list, which headers.rs embeds" "true true false" web/scripts/lib/security-headers.js
expect_jobs "a spec no Rust code embeds is still prose" "$nothing" docs/spec/protocol.md
expect_jobs "areas add up across paths" "true true false" crates/ownrmm-cli/src/main.rs web/src/app.css README.md
expect_jobs "prose beside code does not hide the code" "false false true" BUILD.md scripts/ci-filter.sh docs/schema.md

# Everything.
expect_jobs "a workflow" "$everything" .github/workflows/ci.yml
expect_jobs "line-ending rules" "$everything" .gitattributes
expect_jobs "ignore rules" "$everything" .gitignore
expect_jobs "a new root file nobody classified" "$everything" Makefile
expect_jobs "a new directory nobody classified" "$everything" tools/thing.py
expect_jobs "prose in a directory nobody classified" "$everything" tools/README.md
expect_jobs "an unknown path beside prose" "$everything" README.md mystery/file

cases=$((cases + 1))
if [[ "$("$FILTER" --all 2> /dev/null | tr '\n' ' ')" == "rust=true web=true ops=true " ]]; then
  echo "ok    --all selects every job"
else
  failures=$((failures + 1))
  echo "FAIL  --all selects every job"
fi

cases=$((cases + 1))
if "$FILTER" --no-such-option < /dev/null > /dev/null 2>&1; then
  failures=$((failures + 1))
  echo "FAIL  an unknown argument is refused"
else
  echo "ok    an unknown argument is refused"
fi

# Every tracked file has a rule of its own, so nothing leans on the fallback.
cases=$((cases + 1))
unruled="$(git -C "$ROOT" ls-files | "$FILTER" --explain 2> /dev/null | awk -F '\t' '$1 == "unknown" { print $2 }')"
if [[ -z "$unruled" ]]; then
  echo "ok    every tracked file has a rule"
else
  failures=$((failures + 1))
  echo "FAIL  every tracked file has a rule; these have none:"
  printf '      %s\n' "${unruled//$'\n'/$'\n'      }"
fi

# --base, in a scratch repository. No git configuration is read or written
# beyond the scratch repository itself.
REPO="$SCRATCH/repo"
git_in() {
  local dir="$1"
  shift
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git -C "$dir" \
    -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false "$@"
}
commit_file() {
  local dir="$1" path="$2"
  mkdir -p "$dir/$(dirname "$path")"
  echo "$RANDOM" >> "$dir/$path"
  git_in "$dir" add -- "$path"
  git_in "$dir" commit --quiet -m "change $path"
  git_in "$dir" rev-parse HEAD
}

mkdir -p "$REPO"
git_in "$REPO" init --quiet --initial-branch=main
first="$(commit_file "$REPO" README.md)"

expect_base() {
  local label="$1" base="$2" want="$3" got
  cases=$((cases + 1))
  got="$(OWNRMM_WORKSPACE_ROOT="$REPO" "$FILTER" --base "$base" 2> /dev/null | tr '\n' ' ')"
  want="$(as_output "$want")"
  if [[ "$got" == "$want" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: $want"
    echo "      got:    $got"
  fi
}

expect_base "--base at HEAD: nothing changed" "$first" "$nothing"
second="$(commit_file "$REPO" docs/notes.md)"
expect_base "--base: a prose commit" "$first" "$nothing"
third="$(commit_file "$REPO" web/src/app.css)"
expect_base "--base: a web commit" "$second" "false true false"
expect_base "--base: several commits are read together" "$first" "false true false"
commit_file "$REPO" BUILD.md > /dev/null
expect_base "--base: a failing push is not forgotten by the prose push after it" "$second" "false true false"
expect_base "--base: prose since the last passing run" "$third" "$nothing"

git_in "$REPO" mv web/src/app.css docs/app.css
git_in "$REPO" commit --quiet -m "move a file out of web"
moved="$(git_in "$REPO" rev-parse HEAD)"
expect_base "--base: a file moved out of an area still counts for it" "$(git_in "$REPO" rev-parse "$moved~1")" "false true false"
added="$(commit_file "$REPO" crates/ownrmm-db/src/lib.rs)"
git_in "$REPO" rm --quiet crates/ownrmm-db/src/lib.rs
git_in "$REPO" commit --quiet -m "delete a source file"
expect_base "--base: a deleted source file counts" "$added" "true false false"

expect_base "--base: no earlier run" "" "$everything"
expect_base "--base: the all-zero id of a new branch" "0000000000000000000000000000000000000000" "$everything"
expect_base "--base: a branch name, not a commit id" "main" "$everything"
expect_base "--base: a revision expression, not a commit id" "HEAD~1" "$everything"
expect_base "--base: a commit this checkout does not have" "1234567890abcdef1234567890abcdef12345678" "$everything"

# A commit that is in the repository but not in HEAD's history, as after a force-push.
git_in "$REPO" checkout --quiet -b side "$first"
stray="$(commit_file "$REPO" docs/stray.md)"
git_in "$REPO" checkout --quiet main
expect_base "--base: a commit that is not an ancestor of HEAD" "$stray" "$everything"

# The comparison itself fails. The filter must then start every job, or fail:
# an answer that names a job it will not start would let a change through
# unchecked. Both commits are present and in order, so only the diff can fail.
expect_distrust() {
  local label="$1" repo="$2" base="$3" path_prefix="$4" got status=0
  cases=$((cases + 1))
  got="$(PATH="$path_prefix$PATH" OWNRMM_WORKSPACE_ROOT="$repo" "$FILTER" --base "$base" 2> "$SCRATCH/distrust.err" | tr '\n' ' ')" || status=$?
  # Every job for another reason (a base it refused before the diff) would
  # mean the fixture is wrong, and would prove nothing about a failed diff.
  if [[ "$status" -ne 0 ]] || { [[ "$got" == "$(as_output "$everything")" ]] && grep -q 'could not compare' "$SCRATCH/distrust.err"; }; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: every job because the comparison failed, or a failure"
    echo "      got:    $got(exit status $status)"
    sed 's/^/      said:   /' "$SCRATCH/distrust.err"
  fi
}

# A tree object is missing, as in a damaged or partial checkout. The only
# change since the base is prose, so a filter that read the failed diff as
# "nothing changed", or as what it listed before failing, would start no job.
BROKEN="$SCRATCH/broken"
cp -R "$REPO" "$BROKEN"
broken_base="$(git_in "$BROKEN" rev-parse HEAD)"
commit_file "$BROKEN" docs/later.md > /dev/null
tree="$(git_in "$BROKEN" rev-parse "$broken_base^{tree}")"
rm -f "$BROKEN/.git/objects/${tree:0:2}/${tree:2}"
cases=$((cases + 1))
if git_in "$BROKEN" diff --name-only "$broken_base" HEAD > /dev/null 2>&1; then
  failures=$((failures + 1))
  echo "FAIL  the fixture's diff fails (it did not: the next case proves nothing)"
else
  echo "ok    the fixture's diff fails"
fi
expect_distrust "--base: a diff that fails for a missing tree" "$BROKEN" "$broken_base" ""

# A git whose diff lists one prose path and then fails.
SHIM="$SCRATCH/shim"
mkdir -p "$SHIM"
cat > "$SHIM/git" << 'SHIM'
#!/usr/bin/env bash
for word in "$@"; do
  if [[ "$word" == diff ]]; then
    printf 'docs/half.md\0'
    echo "fatal: the diff failed on purpose" >&2
    exit 128
  fi
done
exec "$OWNRMM_TEST_REAL_GIT" "$@"
SHIM
chmod +x "$SHIM/git"
shim_base="$(git_in "$REPO" rev-parse HEAD~1)"
OWNRMM_TEST_REAL_GIT="$(command -v git)" \
  expect_distrust "--base: a diff that lists a path and then fails" "$REPO" "$shim_base" "$SHIM:"

# Every file that Rust code embeds starts the Rust jobs. A file compiled into
# a crate is that crate's input wherever it sits: authz.rs embeds a spec under
# docs/, which is prose to every other rule. The scan below reads the tracked
# Rust sources, so a file embedded tomorrow fails here until the filter has a
# rule for it.
#
# What the scan follows, and where each path starts:
#   include_str!, include_bytes!, include!            the directory of the source file
#   #[path = "..."]                                   the directory of the source file
#   sqlx's migrate! and query_file! family            the crate's directory
# It prints `file`, `dir` or `unreadable`, a tab, the path from the repository
# root, a tab, and where it was found. `unreadable` is an argument the scan
# cannot follow (not one plain string, or a path that leaves the repository);
# the test fails on it, since it cannot say what was embedded. An argument
# built from OUT_DIR is a build script's output, which is not tracked, and is
# skipped. A file that a test opens when it runs is not found: embed it.
SCAN="$SCRATCH/embedded.pl"
cat > "$SCAN" << 'PERL'
use strict;
use warnings;

my $root = shift @ARGV;
local $/ = "\0";
my @sources = <STDIN>;
chomp @sources;

sub parent {
  my ($path) = @_;
  return $path =~ m{^(.*)/[^/]*$} ? $1 : '';
}

# Joins a directory and a relative path, and returns nothing if the result
# is absolute or leaves the repository.
sub resolve {
  my ($dir, $path) = @_;
  return undef if $path =~ m{^/} || $path =~ m{\\} || $path eq '';
  my @parts;
  for my $part (split m{/+}, "$dir/$path") {
    next if $part eq '' || $part eq '.';
    if ($part eq '..') {
      return undef unless @parts;
      pop @parts;
      next;
    }
    push @parts, $part;
  }
  return @parts ? join('/', @parts) : undef;
}

sub crate_of {
  my ($source) = @_;
  my $dir = parent($source);
  while (1) {
    return $dir if -e ($dir eq '' ? "$root/Cargo.toml" : "$root/$dir/Cargo.toml");
    return undef if $dir eq '';
    $dir = parent($dir);
  }
}

my $macros = qr{include_str|include_bytes|include|migrate|query_file(?:_as|_scalar)?(?:_unchecked)?};

for my $source (sort @sources) {
  open(my $handle, '<', "$root/$source") or next;    # deleted in the working tree
  my $text = do { local $/; <$handle> };
  close $handle;
  next unless defined $text;

  my @found;    # [offset, kind of base, literal or undef, what was written]
  while ($text =~ m{\b($macros)\s*!\s*[(\[\{]}g) {
    my ($macro, $start, $end) = ($1, $-[0], $+[0]);
    my $rest = substr($text, $end, 400);
    my $base = $macro =~ /^include/ ? 'source' : 'crate';
    my $literal;
    if ($rest =~ /\A\s*"((?:[^"\\]|\\.)*)"\s*[,)\]\}]/s) {
      $literal = $1;
    } elsif ($rest =~ /\A\s*r(#*)"(.*?)"\1\s*[,)\]\}]/s) {
      $literal = $2;
    } elsif ($macro eq 'migrate' && $rest =~ /\A\s*[)\]\}]/) {
      $literal = './migrations';    # sqlx's default
    } else {
      my ($call) = $rest =~ /\A([^;]*)/;
      next if $call =~ /\bOUT_DIR\b/;
    }
    my ($written) = substr($text, $start, 120) =~ /\A([^\n]*)/;
    push @found, [$start, $base, $literal, $written, $macro eq 'migrate'];
  }
  while ($text =~ m{#!?\s*\[\s*(?:cfg_attr\s*\([^\]]*?,\s*)?path\s*=\s*"((?:[^"\\]|\\.)*)"}g) {
    my ($literal, $start) = ($1, $-[0]);
    my ($written) = substr($text, $start, 120) =~ /\A([^\n]*)/;
    push @found, [$start, 'source', $literal, $written, 0];
  }

  for my $entry (sort { $a->[0] <=> $b->[0] } @found) {
    my ($offset, $base, $literal, $written, $is_dir) = @$entry;
    my $line = 1 + (substr($text, 0, $offset) =~ tr/\n//);
    my $where = "$source:$line";
    my $dir = $base eq 'source' ? parent($source) : crate_of($source);
    my $path = defined $literal && defined $dir ? resolve($dir, $literal) : undef;
    if (!defined $path) {
      print "unreadable\t$written\t$where\n";
    } elsif ($is_dir || -d "$root/$path") {
      print "dir\t$path\t$where\n";
    } else {
      print "file\t$path\t$where\n";
    }
  }
}
PERL

embedded_in() {
  local root="$1"
  git -C "$root" ls-files -z -- '*.rs' | perl "$SCAN" "$root"
}

# Prints one line for each embedded file under the given root that would not
# start the Rust jobs, and for each embedding the scan cannot follow. For a
# directory it asks about every tracked file in it and about a new one.
embedded_without_rust() {
  local root="$1" kind path where candidates candidate rule
  while IFS=$'\t' read -r kind path where; do
    case "$kind" in
      unreadable)
        echo "$where: cannot tell what this embeds: $path"
        continue
        ;;
      file) candidates="$path" ;;
      dir) candidates="$(git -C "$root" ls-files -- "$path")"$'\n'"$path/a-new-file" ;;
      *)
        echo "$where: the scan printed a line this test does not know: $kind"
        continue
        ;;
    esac
    while IFS=$'\t' read -r rule candidate; do
      case " $rule " in
        *" rust "* | " everything ") ;;
        *) echo "$where embeds $candidate, which the filter calls '$rule'" ;;
      esac
    done < <(printf '%s\n' "$candidates" | "$FILTER" --explain 2> /dev/null)
  done < <(embedded_in "$root")
}

cases=$((cases + 1))
embedded="$(embedded_in "$ROOT")"
missing="$(embedded_without_rust "$ROOT")"
count="$(printf '%s' "$embedded" | grep -c . || true)"
if [[ "$count" -eq 0 ]]; then
  failures=$((failures + 1))
  echo "FAIL  every file Rust code embeds starts the Rust jobs: the scan found no embedded file, so it proves nothing"
elif [[ -z "$missing" ]]; then
  echo "ok    every file Rust code embeds starts the Rust jobs ($count found)"
else
  failures=$((failures + 1))
  echo "FAIL  every file Rust code embeds starts the Rust jobs; give each a rule in scripts/ci-filter.sh:"
  printf '      %s\n' "${missing//$'\n'/$'\n'      }"
fi

# The scan itself, in a scratch workspace: it must see each way of embedding,
# and report what the filter's rules do not send to the Rust jobs.
EMBED="$SCRATCH/embed"
mkdir -p "$EMBED/crates/a/src"
git_in "$EMBED" init --quiet --initial-branch=main
echo '[package]' > "$EMBED/crates/a/Cargo.toml"
cat > "$EMBED/crates/a/src/lib.rs" << 'RUST'
const VECTORS: &str = include_str!("vectors.txt");
const RAW: &str = include_str!(r"data/raw.txt");
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
static DEFAULT: sqlx::migrate::Migrator = sqlx::migrate!();
include!(concat!(env!("OUT_DIR"), "/generated.rs"));
// The word include_str! in a comment embeds nothing.
RUST
git_in "$EMBED" add -- crates

expect_text() {
  local label="$1" want="$2" got="$3"
  cases=$((cases + 1))
  if [[ "$got" == "$want" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: ${want//$'\n'/$'\n'              }"
    echo "      got:    ${got//$'\n'/$'\n'              }"
  fi
}

expect_text "the scan: a crate's own files, a raw string, migrations, and no build output" \
  "file crates/a/src/vectors.txt
file crates/a/src/data/raw.txt
dir crates/a/migrations
dir crates/a/migrations" \
  "$(embedded_in "$EMBED" | cut -f 1,2 | tr '\t' ' ')"
expect_text "a crate that embeds only its own files needs no rule" "" "$(embedded_without_rust "$EMBED")"

cat > "$EMBED/crates/a/src/outside.rs" << 'RUST'
const TABLE: &str = include_str!("../../../docs/table.md");
const LIST: &[u8] = include_bytes!(
    "../../../web/list.js"
);
include!("../../../scripts/shared.rs");
#[path = "../../../deploy/unit.rs"]
mod unit;
#[cfg_attr(test, path = "../../../installer/fake.rs")]
mod fake;
const QUERY: () = sqlx::query_file!("../../docs/query.sql", 1);
RUST
git_in "$EMBED" add -- crates
expect_text "the scan: each macro, an argument on its own line, and a module path" \
  "file docs/table.md
file web/list.js
file scripts/shared.rs
file deploy/unit.rs
file installer/fake.rs
file docs/query.sql" \
  "$(embedded_in "$EMBED" | grep 'outside\.rs:' | cut -f 1,2 | tr '\t' ' ')"
expect_text "an embedded file outside crates/ is reported until it has a rule" \
  "crates/a/src/outside.rs:1 embeds docs/table.md, which the filter calls 'prose'
crates/a/src/outside.rs:2 embeds web/list.js, which the filter calls 'web'
crates/a/src/outside.rs:5 embeds scripts/shared.rs, which the filter calls 'ops'
crates/a/src/outside.rs:6 embeds deploy/unit.rs, which the filter calls 'ops'
crates/a/src/outside.rs:8 embeds installer/fake.rs, which the filter calls 'ops'
crates/a/src/outside.rs:10 embeds docs/query.sql, which the filter calls 'prose'" \
  "$(embedded_without_rust "$EMBED")"

git_in "$EMBED" rm --quiet --cached -- crates/a/src/outside.rs
rm "$EMBED/crates/a/src/outside.rs"
mkdir -p "$EMBED/docs/migrations"
echo '-- a migration' > "$EMBED/docs/migrations/0001_first.sql"
echo 'static ELSEWHERE: sqlx::migrate::Migrator = sqlx::migrate!("../../docs/migrations");' > "$EMBED/crates/a/src/elsewhere.rs"
git_in "$EMBED" add -- crates docs
expect_text "an embedded directory answers for its files and for a new one" \
  "crates/a/src/elsewhere.rs:1 embeds docs/migrations/0001_first.sql, which the filter calls 'prose'
crates/a/src/elsewhere.rs:1 embeds docs/migrations/a-new-file, which the filter calls 'prose'" \
  "$(embedded_without_rust "$EMBED")"

git_in "$EMBED" rm --quiet --cached -- crates/a/src/elsewhere.rs
rm "$EMBED/crates/a/src/elsewhere.rs"
cat > "$EMBED/crates/a/src/odd.rs" << 'RUST'
const BUILT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/table.md"));
const ABOVE: &str = include_str!("../../../../above-the-repository.txt");
const ROOTED: &str = include_str!("/etc/hosts");
RUST
git_in "$EMBED" add -- crates
expect_text "an embedding the scan cannot follow is reported, not skipped" \
  "crates/a/src/odd.rs:1: cannot tell what this embeds: include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../docs/table.md\"));
crates/a/src/odd.rs:2: cannot tell what this embeds: include_str!(\"../../../../above-the-repository.txt\");
crates/a/src/odd.rs:3: cannot tell what this embeds: include_str!(\"/etc/hosts\");" \
  "$(embedded_without_rust "$EMBED")"

# A tracked source that is gone from the working tree, as another session's
# unfinished edit can leave it, is skipped and not an error.
rm "$EMBED/crates/a/src/odd.rs"
expect_text "a tracked source deleted from the working tree is skipped" "" "$(embedded_without_rust "$EMBED")"

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
