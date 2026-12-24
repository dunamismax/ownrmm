#!/usr/bin/env perl
# Keeps Cargo's target/ under a size limit.
#
#   scripts/trim-target.pl                  trims when target/ is over the limit
#   scripts/trim-target.pl --dry-run        says what it would delete, and deletes nothing
#   scripts/trim-target.pl --limit-gb 20    another limit (default 30, or OWNRMM_TARGET_LIMIT_GB)
#   scripts/trim-target.pl --wait-min 25    waits up to 25 minutes for a moment without a build
#   scripts/trim-target.pl --target DIR     another folder than this repository's target/
#
# Cargo never deletes an old build. Each selection of packages and features, each profile and each changed
# dependency leaves another copy of our crates behind. Over the limit, this deletes the copies of our own crates
# that were compiled longest ago, until target/ is at two thirds of it. Other people's crates stay, because they
# are small and slow to build, unless they are over 30 days old. What a later build needs, Cargo compiles again.
#
# It holds Cargo's own locks while it deletes, and does nothing while a build or one of its tests runs.

use strict;
use warnings;
use Cwd qw(abs_path);
use Fcntl qw(:flock);
use File::Basename qw(dirname);
use File::Find qw(find);
use File::Path qw(remove_tree);
use Getopt::Long qw(GetOptions);

use constant GB       => 1024**3;
use constant KEEP_S   => 60 * 60;            # never delete what was written in the last hour
use constant OTHERS_S => 30 * 24 * 60 * 60;  # age at which other people's crates go too

my $limit_gb = $ENV{OWNRMM_TARGET_LIMIT_GB} // 30;
my $target   = dirname(abs_path($0)) . '/../target';
my $wait_min = 0;
my $dry_run  = 0;
GetOptions('limit-gb=f' => \$limit_gb, 'wait-min=f' => \$wait_min, 'target=s' => \$target, 'dry-run' => \$dry_run) && !@ARGV
    or die "usage: $0 [--dry-run] [--limit-gb N] [--wait-min N] [--target DIR]\n";
$limit_gb > 0 or die "the limit must be more than 0\n";

if (!-d $target) { say_line('there is no target folder'); exit 0; }
$target = abs_path($target);
# Cargo marks its folder with this file. Without it, this is not a build folder, and nothing here is ours to delete.
-f "$target/CACHEDIR.TAG" or die "$target is not a Cargo target folder: it has no CACHEDIR.TAG\n";

sub say_line {
    my @t = localtime;
    printf "%04d-%02d-%02d %02d:%02d  %s\n", $t[5] + 1900, $t[4] + 1, @t[ 3, 2, 1 ], $_[0];
    return;
}

# Every file under a path, as [inode, bytes on disk, links, time written]. A build may delete files meanwhile.
sub files_under {
    my ($path) = @_;
    my @files;
    find({ no_chdir => 1, wanted => sub {
        my @s = lstat $_;
        push @files, [ "$s[0]:$s[1]", ($s[12] // 0) * 512, $s[3], $s[9] ] if @s && !-d _;
    } }, $path);
    return @files;
}

sub size_of {
    my %seen;
    my $bytes = 0;
    for my $file (@_) { $bytes += $file->[1] unless $seen{ $file->[0] }++; }
    return $bytes;
}

my $before = size_of(files_under($target));
if ($before <= $limit_gb * GB) {
    say_line(sprintf 'target/ has %.1f GB, under the limit of %g GB', $before / GB, $limit_gb);
    exit 0;
}

# The folders that Cargo builds into: target/<profile> and target/<platform>/<profile>.
my @profiles = grep { -d "$_/deps" && -d "$_/.fingerprint" } glob "'$target'/* '$target'/*/*";

# What runs now, or nothing once this holds Cargo's own locks. While it has them, a new build waits.
my @locks;
sub busy {
    @locks = ();
    for my $file (map { glob "'$_'/.cargo*lock" } @profiles) {
        open my $lock, '+<', $file or die "cannot open $file: $!\n";
        return 'A build' if !flock $lock, LOCK_EX | LOCK_NB;
        push @locks, $lock;
    }
    # `cargo test` gives the locks back before it starts the programs in deps/ that it built, one after the other.
    # A program directly in target/<profile>/ can go on: this never deletes one of those.
    open my $ps, '-|', 'ps', '-axo', 'comm=' or die "cannot run ps: $!\n";
    my @running = grep { m{(?:^|/)(?:cargo|rustc)$|^\Q$target\E/.+/deps/} } map { s/\s+$//r } <$ps>;
    close $ps or die "ps failed\n";
    return $running[0];
}
if (!$dry_run) {
    my $until = time + $wait_min * 60;
    while (my $what = busy()) {
        @locks = ();
        if (time >= $until) {
            say_line(sprintf 'target/ has %.1f GB. %s is running, so nothing was deleted', $before / GB, $what);
            exit 0;
        }
        sleep 3;
    }
}

# One entry for each compiled copy of a crate: all its paths carry the same 16 digits.
my %copies;
for my $profile (@profiles) {
    my %ours;    # Cargo compiles only the workspace's own crates incrementally
    for my $path (glob "'$profile'/incremental/*") {
        my ($name) = $path =~ m{/([^/]+)-[^-/]+$} or next;
        $ours{$name} = 1;
        $copies{$path} = { paths => [$path], ours => 1 };
    }
    for my $path (glob "'$profile'/deps/* '$profile'/examples/* '$profile'/build/* '$profile'/.fingerprint/*") {
        my ($name, $hash) = $path =~ m{/([^/]+)-([0-9a-f]{16})(?:\.[^/]*)?$} or next;
        my $copy = $copies{"$profile $hash"} //= { paths => [], ours => 0 };
        push @{ $copy->{paths} }, $path;
        $name =~ tr/-/_/;
        $copy->{ours} = 1 if $ours{$name} || $ours{ $name =~ s/^lib//r };
    }
}

my $now = time;
for my $copy (values %copies) {
    $copy->{files} = [ map { files_under($_) } @{ $copy->{paths} } ];
    $copy->{written} = 0;
    for my $file (@{ $copy->{files} }) { $copy->{written} = $file->[3] if $file->[3] > $copy->{written}; }
}
my @old = sort { $a->{written} <=> $b->{written} }
    grep { my $age = $now - $_->{written}; $age > ($_->{ours} ? KEEP_S : OTHERS_S) } values %copies;

# An object file is often linked into two copies, and its space is free once both have gone.
my ($freed, $gone, %unlinked) = (0, 0);
my $goal = $before - $limit_gb * GB * 2 / 3;
for my $copy (@old) {
    last if $freed >= $goal;
    for my $file (@{ $copy->{files} }) {
        my ($inode, $bytes, $links) = @$file;
        $freed += $bytes if ++$unlinked{$inode} == $links;
    }
    $gone++;
    next if $dry_run;
    # The fingerprint first: without it Cargo builds the copy again, also if this is interrupted.
    for my $path (sort { ($b =~ m{/\.fingerprint/}) <=> ($a =~ m{/\.fingerprint/}) } @{ $copy->{paths} }) {
        remove_tree($path, { error => \my $errors });
        die "cannot delete $path: " . join(', ', map { values %$_ } @$errors) . "\n" if @$errors;
    }
}
say_line(sprintf '%s %d old builds of %d and %.1f GB: target/ had %.1f GB and %s %.1f GB (limit %g GB)',
    $dry_run ? 'would delete' : 'deleted', $gone, scalar keys %copies, $freed / GB, $before / GB,
    $dry_run ? 'would have' : 'has', ($before - $freed) / GB, $limit_gb);
