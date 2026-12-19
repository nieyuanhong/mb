#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: git-status.sh <repo_dir>" >&2
  exit 2
fi

repo_dir="$1"

case "$repo_dir" in
  ""|-*)
    echo "error: invalid repo directory: $repo_dir" >&2
    exit 2
    ;;
esac

if [ ! -d "$repo_dir" ]; then
  echo "error: directory does not exist: $repo_dir" >&2
  exit 2
fi

if [ ! -e "$repo_dir/.git" ]; then
  echo "error: not a git repository (missing .git): $repo_dir" >&2
  exit 2
fi

branch="$(git -C "$repo_dir" rev-parse --abbrev-ref HEAD)"
head_sha="$(git -C "$repo_dir" rev-parse --short HEAD)"

if [ -n "$(git -C "$repo_dir" status --porcelain)" ]; then
  dirty="dirty"
else
  dirty="clean"
fi

if upstream="$(git -C "$repo_dir" rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null)"; then
  counts="$(git -C "$repo_dir" rev-list --left-right --count "${upstream}...HEAD")"
  behind="$(printf '%s' "$counts" | awk '{print $1}')"
  ahead="$(printf '%s' "$counts" | awk '{print $2}')"
  sync_info="ahead=${ahead} behind=${behind} (${upstream})"
else
  sync_info="no-upstream"
fi

echo "branch: $branch"
echo "head: $head_sha"
echo "state: $dirty"
echo "sync: $sync_info"
