#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: git-pull-ff.sh <repo_dir>" >&2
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

if [ -n "$(git -C "$repo_dir" status --porcelain)" ]; then
  echo "error: working tree is dirty; refusing pull" >&2
  exit 3
fi

exec git -C "$repo_dir" pull --ff-only
