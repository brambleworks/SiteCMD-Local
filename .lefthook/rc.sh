#!/bin/sh

if [ "${0##*/}" = pre-push ]; then
  set +x
  # Lefthook skips its jobs when the checked-out branch has nothing to push, whatever Git is pushing.
  exec sh .lefthook/pre-push/public-tree.sh "$1" "$2"
fi
