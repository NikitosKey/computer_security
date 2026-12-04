#!/bin/sh
set -eu

printf 'System: %s\n' "$(uname -sm)"
missing=0
for tool in git python3 ssh curl; do
    if path=$(command -v "$tool"); then
        printf 'OK  %-8s %s\n' "$tool" "$path"
    else
        printf 'Missing: %s\n' "$tool"
        missing=1
    fi
done

for tool in opencode cc tcpdump; do
    if path=$(command -v "$tool"); then
        printf 'OK  %-8s %s\n' "$tool" "$path"
    else
        printf 'Optional: %s\n' "$tool"
    fi
done

exit "$missing"
