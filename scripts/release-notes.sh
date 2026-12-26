#!/usr/bin/env bash
# Prints the GitHub release notes of a version: its section of CHANGELOG.md,
# then how to install. Fails if the section is missing or empty.
# A pre-release (1.2.3-rc1) without a section of its own takes that of 1.2.3.
# usage: scripts/release-notes.sh X.Y.Z
set -euo pipefail
VER="${1:?usage: release-notes.sh X.Y.Z}"
VER="${VER#v}"
cd "$(dirname "$0")/.."

# GitHub shows each line end of a release body as a line break: the wrapped
# lines of a paragraph or a list item are joined (code blocks are not).
section() {
  awk -v ver="$1" '
    function flush() { if (buf != "") print buf; buf = "" }
    { sub(/\r$/, "") }
    /^## / { if (on) exit; on = ($2 == ver); next }
    !on { next }
    /^ *```/ { flush(); code = !code; print; next }
    code { print; next }
    /^ *$/ { flush(); print ""; next }
    /^ *([-*]|[0-9]+\.) / || /^#/ || /^ *\|/ { flush(); buf = $0; next }
    { if (buf == "") buf = $0; else { sub(/^ +/, ""); buf = buf " " $0 } }
    END { flush() }
  ' CHANGELOG.md
}

notes="$(section "$VER")"
[ -n "${notes//[[:space:]]/}" ] || notes="$(section "${VER%%-*}")"
[ -n "${notes//[[:space:]]/}" ] || { echo "CHANGELOG.md has no notes for $VER (## $VER)" >&2; exit 1; }

printf '%s\n' "$notes" | sed '/./,$!d'
cat <<'END'

---

**Install.** The builds are not code-signed. Windows: *More info > Run anyway*. macOS (Apple Silicon): the first launch is blocked; open *System Settings > Privacy & Security > Open Anyway*. More in the [README](https://github.com/0xRD/forhunt-viewer#install) and the [guide](https://github.com/0xRD/forhunt-viewer/blob/master/docs/GUIDE.md#install). `SHA256SUMS` has the SHA-256 of every file.
END
