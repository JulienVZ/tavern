#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The client core's `test-faults` feature (crash points, the gateway beside
# the sync engine) is for tests only: never in a build that ships (ADR 0019,
# task 10b). The shipped builds are the desktop client, built on its own
# (`pnpm tauri build`), and the server's image, which does not depend on the
# client core at all.
set -eu

features() {
  cargo tree --locked --package "$1" --edges features --target all \
    --invert tavern-client-core --prefix none
}

# Witness: the end-to-end tests enable it, and this search sees it there.
if ! features tavern-e2e-tests | grep -q '^tavern-client-core feature "test-faults"'; then
  echo "witness missing: the end-to-end tests do not show test-faults"
  exit 1
fi
echo "tavern-e2e-tests: test-faults found (witness)"

if features tavern-desktop | grep '^tavern-client-core feature "test-faults"'; then
  echo "the desktop client builds the client core with test-faults"
  exit 1
fi
echo "tavern-desktop: test-faults absent"

if cargo tree --locked --package tavern-server --target all --prefix none \
  | grep -q '^tavern-client-core '; then
  echo "the server depends on the client core"
  exit 1
fi
echo "tavern-server: no client core"
