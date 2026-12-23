#!/usr/bin/env bash
# Every check, the same on a laptop and in CI: types, tests, and what the package would ship, packed from a tree with no build in it.
set -euo pipefail
cd "$(dirname "$0")/.."
npm run typecheck
npm test
# Packing builds the package first (prepack), so a release packed on a fresh machine holds the code: the list must have it.
rm -rf dist
packed=$(npm pack --dry-run --json)
for file in dist/index.js dist/index.d.ts dist/app.js dist/backbone.js dist/key-chain.js dist/sps2.js dist/chunked.js dist/pieces.js dist/patient.js dist/deposits.js dist/dropbox-key.js; do
  grep -q "\"path\": \"$file\"" <<<"$packed" || { echo "the package would not hold $file"; exit 1; }
done
echo "the package holds its code and its types"
