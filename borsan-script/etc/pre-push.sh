#!/bin/bash

set -e

echo "Running BorSan pre-push hook..."

GIT_ROOT=$(git rev-parse --show-toplevel)
cd "$GIT_ROOT"

echo "Running xb ci..."
./xb ci < /dev/tty

echo "Finished running BorSan pre-push hook"
