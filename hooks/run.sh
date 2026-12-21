#!/bin/sh
set -eu
cd "$CLAUDE_PLUGIN_ROOT"
if [ -x ./klinex ]; then
    exec ./klinex
fi
if ! go run . 2>/dev/null; then
    echo 'Klinex failed to start. Check the Go installation and build the plugin.' >&2
    exit 2
fi
