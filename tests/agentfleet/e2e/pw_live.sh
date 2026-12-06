#!/bin/sh
# Runs inside the node container (see run_live_ui.ps1): install OS libraries for chromium (they do not persist between containers), run the live spec, print a compact result, keep the exit code.
npx playwright install-deps chromium > /tmp/deps.txt 2>&1
npx playwright test e2e/agent-fleet-live.spec.ts --reporter=list --workers=1 > /tmp/pw.txt 2>&1
rc=$?
grep -E '\[chromium\]|passed|failed|flaky|Error:|Locator:|Expected|Received|strict mode' /tmp/pw.txt | head -80
exit $rc
