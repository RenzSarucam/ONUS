#!/usr/bin/env node
// Verified operator authentication is required in every supported deployment.
// Preserve this legacy entrypoint as a safe refusal; never remove sign-in routes.
console.error('public-trim is no longer supported. Build the complete authenticated application with npm run build.')
process.exitCode = 1
