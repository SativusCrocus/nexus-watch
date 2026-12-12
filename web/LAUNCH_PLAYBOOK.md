# Nexus Watch pilot walkthrough

Use synthetic data throughout. Open the dashboard from the repository checkout.

1. Inspect the included Okta JSON. Show the difference between raw event counts and unique IP/day pairs. No online geolocation runs in this view.
2. Try the Germany to Spain preset in Simulator. Discuss when a gap between workdays should be counted. Compare the estimate with the evidence a reviewer would request.
3. Return to Overview. Search for Spain, choose Personal leave, then export a report. Confirm that the original days remain visible alongside the adjusted count.
4. Open Resources and preview the relevant notice draft. Ask local counsel to check the proposed data flow, including third-party IP lookups.
5. Run the separate CLI example in the README for a reproducible audit using the bundled fixtures.

## Before a live pilot

- Validate the rules with payroll and tax specialists. Assign owners to review disputes and retention.
- Verify secret handling, identity provider scopes, Worker bundling, D1 migrations, callback handling and log redaction in an isolated environment.
- Treat pricing as illustrative. Billing and live dashboard synchronisation are outside this demo.
