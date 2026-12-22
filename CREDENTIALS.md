# Credential handling

## SSH host keys and credentials

Generate fresh host keys per environment. Keep them, local user files and agent tokens outside Git. Never deploy a test host key. If a key has already been distributed, replace it and verify the new fingerprint out of band before clients reconnect. See docs/performance.md for the test environment.

## Local and CI checks

Install Gitleaks 8.28.0 and run git config --local core.hooksPath .githooks for staged checks. If the project uses other hooks, chain them. CI scans the checkout on pushes and pull requests, plus new commits when a baseline is available. A CI failure cannot revoke a credential or recall a push.
