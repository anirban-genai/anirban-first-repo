# Vendored Kyverno policies

Pod Security Standards (Baseline + Restricted), copied unmodified from
https://github.com/kyverno/policies, branch `release-1.20`,
commit `3a7e5e95cb2e19c91e928dbc232a5c182903fe53`, directory `pod-security-vpol/`.

Matches kyverno CLI v1.20.0 (pinned in the workflow). Vendored rather than
downloaded at run time so the policy set is reviewable in this repo and can't
change underneath a PR. scan.py refuses to run if fewer policies load than are
listed here, so a missing file fails closed instead of passing silently.

To update: bump the CLI version, re-copy the folder from the matching
release branch, and update the commit above.
