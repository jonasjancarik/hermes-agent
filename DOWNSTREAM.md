# Hermes downstream 1.0.3

The release candidate branch `codex/svj-v1.0.3` starts at upstream `v1.0.3`
(0d1146454c1f98757ec420f14ab480c29dc8367e). The previous release
(2af6a6f59a2ddd1b9cd6b4f3e697e682185a2e4d) remains on its original branch.
Keep all deployment data, environment files and identifiers outside this public fork.

## Changes and migration

- Codex OAuth checks the persistent credential ID before and after pool fallback.
  A manual device-code row can reuse a peer's fresh token. Standard singleton
  force-refresh follows upstream behavior. Revoked grants still need sign-in.
- Enable the bundled dashboard_auth/cloudflare_access plugin behind Cloudflare
  Access. Set HERMES_CLOUDFLARE_ACCESS_DIRECT=1, HERMES_CLOUDFLARE_ACCESS_TEAM_DOMAIN
  (HTTPS team URL), HERMES_CLOUDFLARE_ACCESS_AUD (application audience) and
  HERMES_DASHBOARD_PUBLIC_URL (canonical HTTPS URL). Preserve Host and Origin.
  Each protected dashboard HTTP request needs a valid Cf-Access-Jwt-Assertion.
  The identity widget navigates to /cdn-cgi/access/logout to sign out.
- Keep upstream WhatsApp filtering and use its room setting for NO_REPLY.
  **Before activation**, merge the following into the existing private config
  for each approved group. Keep the existing allowlists, bridge_script,
  pairing data and other overrides. Leave direct messages at their default.

```yaml
platforms:
  whatsapp:
    channel_overrides:
      "<group-id>@g.us":
        allow_silence: true
```

## Verification and release

```sh
scripts/run_tests.sh tests/agent/test_pool_only_codex_refresh.py \
  tests/agent/test_credential_pool_codex_manual_refresh_race.py \
  tests/hermes_cli/test_cloudflare_access_direct.py \
  tests/hermes_cli/test_dashboard_auth_middleware.py \
  tests/gateway/test_room_allow_silence.py tests/gateway/test_gateway_silence_tokens.py
node --test scripts/whatsapp-bridge/allowlist.test.mjs
test -z "$(git status --porcelain)" || exit 1
revision=$(git rev-parse HEAD)
docker build --platform linux/amd64 -f Dockerfile.downstream \
  --build-arg FORK_REVISION="$revision" -t "hermes-downstream:$revision" .
```

The pinned official amd64 image provides the sealed runtime, dependencies and TUI.
The build overlays the changed Python modules, installs the locked WhatsApp bridge
and builds the dashboard from source. Review the COPY list and image digest
with every update. The deployment overrides the upstream entrypoint to run the
dashboard and gateway separately as UID 1000. Verify the image label and
/opt/hermes/.fork-revision against the exact published commit. Back up persistent
data and retain the prior image and config before a separate deployment.
