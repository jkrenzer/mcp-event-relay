# AuthPlane v0.2.4 compatibility fixture

Current acceptance policy: require the token isolation invariant described in the final checkpoint below. The historical repeated-resource refusal test and proxy are retained for comparison only.

## Run the offline gate

From the checkout, run `python -m tools.authplane_claims_fixture` and `python check.py` with the project interpreter. The fixture injects synthetic introspection responses into the real Relay OAuth and HTTP code and checks whether dispatch occurs. It has no provider startup or network code.

## Provider artifact gate

The [official v0.2.4 release assets](https://github.com/AuthPlane/authserver/releases/expanded_assets/v0.2.4) list the Linux amd64 archive SHA-256 below and publish the detached checksum signature and certificate. The [tagged release workflow](https://github.com/AuthPlane/authserver/blob/v0.2.4/.github/workflows/release.yml) and [GoReleaser configuration](https://github.com/AuthPlane/authserver/blob/v0.2.4/.goreleaser.yml) establish the expected keyless signing identity on the version tag. This checkpoint verified the published metadata and workflow. The cryptographic check against the actual artifacts remains a prerequisite to execution.

After approval, obtain exactly the four named release assets from that release in disposable storage. From that directory verify with trusted Cosign, then compare the verified checksum entry and archive digest to the published SHA-256.

```sh
set -eu
cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity https://github.com/AuthPlane/authserver/.github/workflows/release.yml@refs/tags/v0.2.4 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
digest=35eb96366fef2bb5533b426550aad04277853dbbcff9576be7832358d197c795
archive=authserver_0.2.4_linux_amd64.tar.gz
awk -v name="$archive" -v hash="$digest" '$1 == hash && $2 == name { count++ } END { exit count != 1 }' checksums.txt
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --strict
```

All three commands must succeed before extraction and execution. This route pins the binary archive and uses the published binary directly.

AuthPlane authserver is licensed under the [upstream GNU AGPL v3](https://github.com/AuthPlane/authserver/blob/v0.2.4/LICENSE).

## Local exchange procedure for a later approved run

1. Start the verified artifact in a disposable Linux network namespace with loopback only, no published ports and temporary SQLite and signing state. Keep admin on private loopback. Use a temporary trusted CA and exact HTTPS names, with test-only name/address binding and normal hostname verification. Use fresh synthetic credentials supplied privately at runtime. Disable external federation, broker/token exchange, XAA and CIMD. Set DCR to `admin_only`, enable introspection and verify anonymous registration is rejected before continuing. Use the released [HTTP API](https://github.com/AuthPlane/authserver/blob/v0.2.4/docs/reference/http-api.md) and [configuration reference](https://docs.authplane.ai/reference/configuration/).
2. Preregister a public authorization-code browser client with exact callback `https://client.fixture.invalid/callback` and a separate confidential client for Basic introspection. Create exactly two Mint resources with distinct HTTPS URLs, `https://relay.fixture.invalid/mcp` and `https://other.fixture.invalid/mcp`. Register scope `relay:events` for the Relay resource and issue tokens for at most 600 seconds. Bind the returned confidential OAuth client ID to Relay using `policy.runtime.client_ids` (admin runtime-client add), and leave the foreign list empty. Verify the persisted lists by ID. Do not equate any resource slug with an OAuth client ID. Use one fresh synthetic local user. [Runtime client binding](https://docs.authplane.ai/guides/runtime-client-binding/)
3. At `/oauth/authorize`, set response_type=code, the browser client ID, exact redirect, scope, exact Relay resource, fresh state and a fresh S256 challenge. Complete synthetic login and consent in the namespace. Stop at the redirect and verify exact callback, state and issuer. POST to `/oauth/token` with grant_type=authorization_code, code, client_id, exact redirect, verifier and the same exact resource. Repeat with fresh transactions to reject a changed redirect, wrong verifier and unregistered resource. Separately substitute the registered foreign resource only at token exchange with a code granted for Relay. Require exchange refusal. Never reuse a code across attempts.
4. Mint a second token by independently authorizing the foreign resource for the browser client. Authenticate to `/oauth/introspect` using Basic with the dedicated Relay client. The Relay token must be active and yield its own issuer, exact audience, required scope, synthetic subject, issue time and expiry. The [v0.2.4 response type](https://pkg.go.dev/github.com/authplane/authserver%40v0.2.4/internal/ports/input#IntrospectResponse) uses a string aud and optional integer iat and exp. The [tagged handler](https://github.com/AuthPlane/authserver/blob/v0.2.4/internal/services/introspection.go#L297-L339) fills those timestamps and returns only the first audience. Independently validate the access token signature using the fixture issuer JWKS and an approved verifier, then check the full audience is a singleton. Send repeated resource parameters referencing both configured resources in a fresh transaction and require no multi-audience token be minted. If one is minted, the introspection response alone cannot establish exact audience and the current integration fails the gate. The foreign token must be inactive. Revoke the Relay token through the issuing client and require inactive on recheck. Keep codes, verifiers, raw tokens, secrets and responses out of logs.
5. Exercise the Relay HTTP initialize path with the exact returned introspection responses and a mapping for the expected synthetic subject. Use a test-only loopback transport or inject the recorded claims in memory. Assert that the positive request alone reaches dispatch. Missing issuer, wrong or multiple audiences, wrong scope, unknown subject and expired or inactive claims must fail before dispatch. Preserve provider fields as returned. Missing claims or a policy failure are a compatibility failure.
6. Stop the named fixture, securely discard temporary state and retain only stage names, status, pass/fail and measurements. No provider exchange has been run for this checkpoint.

## Measurements

For the selected platform record compressed image layer bytes from its manifest separately from unpacked size. Measure startup from process launch to the first successful loopback discovery and readiness checks with a fresh SQLite directory, three times. Record idle and peak load cgroup memory, sampling during 60 seconds of idle and a separate 60-second run at five introspections per second. Report platform, sample interval, concurrency, latency and errors along with bytes and elapsed time. Collect metrics from the isolated fixture only.

## FastMCP embedding

Keep the Relay core framework-free. An importable FastMCP adapter can expose a namespace under a larger server. The parent owns transport and authentication and passes an explicit verified principal to Relay. Relay retains owner and source checks. Verify event discovery, subscription and delivery lifecycle independently of successful tool mounting.

## Offline checkpoint, 2026-12-14

The normal shell could not resolve github.com for the official checksum asset (curl exit 6). No release bytes were downloaded. Cosign was absent from PATH. The publisher archive digest and expected workflow identity above are recorded from official metadata. The signature must still be verified against the actual bytes.

Run the paired offline checks from the checkout:

```powershell
& .\.venv\Scripts\python.exe -m unittest tools.authplane_claims_fixture tools.composition_boundary_fixture
& .\.venv\Scripts\python.exe check.py
```

All four offline fixture tests and all 34 regression tests passed on Python 3.13.14. Both synthetic resources use the same exact redirect and per-transaction resource in both forms. The full audience check consumes claims only after signature verification by a trusted caller. The offline test passes synthetic claims to that boundary and performs no cryptographic token verification. The read-only composition test exercises the existing subscription query behind an explicit principal and covers two owners, source filtering, expiry, and denied authentication.

Next 45-60 minute queue after the gates clear: verify the official detached signature and archive hash (10 minutes), run the isolated two-resource exchange and record sanitized results after provider execution approval (20-25 minutes), then run one prefixed FastAPI composition smoke test if a pinned optional dependency is available (15-20 minutes). If the exchange fails, record its first failing stage and keep remote discovery and the Radius wake gated.

## Signed archive verification follow-up, 2026-12-14

The scoped official download succeeded. All four AuthPlane assets matched GitHub's published SHA-256 digests and are in the pilot's `outputs/authplane-v0.2.4-verification` directory. Project-local Cosign v3.1.6 matched its official Windows amd64 SHA-256 pin before execution. [Sigstore release assets](https://github.com/sigstore/cosign/releases/expanded_assets/v3.1.6)

Cosign returned Verified OK (exit 0) using the exact GitHub Actions workflow identity and OIDC issuer shown above. The signed checksum file contained one matching archive entry, and the archive matched that digest. The archive was left unextracted. Cosign reported deprecation of the detached signature flags and completed verification.

The first remaining gate is isolated Linux execution. The standard Docker client could not access the Docker Desktop Linux engine named pipe. No provider or container was started and no exchange ran. Four offline fixture tests and all 34 regression tests passed on Python 3.13.14. For the next run, use the verified archive in the existing permitted loopback-only Linux fixture environment, then record each conformance stage and clean up only that fixture. Do not copy the provider into a runtime image or change the current Relay deployment for this check.

## Isolated binary preflight, 2026-12-14

The scoped Docker command ran the verified archive's binary on Linux amd64 using Relay's existing digest-pinned base image. Docker used `--pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges`, ran as vscode, and mounted only the verified archive read-only. No host ports or existing service resources were attached. The binary was extracted only in a disposable, executable tmpfs marked nosuid and nodev. Each container used --rm.

The initial attempt failed on the default non-executable tmpfs (exit 126). After an explicitly scoped run with an executable tmpfs, the binary reported that --version is not a flag (exit 1). The final run called authserver --help and authserver serve --help and exited 0. The CLI lists version as a subcommand and accepts --config for serve. No provider listener was started.

First remaining step: wire and verify the disposable SQLite configuration, private loopback TLS and two-resource client setup from the procedure above, then run one OAuth exchange matrix. Neither the resource setup nor authorization, introspection or revocation has run against the provider. This batch stops at the runtime preflight because the complete fixture cannot be built and verified within its small shared-budget cap. Official balance after preflight was 16% five-hour, 42% weekly, and 232.2917600000 credits unchanged. Recheck after the natural reset before the full fixture batch.

## Scheduled reset checkpoint, 2026-12-14 14:40 CET

The official reading confirmed the natural reset with 100% five-hour and 40% weekly included allowance remaining. The shared credit balance was 228.2161675000 versus the authorized baseline of 232.2917600000. The balance-change stop condition fired before fixture execution. The verified archive and CLI preflight remain available. No provider, SQLite/TLS fixture, or OAuth exchange ran in this follow-up. Confirm a new credit baseline before resuming.

## Isolated OAuth conformance result, 2026-12-14

The approved Linux amd64 run used the verified archive and cached digest-pinned Relay base, network none, no published ports, two read-only file mounts, and disposable tmpfs. The fixture checks that the loopback interface is the only one present. It starts AuthPlane against temporary SQLite, uses a temporary certificate trusted only by the fixture, and removes its state on exit. Docker used --rm. No live service was involved.

Passed: readiness over trusted loopback TLS, exact issuer, SQLite, two synthetic resource registrations, distinct confidential introspector explicitly mapped only to Relay, both S256 authorization-code exchanges, OpenSSL signature verification from loopback JWKS, exact singleton audience for each normal exchange, scope, subject and lifetime, wrong verifier rejection, resource substitution at exchange rejection, and active Relay versus inactive foreign introspection. The Relay introspection issuer, audience, scope, subject and timestamps matched the expected signed claims.

Overall exit 1. With both registered resource parameters present at authorization and token exchange AuthPlane returned HTTP 200. OpenSSL verified the returned token's signature, and its full audience was Relay only. The strict refusal requirement remains unmet. This observation did not yield a broad audience in the tested ordering. Do not treat it as provider readiness or approve a remote wake. Revocation and dispatch using these provider responses were not exercised in this run.

Reproduction from the pilot's outputs/authplane-v0.2.4-verification directory, using the normal scoped Docker permission path:

```powershell
$f=(Resolve-Path authserver_0.2.4_linux_amd64.tar.gz).Path
$s=(Resolve-Path '..\..\work\event-relay\tools\authplane_loopback_fixture.py').Path
if ((Get-FileHash -LiteralPath $f).Hash -ine '35eb96366fef2bb5533b426550aad04277853dbbcff9576be7832358d197c795') { throw 'Archive hash mismatch' }
docker --context desktop-linux run --rm --pull=never --platform linux/amd64 --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user vscode --tmpfs /tmp:rw,exec,nosuid,nodev,size=64m,mode=1777 --mount "type=bind,source=$f,target=/authplane.tar.gz,readonly" --mount "type=bind,source=$s,target=/fixture.py,readonly" --entrypoint /bin/sh mcr.microsoft.com/devcontainers/python@sha256:9cd733cb27632a0909cfb3499ae053a346d477d4b042edb7f13f27a41f18c553 -ec 'tar -xzf /authplane.tar.gz -C /tmp authserver && python /fixture.py /tmp/authserver'
exit $LASTEXITCODE
```

## Single-resource enforcement decision, 2026-12-14

Keep the strict fixture gate. [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html#section-2) permits multiple resource parameters and recommends a singleton for a token request. An issuer can decline a multi-resource request. The observed HTTP 200 with a signed Relay-only audience therefore establishes failure of our stricter acceptance criterion. It does not establish a standards violation or issuance of a multi-audience token.

No released v0.2.4 configuration was verified that rejects repeated resource indicators on both authorization-code endpoints. The documented XAA require_resource option applies to a different grant, and policy.runtime.client_ids controls resource identity for introspection. Neither supplies the required request policy. [Tagged HTTP contract](https://github.com/AuthPlane/authserver/blob/v0.2.4/docs/reference/http-api.md) and [configuration reference](https://docs.authplane.ai/reference/configuration/)

At the Relay boundary, verify the signature against the configured issuer's trusted JWKS with a vetted verifier, then enforce the exact issuer, one exact audience, lifetime, scope and owner mapping. Require authenticated active introspection of that same token for revocation, with consistent issuer, subject and timestamps. The [tagged introspection response](https://github.com/AuthPlane/authserver/blob/v0.2.4/internal/services/introspection.go#L297-L339) returns only the first audience. A signed singleton token also cannot prove that the original request contained one resource parameter; the observed fixture result demonstrates that distinction.

Minimum next step: identify a released issuer policy with explicit refusal at both /oauth/authorize and /oauth/token. If AuthPlane is retained, independently review a dedicated issuer-side ingress that rejects missing, repeated or mismatched resource parameters before forwarding either request. Parse query and form as ordered multi-value data with bounds, preserve one exact resource end-to-end, and ensure the issuer endpoints cannot be reached around that ingress through discovery or alternate routes. Exercise this policy first with harmless synthetic parser tests. A prospective ingress needs its own review and isolated conformance run before activation. [OpenAI OAuth resource binding](https://developers.openai.com/plugins/build/auth#echo-the-resource-parameter-throughout-the-oauth-flow)

This follow-up was a source and standards review. No provider, boundary implementation, Docker run or live connection was used.

## Strict resource proxy prototype, 2026-12-14

The opt-in StrictResourceProxy prototype guards the authorization query and token form before opening an upstream connection. Each request must carry one exact Relay resource and use the authorization-code flow. The guard checks bounded form input, method, media type, and parameter uniqueness, and refuses alternate request objects. Accepted request targets and bodies are forwarded unchanged. Existing signed singleton audience and active introspection verification remain separate gates. The baseline fixture does not select the prototype.

Run from the Relay checkout:

```powershell
& .\.venv\Scripts\python.exe -m unittest tools.authplane_resource_policy_fixture tools.authplane_claims_fixture tools.composition_boundary_fixture
& .\.venv\Scripts\python.exe check.py
```

Seven offline fixture tests and all 34 regressions passed on Python 3.13.14. The HTTP handler forwarded the ordinary authorization and exchange request shapes unchanged to an in-memory upstream. Missing, empty, foreign, repeated and malformed resources and ambiguous method or body placement were rejected without opening an upstream connection. The fixture did not run a provider, use network sockets, or allocate Docker resources.

An integrated positive exchange remains gated on a test topology where the client can reach only the strict proxy and cannot address AuthPlane directly. The existing shared-loopback fixture gives its driver direct reachability to the provider listener, so that topology cannot establish the ingress isolation required for this pass. Before activation, verify discovery and redirects preserve the guarded route and rerun the signed singleton audience and active introspection checks through the isolated topology.

## Token isolation acceptance policy, 2026-12-14

The owner clarified that an issuer may accept a request carrying multiple resource parameters for his own services. The strict refusal outcome and local proxy are comparison evidence. No permanent ingress is required solely for that rule. The earlier conformance exit code remains historical evidence.

Require a trusted signature, exact issuer, complete audience containing only the exact Relay resource, acceptable issue time and expiry, appropriate scope, mapped owner, and active authenticated introspection for the same token. Compare issuer, subject, scope and timestamps across the two sources. AuthPlane v0.2.4 introspection reports only the first audience, so it cannot establish the complete audience. Inspect the signature-verified JWT for that check.

The isolated Linux run verified signatures for both ordinary tokens, their exact singleton audiences and token lifetime, and active Relay versus inactive foreign introspection. The repeated-resource request returned a signed Relay-only audience in one tested ordering. It did not establish general issuer behavior for every request. Relay runtime does not yet compose a vetted signature verifier with its active introspection check, and there is no activation approval.

The offline fixture now models a trusted verifier and exercises the real Relay HTTP authorization and dispatch boundary. It rejects a failed signature and broader signed audience, wrong signed issuer, expired signed token, and wrong signed scope even when introspection reports valid-looking Relay fields. The existing inactive, expired, wrong-scope and unknown-owner cases remain covered. Seven fixture tests and all 34 regression tests passed on Python 3.13.14. No provider, network or deployment ran for this update.

## Opt-in signed-token verification, 2026-12-14

For AuthPlane, construct OAuthResource with verify_token=AuthPlaneTokenVerifier(trusted_public_key_pem) and the existing authenticated IntrospectionClient. The verifier takes a pre-approved RSA public key (2048 to 4096 bits), restricts the algorithm to RS256, verifies issuer and full singleton audience, and does not resolve a token-supplied key or URL. Key replacement requires an explicit trusted configuration change. Introspection must be active for the same token. Relay compares signed and introspected issuer, subject, scope and timestamps and applies the current lifetime and owner policy before dispatch. Invalid signed tokens stop before introspection. Sender-constrained tokens are outside this bearer fixture. Existing non-AuthPlane modes retain their current configuration.

AuthPlane v0.2.4 introspection reports only the first audience. Treat the signed full audience as authoritative and require the introspection audience to agree with the configured Relay resource. This acceptance decision applies to the owner's own services. Reassess issuer trust, client registration, key rotation and tenant isolation before use for third-party or multi-tenant services. The optional strict proxy is independent.

The read-only PyPI download used the four file hashes in tools/authplane-windows-cp313.lock. The fixture dependencies are installed offline into a scratch target outside the checkout. The default interpreter and Compose profiles do not load them.

```powershell
& .\.venv\Scripts\python.exe -m pip --isolated --disable-pip-version-check install --no-index --only-binary=:all: --require-hashes --find-links ..\..\outputs\authplane-jose-wheelhouse --target ..\..\outputs\authplane-jose-cp313 -r tools/authplane-windows-cp313.lock
$env:PYTHONPATH = (Resolve-Path '..\..\outputs\authplane-jose-cp313').Path
& .\.venv\Scripts\python.exe -m unittest tools.authplane_signed_http_fixture tools.authplane_resource_policy_fixture tools.authplane_claims_fixture tools.composition_boundary_fixture
Remove-Item Env:PYTHONPATH
& .\.venv\Scripts\python.exe check.py
```

All eight fixture tests and all 34 regression tests passed on Windows Python 3.13.14. The new fixture used genuine signed JWTs and Relay HTTP parsing and dispatch with authenticated introspection client requests against an injected transport. It exercised 11 cases including issuer transport failure. It opened no sockets. The previous Linux AuthPlane run remains separate evidence. A combined AuthPlane-to-Relay Linux run still requires a verified Linux wheel set and isolated fixture wiring. No provider or live endpoint ran in this batch.

## Combined AuthPlane and Relay HTTP result, 2026-12-14

PASS, exit 0 on Linux amd64/Python 3.14.10. The verified AuthPlane v0.2.4 archive ran in the existing pinned Relay base with network none, no published port, read-only mounts and disposable tmpfs. The fixture required loopback to be the only interface. All wheel hashes were checked by the offline install. Two Linux-specific wheels were fetched from PyPI, and the two already verified universal wheels were reused.

The fixture ran one ordinary synthetic Relay authorization-code exchange with S256. The expected owner came from the fixture's admin registration. A fixed fixture-CA-authenticated loopback JWKS supplied the single RSA public key. An actual Relay TCP request to initialize returned HTTP 200 and the events capability. The Relay production authorization handler verified RS256, the exact issuer, complete singleton Relay audience, scope, owner and lifetime, and obtained active introspection via the existing HTTPS client using its separate confidential identity. Test-only dial and trust injection routed that request to loopback with the temporary fixture certificate. External destination policy was unchanged. No crafted negative AuthPlane traffic was sent in the combined run. The separate generated HTTP tests cover invalid tokens.

The first setup attempt stopped before starting the provider because pip needed -r for the lockfile. The first combined attempt passed OAuth but stopped at the Relay test context manager. Both fixture errors were corrected. The successful run removed its disposable container and fixture state. No live endpoints or subscriptions were used. This confirms the local own-services acceptance path described above. Keep the third-party/multi-tenant reassessment and separate activation gate.

Reproduction from the pilot outputs directory with the approved scoped Docker path:

```powershell
$archive=(Resolve-Path authplane-v0.2.4-verification\authserver_0.2.4_linux_amd64.tar.gz).Path
$wheels=(Resolve-Path authplane-jose-linux-wheelhouse).Path
$relay=(Resolve-Path '..\work\event-relay').Path
if ((Get-FileHash -LiteralPath $archive).Hash -ine '35eb96366fef2bb5533b426550aad04277853dbbcff9576be7832358d197c795') { throw 'AuthPlane archive hash mismatch' }
$opts=@('--rm','--pull=never','--platform','linux/amd64','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user','vscode','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=96m,mode=1777')
$mounts=@('--mount',"type=bind,source=$archive,target=/authplane.tar.gz,readonly",'--mount',"type=bind,source=$wheels,target=/wheels,readonly",'--mount',"type=bind,source=$relay\event_relay,target=/relay/event_relay,readonly")
foreach ($file in @('authplane_loopback_fixture.py','authplane_relay_http.py','authplane-linux-cp314.lock')) {
  $mounts+=@('--mount',"type=bind,source=$relay\tools\$file,target=/relay/tools/$file,readonly")
}
docker --context desktop-linux run @opts @mounts --workdir /relay --entrypoint /bin/sh mcr.microsoft.com/devcontainers/python@sha256:9cd733cb27632a0909cfb3499ae053a346d477d4b042edb7f13f27a41f18c553 -ec 'tar -xzf /authplane.tar.gz -C /tmp authserver && python -m pip --isolated --disable-pip-version-check --no-cache-dir install --no-index --only-binary=:all: --quiet --require-hashes --find-links /wheels --target /tmp/jose -r tools/authplane-linux-cp314.lock && python --version && PYTHONPATH=/tmp/jose PYTHONDONTWRITEBYTECODE=1 python -m tools.authplane_loopback_fixture /tmp/authserver --relay-http'
exit $LASTEXITCODE
```
