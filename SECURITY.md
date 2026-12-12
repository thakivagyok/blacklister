# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thakivagyok/blacklister/security/advisories/new)
("Security" tab, "Report a vulnerability"). Do not open a public issue or pull request.

Include the affected version or commit, a description of the impact and reproduction
steps. You can expect an acknowledgement within 5 working days and a status update within
14 days. Fixes are released as patch versions and credited in the advisory unless you
prefer otherwise.

## Supported versions

| Version | Supported |
|---|---|
| Latest `1.x` release | yes |
| Older minor releases | security fixes only for the previous minor, for 90 days after the next minor |
| The legacy NestJS version (pre-1.0) | no; migrate using the steps in the README |

## Threat model summary

blacklister monitors operational data (which of your IPs are listed where) and holds
credentials for notification channels. It is expected to run on a trusted network behind a
TLS-terminating reverse proxy; the API is authenticated but is not hardened for hostile
direct exposure without that proxy.

**Assets:** API keys, channel secrets (SMTP password, Slack and webhook URLs, webhook
signing secrets), the list of monitored targets, and the integrity of listing state (a
forged "clean" result hides an incident).

**API keys.** Format `blk_<key_id>_<secret>_<crc32>`; only an HMAC-SHA256 of the secret
under a versioned server-side pepper is stored. Lookup is by `key_id`, comparison is
constant time, and unknown ids cost the same computation as known ones. Keys have scopes
(`read`, `write`, `admin`), optional expiry and revocation, and are shown once at
creation. Rate limiting runs before authentication (IPv6 clients are counted per `/64` by
default, and the number of tracked clients is bounded). Failed attempts are charged to a
stricter bucket, so key guessing is throttled: per client and key id for well-formed `blk_`
tokens (a valid key keeps working from an address shared with a failing client), per client
for legacy and malformed credentials, and, for the arbitrary legacy `API_KEY`, also to one
global budget so that guessing spread over many addresses is throttled too. Admin mutations are written to an
audit log with the acting key. The first admin key is created from the CLI
(`blacklister keys create --scope admin`), never through an open endpoint.

**Client address and proxies.** Forwarding headers are ignored unless the peer is in
`trusted_proxies`. Even then only the one header named by `security.client_ip_header`
(`x-forwarded-for` by default, or `forwarded`, `x-real-ip`) is read, because common proxies
append to `X-Forwarded-For` but pass a client-supplied `Forwarded` header through; trusted
hops are skipped right to left. This prevents spoofing the client address to bypass rate
limits or to get another address penalised.

**SSRF.** Notification channels make outbound requests to user-supplied URLs. They are
https-only, never follow redirects, and resolve (through the configured `[dns]` resolvers
with hickory, never the hosts file) through a guard that rejects every
non-global address (loopback, RFC 1918, link-local, CGNAT, ULA, multicast, documentation
ranges, IPv4-mapped forms) at connect time and pins the checked address, which defeats DNS
rebinding. Internal receivers require an explicit allow-list entry. Targets in private or
reserved ranges are rejected so internal addresses are not sent to public RBLs.

**Secrets at rest.** Channel secrets are stored encrypted (AES-256-GCM, versioned
envelope bound to the channel id) under a keyring from configuration; `blacklister secrets
rotate` re-encrypts under `security.active_encryption_key`. Secrets in configuration have
`*_file` variants (Docker/Kubernetes secrets) and are never logged; API responses mask them.
Generic webhook URLs are shown redacted in API responses and audit entries (user info and
query replaced by `***`), since they may embed credentials; put tokens in the signing secret
or the query rather than in the path, which stays visible. The database
file or Postgres volume still contains keys' hashes and monitored targets and should be
protected and backed up accordingly.

**Untrusted input.** TXT records from RBL zones and all request bodies are untrusted:
templates escape every value, bodies are size-limited, requests time out, and the OpenAPI
contract is snapshot tested.

**Integrity of results.** Errors never change listing state, DNS answers are classified
strictly, and each zone is verified with RFC 5782 test points, so a manipulated or broken
resolver is surfaced instead of reported as "clean". The bundled resolver does full
recursion with DNSSEC validation and is reachable only from the compose network.

**Supply chain.** Dependencies pass cargo-deny (advisories, licenses, bans, sources) and
a publish-age cooldown; release binaries embed their dependency list (`cargo auditable`);
images are static, run as nonroot on a read-only filesystem, carry an SBOM and provenance,
are scanned with Grype and signed with cosign (keyless). Actions in CI are pinned by commit
SHA.

**Out of scope.** Denial of service by a client holding a valid `write` key, compromise of
the host or container runtime, and the confidentiality of public RBL lookups (queries for
your IPs are visible to the zones you query).
