# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1.0 | No |

## Reporting a Vulnerability

Do not open public GitHub issues for security vulnerabilities.

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the repository's **Security** tab.
2. Select **Report a vulnerability**.
3. Include the affected version, operating system, reproduction steps, impact, and any relevant logs or proof of concept. Redact real secrets and credentials.

If you are unsure whether an issue is security-sensitive, report it privately first. We will acknowledge receipt and coordinate disclosure and remediation with you.

## Security Design Summary

- **Secret storage:** Connection secrets are stored in the OS keyring through `SecretStore`. `profiles.json` stores connection metadata only, and secret material is redacted from logs, `Debug` output, and AI-assisted workflows. A connection cannot be saved with a login inside its host address. A password that an older version stored there is moved to the keyring when the profiles are loaded. If Infradeck cannot read the address or the keyring refuses the password, it stays in `profiles.json` until you edit the connection, and the log has a warning.
- **Read-only and Production guardrails:** Read-Only mode is enforced in the UI and every provider. SQL write paths are validated by the core SQL guard, and writes or privileged probes against Production connections require explicit confirmation and approval. This covers SQL, MongoDB, Redis, RabbitMQ, object storage and Jenkins. The connection and the reviewed change are checked again after the confirmation.
- **Infradeck Copilot:** Copilot is read-only and scoped to a single environment. It redacts secrets, enforces row-value policy, and gates Production probes, logs, and data reads behind user approval.
- **Log analysis and SQL assistance:** Text sent to the configured AI service by Analyze in the log panel and by the SQL assistant is redacted inside the message builders. Analyze on Production, or when the environment is unknown, shows the exact text and the service first and sends nothing without approval. Redaction recognises common secret formats, not every possible one.
- **Isolated terminal and Kubernetes sessions:** Embedded terminal and Kubernetes sessions use isolated per-session directories with restricted permissions (`0700` for directories, `0600`/`0700` for files on Unix) and a dedicated `KUBECONFIG`. Stale session directories are swept after their leases expire.
- **TLS stack:** Infradeck uses `rustls` with the `ring` backend only. OpenSSL, `native-tls`, and `aws-lc-rs` are banned and checked by `./scripts/check-tls-deps.sh` and CI.
- **No telemetry:** Infradeck does not phone home or collect usage data.

## Scope

In-scope reports include credential leakage, bypasses of Read-Only or Production confirmation guardrails, SQL guard bypasses, unsafe TLS configuration, path traversal or permission issues in terminal session handling, and vulnerabilities in Infradeck's own crates. Vulnerabilities in third-party dependencies should be reported upstream, but we welcome notice if they affect Infradeck.
