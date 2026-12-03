# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| v0.3.x  | :white_check_mark: |
| < v0.3  | :x:                |

Only the latest release series receives security fixes. If you are on
an older version, please upgrade to the latest release first.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub
issues, discussions, or pull requests.**

Use GitHub's private vulnerability reporting instead:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** (Advisories → New draft security
   advisory / Report a vulnerability).
3. Describe the issue, including how to reproduce it and the impact
   you expect. If you have a fix or a mitigation in mind, include it.

Your report stays private until a fix is ready. We will acknowledge
your report, work on a fix, and credit you in the release notes unless
you prefer to stay anonymous.

## Scope

mcpgate sits in front of MCP backends and handles API keys, bearer
tokens, and upstream URLs, so reports in these areas are especially
welcome: authentication/authorization bypass, SSRF via backend URLs,
credential leakage into logs, metrics, or error responses, and
rate-limit or cache-isolation failures between tenants/keys.
