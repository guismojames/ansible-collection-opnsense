# Security Policy

## Supported versions

Only the latest released minor version receives security fixes while the
collection is below `1.0.0`.

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Report vulnerabilities privately to the maintainers through Bitbucket
(direct message to the repository owner). Please include:

- the affected version and a description of the issue;
- steps to reproduce or a proof of concept;
- the potential impact (for example credential exposure in logs or
  unintended firewall changes).

You should receive an acknowledgement within 7 days. A fix and a coordinated
disclosure date will be agreed with you.

## Scope notes

- Module options carrying secrets must use `no_log: true` so they are not
  written to logs or callback output.
- Disabling certificate validation must only be used in labs.
