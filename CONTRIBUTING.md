# Contributing

Thank you for your interest in this collection! Contributions of all kinds are welcome.

## Where to contribute

- **Pull requests and issues**: <https://bitbucket.org/open/ansible-collection-opnsense>
- The GitHub repository is a **read-only mirror** used for the CI matrix.
  Pull requests opened there cannot be merged.

## Development setup

```shell
git clone git@bitbucket.org:open/ansible-collection-opnsense.git
cd ansible-collection-opnsense
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
```

## Workflow

1. Create a branch from `main` (`feat/...`, `fix/...`, `docs/...`).
2. Make your change, with tests:
   - unit tests in `tests/unit/plugins/...` mirroring the `plugins/` layout;
   - integration targets in `tests/integration/targets/<module_name>/` for
     every module (run against a lab firewall).
3. Add a changelog fragment (see below).
4. Run `make lint changelog-lint sanity units`.
5. Open a pull request against `main`.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/)
(`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`).

## Changelog fragments

Every user-visible change needs a fragment in `changelogs/fragments/`, for
example `changelogs/fragments/42-firewall-alias-fix.yml`:

```yaml
---
bugfixes:
  - opnsense_firewall_alias - fix idempotency when the alias content is unordered.
```

New modules and plugins do not need a fragment: they are detected
automatically at release time. See the
[antsibull-changelog documentation](https://github.com/ansible-community/antsibull-changelog/blob/main/docs/changelogs.md).

## Integration tests

Integration tests change **real configuration** on a firewall. Never point
them at a production instance.

```shell
export OPNSENSE_URI=https://opnsense-lab.example.com
export OPNSENSE_API_KEY=...
export OPNSENSE_API_SECRET=...
export OPNSENSE_INSECURE=true   # only for a self-signed certificate
make integration-lab                                  # every target
make integration-lab TARGETS=opnsense_firewall_alias  # some targets
```

`make integration-lab` runs each target of `tests/integration/targets/`
with `ansible-playbook`, which inherits the `OPNSENSE_*` variables. Plain
`ansible-test integration` (`make integration`) filters the environment and
would not see them.

## Repository constraints

- The repository is hosted on **Bitbucket Free**: Git LFS is not used and
  build minutes are limited. Never commit built collections (`*.tar.gz`),
  archives or large files; keep Bitbucket Pipelines steps short.
- Never commit credentials, vault passwords or local inventories.

## Releasing (maintainers)

1. Bump `version` in `galaxy.yml`.
2. Add a `release_summary` fragment, then run `make changelog`
   (`antsibull-changelog release`) and commit `CHANGELOG.md` and `changelogs/`.
3. Tag `vX.Y.Z` (matching `galaxy.yml`) on `main` in Bitbucket and push it.
4. Run the manual "Build and publish to Ansible Galaxy" step of the tag pipeline.

## Code of Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
