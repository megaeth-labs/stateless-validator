# CI credentials

Build, lint, no-std, app-token-lint, coverage, and read-only/build release jobs check out this repository with the job's `GITHUB_TOKEN` and `persist-credentials: false`.
Release write jobs (`release-candidate.yml`, `release-settle.yml`) and `claude.yml` `pr-review` also set `persist-credentials: false` on their checkouts.
The Git dependencies in the current lockfile are public; Cargo does not need a PAT or an App token.

| Configuration | Scope | Consumer |
| --- | --- | --- |
| `MEGA_GUTENBERG_CLIENT_ID` variable | Organization | Release candidate (`propose`, `refresh`, `cut`), release settle (`refresh`), and release publish (`publish`, in `release` environment) App tokens (`mega-gutenberg`) |
| `MEGA_GUTENBERG_PK` secret | Organization | Same `mega-gutenberg` release App-token jobs |
| `MEGA_MAXWELL_CLIENT_ID` variable | Organization | Claude PR review (`claude.yml` `pr-review`) App token (`mega-maxwell`) |
| `MEGA_MAXWELL_PK` secret | Organization | Same `mega-maxwell` PR review job |
| `CLAUDE_CODE_OAUTH_TOKEN` secret | Organization | Claude workflows (`claude.yml`: `interactive`, `pr-review`, `label-check`, `issue-triage`) |
| `CODECOV_TOKEN` secret | Repository | Coverage report upload (`coverage.yml`) |
| `GCP_AUTH_KEY` secret | `release` environment | Release binary upload to Artifact Registry (`on-release.yml` `registry`) |

`release-candidate.yml` (`propose`, `refresh`, `cut`) and `release-settle.yml` (`refresh`) declare no environment because merging the reviewed candidate or settle PR is the release decision.
`release-settle.yml` (`publish`) and `on-release.yml` (`registry`) run in the `release` environment, which admits `main`, `release-v*` branches, and `v*` tags with required reviewer approval.
`release-settle.yml` (`build`) runs with no environment, no release credentials, and `cache-mode: none`, compiling the binaries before reviewer approval; `on-release.yml` (`registry`) downloads those immutable Release assets with `GITHUB_TOKEN` and checks `SHA256SUMS` before uploading.
`app-token-lint.yml` validates the release workflows on PRs and pushes to `main` so CI-app tokens cannot be used in release workflows.

Claude jobs rely on the [pinned action's credential replacement](https://github.com/anthropics/claude-code-action/blob/5ef2e550a465a721f4f45e4a7d3c340c873e1dcc/src/github/operations/git-config.ts), which removes checkout's authorization header and configures Git with the action's own token before Claude starts.
In `interactive`, that write token remains in the origin URL in `.git/config` while `Bash(cargo:*)` is allowed, so a build script or proc-macro from a PR branch could read it; `persist-credentials: false` alone would not remove this risk.

The release upload targets the generic Artifact Registry repository `asia-northeast1/megaeth-generic-registry` in project `devops-production-464602`.
It requires upload permission; the dev-image reader credential `GCP_DEV_IMAGES_READER_OAUTH_KEY` cannot replace it.
These workflows do not pull TCR images and do not need TCR configuration.

Secret presence does not prove that an external credential is valid.
Validate build and coverage changes on a PR.
Release delivery needs a separate release rehearsal or an actual approved release; do not create tags or publish a release solely to test credential configuration.
Existing tags retain their workflow files, so changes on `main` do not repair workflows stored in old tags.
