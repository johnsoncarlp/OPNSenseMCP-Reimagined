Fixes #

<!-- One problem per pull request: this PR resolves exactly the issue above.
     Title: Conventional Commits, e.g. "fix(nat): detect hybrid mode on 26.1" (it becomes the squash commit). -->

## What changed

## How it was tested

- OPNsense release(s):

## Checklist

- [ ] Linked to one issue, and nothing unrelated is in this PR
- [ ] Title follows Conventional Commits; breaking changes marked with `!`
- [ ] `npm test`, `npx tsc --noEmit` and `npm run lint` pass
- [ ] `npm run docs:tools -- --check` passes (run `npm run docs:tools` if tools changed)
- [ ] `npm run audit:api -- --check` passes, if a new endpoint is called
- [ ] CHANGELOG entry under `## [Unreleased]`, if users would notice
- [ ] No addresses, hostnames or keys from a real network in code, tests or examples
