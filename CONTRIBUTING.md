# Contributing to OPNSenseMCP-Reimagined

We love your input! We want to make contributing to this project as easy and transparent as possible.

## Development Process

1. Fork the repo and create your branch from `main`
2. If you've added code that should be tested, add tests
3. Ensure the test suite passes
4. Make sure your code follows the existing style
5. Issue that pull request!

## Adding a tool

Pull requests for new tools are welcome. A good tool:

- **Is general.** Networks, interfaces, hosts and ports are arguments. Do not
  default them to values from your own network, and do not add tools that fix
  one particular setup; the agent combines general tools for that.
- **Uses the API.** SSH is a fallback for what the API cannot do.
- **Is gated.** Add the tool to `TOOL_MIN_VERSIONS` with the first OPNsense
  release that has every endpoint it calls, and to `TOOL_PLUGINS` if a plugin
  provides it (`src/utils/opnsense-version.ts`). `npm run audit:api` and the
  release tags of opnsense/core and opnsense/plugins tell you which release.
- **Respects the safety modes.** Add write tools to `WRITE_TOOL_NAMES` in
  `src/index.ts`; reads that POST must match `OPNSenseAPIClient.isReadOnlyPost`.
- **Is documented.** Run `npm run docs:tools` to regenerate `docs/TOOLS.md`,
  and add a CHANGELOG entry.
- **Passes the contract test.** `tests/unit/tool-contract.test.ts` starts the server and checks every tool: a handler exists, the schema is valid, required arguments are declared, and write tools are in `WRITE_TOOL_NAMES`.
- **Is tested.** Unit tests with a mocked client, and say in the PR which
  OPNsense release you ran it against. Use documentation addresses
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) in tests and examples.

## Code Style

- Start every new source file with the license header:
  `// SPDX-License-Identifier: MIT` and a `// Copyright (c) <year> <you>` line.
  When you change an existing file, add your copyright line under the others.
- Use TypeScript for all new code
- Follow the existing patterns in the codebase
- Add JSDoc comments for public APIs
- Keep files focused and modular

## Project Structure

The README has the layout. Most work happens in `src/index.ts` (tool
definitions and handlers) and `src/resources/` (one module per OPNsense area).

## Adding an IaC resource type

The `iac_*` tools plan and apply resources built on `IaCResource`
(`src/resources/base.ts`):

1. Extend `IaCResource` and implement `type`, `schema`, `toAPIPayload()`,
   `fromAPIResponse()` and `getRequiredPermissions()`
   (`src/resources/network/vlan-iac.ts` is an example).
2. Register it in `src/resources/registry.ts`.
3. Add tests.

## Testing

```bash
# Run tests
npm test

# Run tests with coverage
npm run test:coverage
```

Before a pull request, these must pass too: `npx tsc --noEmit` (unused locals
are an error) and `npm run docs:tools -- --check`, which CI also runs, and
`npm run audit:api -- --check` if you call a new endpoint (it clones about
1 GB of OPNsense source, so CI does not run it).

## Commit Messages

- Use clear, descriptive commit messages
- Start with a verb (Add, Fix, Update, etc.)
- Reference issues when applicable

## Reporting Bugs

Report bugs using GitHub Issues. Include:
- A quick summary and/or background
- Steps to reproduce
- What you expected would happen
- What actually happens
- Notes (possibly including why you think this might be happening)

## Feature Requests

We'd love to hear your ideas! Open an issue with:
- Clear description of the feature
- Use cases
- Potential implementation approach

## License

By contributing, you agree that your contributions will be licensed under its MIT License.
