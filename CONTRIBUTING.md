# Contributing to OPNSense MCP Server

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

- Use TypeScript for all new code
- Follow the existing patterns in the codebase
- Add JSDoc comments for public APIs
- Keep files focused and modular

## Project Structure

```
src/
├── api/          # OPNsense API client
├── resources/    # Resource implementations
├── iac/          # Infrastructure as Code base
├── state/        # State management
├── deployment/   # Deployment planning
└── execution/    # Execution engine
```

## Adding New Resources

1. Create a new resource class extending `IaCResource`
2. Implement required methods:
   - `validate()`
   - `toApiPayload()`
   - `fromApiResponse()`
3. Register the resource in `resources/registry.ts`
4. Add tests for the new resource

## Testing

```bash
# Run tests
npm test

# Run tests with coverage
npm run test:coverage
```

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
