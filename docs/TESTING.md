# Test coverage

What the tests cover, what they don't, and how that is kept from getting worse. Measured for 1.4.3 (29 December 2026).

## Rules

- **Unit tests:** CI fails below 85% for lines, statements and functions, and below 80% for branches (`coverageThreshold` in `jest.config.js`). A limit goes up when coverage has grown, never down; the next step is 85% for branches ([#282](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/282)).
- **Write tools:** each one has a case in `tests/core/model-check.test.ts`, or a reason there why it stores nothing in a model.
- **A test without an assertion fails**, and lint refuses assertions that any value passes.
- **Before a release,** the tools run on real test firewalls, one per supported OPNsense release. That run fails for a tool nobody calls, or a write tool whose effect isn't checked, unless it is a known gap below. This suite isn't public yet ([#235](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/235)).
- **A new tool comes with its tests.** A gap is closed by removing it from this page together with the test that covers it.

## Unit tests

| | Covered | Limit |
|---|---|---|
| Lines, statements | 86.5% | 85% |
| Branches | 80.9% | 80% |
| Functions | 90.6% | 85% |

Lowest areas:

| Area | Lines | Why |
|---|---|---|
| `src/macro/generator.ts` | 13% | Gap: hardly tested |
| `src/transports/` | 59% | Gap: the HTTP servers, their errors and shutdown |
| `src/features/iac.ts` | 65% | The resources are tested, the tools around them less |
| `src/index.ts` | 0% | Tests start it as a separate process, which isn't measured |

Coverage shows that a line ran, not that its result was checked. For all numbers: `npm run test:coverage`, in one run: adding up the parts of a split run (`--shard`) overstates the branches.

## Test firewalls

| | 26.7 | 25.1 |
|---|---|---|
| Tools called | 186 of 191 | 171 of 177 |
| Write tools whose effect is checked on the firewall | 84 of 86 | 74 of 78 |
| Read tools compared with OPNsense's own data | 80 | 73 |

25.7 is tested the same way; the release notes have the results for each release.

## Known gaps

Tracked in [#280](https://github.com/johnsoncarlp/OPNSenseMCP-Reimagined/issues/280).

| What | Not tested on a firewall | Why |
|---|---|---|
| `restore_backup` | At all | Replaces the whole configuration; `ssh_restore_config` is tested |
| `macro_generate_tool`, `macro_analyze` | At all | No test yet |
| `check_firmware_updates` | At all | No test yet |
| `configure` | At all | Takes credentials; unit tests only |
| `update_firmware` | Its effect | Runs only when an update is pending |
| Snapshots | On 25.1 and 25.7 | Need ZFS, which only the 26.7 test firewall has |
| OPNsense 26.1 | Every tool | No test firewall; the model test covers its write tools |
