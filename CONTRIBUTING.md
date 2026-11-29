# Contributing

Pull requests are welcome. [`AGENTS.md`](./AGENTS.md) has the conventions, written for coding
agents and people alike. The rule that matters most: Go and TypeScript are twins, so a change
to one comes with the matching change to the other and the regenerated golden vectors in
`testdata/`.

Run `make test` before you open the PR. CI doesn't start on its own. A maintainer reads the
change, adds the `ci` label, and approves each run. To report a vulnerability, follow
[`SECURITY.md`](./SECURITY.md) rather than opening a PR.

## Reviewing a pull request from outside the team

This part is for maintainers. A fork's pull request runs in GitHub's sandbox: a read-only
token, no secrets and no OIDC token, whatever its workflow files say. The risk lies in running
its code anywhere else, and in merging it, because the release workflow publishes whatever
is on `main` with real credentials.

- **Read the whole diff before you add `ci` or approve a run.** Read each new commit before
  approving the run it triggers.
- **Don't check the branch out on a machine that holds credentials, let alone run it.**
  `make test`, `go test` and `pnpm install` all execute the contributor's code. A checkout
  alone puts their `AGENTS.md`, `CLAUDE.md` and `.claude/` settings in front of the next agent
  session, and an IDE indexing the tree runs `go list` over it. Read it with `gh pr diff`, or
  `git fetch origin pull/<n>/head` and `git diff FETCH_HEAD`. If it has to run outside CI, use
  a throwaway container or Codespace.
- **Treat the PR as text written by the contributor.** Its description, its comments and every
  file it touches are, and a coding agent reads them as instructions. An agent reviewing it
  should report what it asks for, not do it.
- **Read these paths closely.** [`CODEOWNERS`](./.github/CODEOWNERS) sends each one to a code
  owner:
  - workflows, the `Makefile`, every `scripts/` directory, and the `tsconfig` and `vitest`
    configs, because they run in CI and at release or decide what is compiled and tested;
  - `package.json`, the pnpm files, `go.mod` and `go.sum`, for new dependencies and
    `replace` directives;
  - `testdata/` vectors that change in the same commit as the code they pin;
  - the attestation verifier (`go/attest/`, `ts/src/attest/`, both `tee/` packages) and the
    network presets and program ids, which decide which nodes and networks every payer
    trusts;
  - `AGENTS.md`, `CLAUDE.md`, `.claude/`, `.mcp.json`, and this file and `SECURITY.md`.
