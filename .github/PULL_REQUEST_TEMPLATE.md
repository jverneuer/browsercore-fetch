## What does this PR change?

<!-- 1–3 sentences. If it fixes an issue, write "Fixes #123". -->

## Checklist

- [ ] Title follows Conventional Commits (`feat: …`, `fix: …`, `docs: …`, …). It feeds the release notes.
- [ ] Branch is named `type/slug` (e.g. `fix/hpack-overflow`)
- [ ] `npm run typecheck && npm run lint && npm test` passes locally
- [ ] Behavior changes come with tests (CI enforces the coverage gate)
- [ ] README / docs updated if public behavior changed
- [ ] `package.json` version bumped (patch). Required only for changes to published code; docs, tests, and CI-only PRs skip it.

You don't need every item to be perfect; maintainers will help. Full guide: [browsersmith/CONTRIBUTING.md](https://github.com/jverneuer/browsersmith/blob/main/CONTRIBUTING.md).

## AI-assisted contribution?

If AI tooling helped write this, add a one-line note. It does not affect the review.
