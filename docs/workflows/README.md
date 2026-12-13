# Workflow templates for ARE's own repository

These are kept here, not in `.github/workflows/`, because the credentials used to
push this branch lack GitHub's `workflow` scope. To enable CI:

```bash
mkdir -p .github/workflows && cp docs/workflows/*.yml .github/workflows/
git add .github && git commit -m "ci: enable workflows" && git push
```
(or run `gh auth refresh -s workflow` first if the push is rejected).

- `ci.yml` — typecheck, build and test on 3 OSes x Node 18/22, plus a self-scan of `dist/`.
- `pr-title.yml` — requires a 1–100 character PR title.
