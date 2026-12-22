# GitHub workflow (single `main` branch)

Both members commit directly to `main`. This is simple, but it only works if you follow these rules.

## Every time you sit down to work
```bash
git pull
```
Always pull first, so you start from your partner's latest work.

## Every time you finish a piece of work
```bash
git status                 # check exactly which files changed
git add <the files you changed>
git commit -m "Clear message saying what changed and why"
git pull --rebase          # pick up anything your partner pushed meanwhile
git push
```

## If `git push` is rejected
Your partner pushed first. Run `git pull --rebase`, then `git push` again.
If git reports a conflict, open the file, keep the correct lines, remove the markers
(`<<<<<<<`, `=======`, `>>>>>>>`), then:
```bash
git add <the file>
git rebase --continue
git push
```

## Rules that avoid conflicts
- Do not edit the same file at the same time. Use the ownership table in `docs/TEAM_PLAN.md`.
- Commit small and often, with a message that describes the change.
- Never commit real logs, passwords, tokens, personal data, `.venv/` or `output/`.
- Never use `git push --force` on `main`.

## Cross-review without pull requests
- Read your partner's commits on GitHub (Commits tab, click a commit, read the diff).
- Leave a comment on a commit or open an Issue for anything unclear or wrong.
- Both members sign off by writing "reviewed" with the date in `docs/WEEKLY_LOG.md`.

## Evidence for the report
- Screenshot of the green GitHub Actions run (Actions tab).
- `git log --oneline` output showing commits from both members.
- Issues for each deliverable, closed with commit references (for example "Fixes #3").
- Tag the final version before submission:
```bash
git tag -a v1.0-submission -m "Final submitted version"
git push origin v1.0-submission
```
