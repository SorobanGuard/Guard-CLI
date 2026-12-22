# Integrations

## GitHub Actions

Run `soroban-guard scan` in CI and publish a status badge for your contract's README.

```yaml
name: soroban-guard

on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan contract and write badge
        run: soroban-guard scan . --badge guard-badge.json

      - name: Publish badge to gh-pages
        if: always()
        uses: peaceiris/actions-gh-pages@v4
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          publish_dir: .
          keep_files: true
          destination_dir: badges
```

Then reference the shields.io endpoint badge in your README:

```markdown
![soroban-guard](https://img.shields.io/endpoint?url=https://<owner>.github.io/<repo>/badges/guard-badge.json)
```

`--badge` writes a [shields.io endpoint](https://shields.io/badges/endpoint-badge) document:

```json
{ "schemaVersion": 1, "label": "soroban-guard", "message": "2 high", "color": "red" }
```

- The message is the highest severity present with its count (e.g. `2 high`), or `passing` when clean.
- The colour is red for High, orange for Medium, yellow for Low, and green for none.
- A `.svg` file name writes a self-contained SVG badge instead, with no network access.
- The badge is written whether or not the scan fails the threshold, and can be combined with any output format.
- A scan with errors writes `error` in grey, never `passing`.
