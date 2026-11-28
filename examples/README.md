# Examples

`scope.txt` shows the plain-text rule format: apex, wildcard, and exclusions.

`scope.csv` mirrors the shape of a HackerOne CSV export. Rows with
`eligible_for_submission=false` are reported as skipped and never tested.

```bash
reconx run -s examples/scope.txt -o hunts/example --mode stealth
reconx run -s examples/scope.csv -o hunts/example --no-crawl --no-historical
```

Only use these files as templates. Replace the entries with assets you are
authorised to test.
