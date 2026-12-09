# Independent historical provider-conditioned concentration replication

## Feasibility confirmed

The historical Crawler.Ninja SQL schema inspection returned the same 38-column `results` table in both May 1, 2024 and March 1, 2025 snapshots. The same record contains `hostname`, `server`, and `ca`. This enables a genuinely independent matched-host CA concentration comparison with the archived HTTP Server header as the provider indicator. The underlying provider identity is approximated by that header; it is not equivalent to verified AS or CDN network ownership.

## Run

In the directory containing this package, run:

```bash
export SSL_CERT_FILE="$(python3 -m certifi)"
python3 matched_replication.py --mode pilot && python3 matched_replication.py --mode full
```

The pilot reads an 8 MiB decompressed SQL prefix from each archived database via HTTP ranges. It verifies actual INSERT parsing and produces `pilot_results.json`. The prefix is an ordered, incomplete subset and cannot establish a population-level temporal finding.

If the pilot succeeds, the full run downloads the two ZIP files (roughly 5.2 GB combined) into `archives/`, with resumable partial files. It streams the compressed SQL and never imports the dump into a database. Progress is displayed at 100,000-row intervals. On rerun, existing archive files are reused. The results are saved to `matched_results.json`. The archive index is retrieved only when network access is needed.

## Pre-specified analysis

- Match hostname across dates using an ephemeral in-memory keyed digest. Case-fold and strip a final dot; exclude duplicate/ambiguous host keys.
- Retain matched observations with nonempty issuer fields in both periods.
- For the primary provider-conditioned cohort, a stable Cloudflare indicator requires the Server value to be exactly Cloudflare (case-insensitive) at both endpoints. Stable other requires a nonempty non-Cloudflare indicator at both endpoints. Unknown provider values and switches are counted separately. A secondary run includes the historical cloudflare-nginx header as Cloudflare.
- Calculate CA-owner HHI and conservative bounds for unresolved issuers in the stable Cloudflare, stable other, stable pooled, and all paired issuer cohorts. Use the four previously specified CCADB owner definitions and the reported issuer organization as a sensitivity test.
- Calculate aggregate LE-to-GTS flows separately within the stable cohorts.
- Reconcile parsed issuer-DN counts against each previously retrieved public CA summary. Require at least 95% exact matched count mass in both directions as a pre-specified data-quality check. Inspect any discrepancy before interpreting the result.
- Report whether concentration rises within Cloudflare and falls in the stable pooled cohort under all four CA-owner definitions. A failed or ambiguous sign is a result to investigate, not something to tune away.

No site lists or per-site rows are output. SQL is read as data; raw headers and unrelated security fields are skipped. Results contain only aggregate counts, concentration bounds, and sufficiently frequent issuer organization counts.

## Evidence and limitations

Source: [Crawler.Ninja archive](https://scans.io/data/crawler.ninja/index.html) and [measurement project](https://crawler.ninja/). The schema was successfully retrieved from the two actual historical files. The prior independent pooled pilot replicated the negative HHI change for all four owner definitions, although unmatched populations varied in size. This run will test the outstanding matched conditional claim.

The program was tested on synthetic SQL with the actual observed 38-column schema, quoted and escaped fields, missing observations, duplicates, matched host normalization, issuer reconciliation, and full nested ZIP/gzip parsing. The actual SQL row format and full historical data remain untested in this workspace because archive network access is denied. The pilot is the necessary check before the full download.
