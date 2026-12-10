# Web PKI Concentration at Multiple Levels

Austin Song · University of Virginia · CS 6457

This artifact contains the archive parser, certificate verifier, experiment code, saved aggregate results, and plotting scripts.

## Quick reproduction

Run these commands from the repository root with Python 3.11 or newer.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python scripts/smoke_test.py
python scripts/reproduce.py --output build
```

The synthetic smoke test exercises SQL decoding and verifies a leaf against its direct signer. It also checks that two intermediate certificate variants sharing one public key count as a single key and tests the HHI calculation. The reproduction command regenerates both report figures and five CSVs from the saved aggregates. This path works without the historical archives. After dependencies have been installed it makes no network requests.

| Output | Expected result |
| --- | --- |
| `broad_hhi.csv`, `broad_hhi.pdf` | Owner HHI rises and key HHI falls in both stable-other windows |
| `decomposition.csv` | Stable-owner sites account for 99.16% and 99.37% of net key-HHI decline |
| `events.csv`, `event_hhi.pdf` | Amazon 1.000 to 0.391; Sectigo 0.365 to 0.188; other CAs 0.562 to 0.553 |
| `largest_key.csv` | Amazon's largest key share falls from 100% to 46.1% |
| `retirement.csv` | 26,839 February and 23 May verified old-chain observations; two May leaves within their printed dates |

## Full reproduction from source archives

Download the desired ZIPs from the [Crawler.Ninja archive index](https://scans.io/data/crawler.ninja/index.html). Keep the original filenames and do not unpack the ZIPs. Each snapshot is several gigabytes. The full collection takes about 30 GB, but each experiment needs only its two archives. The scripts stream the SQL instead of expanding it onto disk. Allow several minutes per archive depending on hardware. Hostnames and key identifiers are handled in memory. The shipped outputs are aggregates.

| Analysis | Archives |
| --- | --- |
| Discovery | `01-05-2024.zip`, `01-03-2025.zip` |
| Temporal validation | `01-04-2024.zip`, `01-04-2025.zip` |
| Amazon event and attribution audit | `01-09-2022.zip`, `01-12-2023.zip` |
| Sectigo confirmation | `01-04-2025.zip`, `01-12-2025.zip` |
| Amazon retirement audit | `01-02-2023.zip`, `30-05-2023.zip` |

Use the included fixed CCADB subset for the earlier windows and Amazon attribution. Sectigo accepts the original registry CSV (SHA-256 `731818fc9831ae50eaedeab50d74af0c389ad8ca2525111ac3f1c94e0bcb799c`) or a pinned [November 27, 2026 historical mirror](https://github.com/crtsh/ccadb_data/blob/69c03809661d7cfe293554f7c717fac9e6d5b40c/data/AllCertificateRecordsCSVFormatV5) (SHA-256 `0cb5aab5412c20c0a07145e1279dbc8972961db0639f058ac80c0a64e6d361f2`). The latter is versioned separately and uses dashes in dates. The loader normalizes that format. A current live export will differ.

```sh
mkdir -p raw build
# Put the downloaded crawl ZIPs in raw
curl -fL \
  https://raw.githubusercontent.com/crtsh/ccadb_data/69c03809661d7cfe293554f7c717fac9e6d5b40c/data/AllCertificateRecordsCSVFormatV5 \
  -o raw/ccadb-2026-11-27.csv

# This example verifies the two archives for the retirement audit
python scripts/check_inputs.py raw 2023-02-01 2023-05-30
```

Run the command pair for each experiment you've downloaded. The second command compares the new output with the saved reference.

```sh
A=analysis
python "$A/webpki_granularity_confirmation/confirm.py" --phase local \
  --archive-dir raw --output build/discovery.json
python scripts/check_rerun.py discovery build/discovery.json

python "$A/webpki_granularity_confirmation/confirm.py" --phase temporal \
  --archive-dir raw --output build/temporal.json
python scripts/check_rerun.py temporal build/temporal.json

python "$A/webpki_cross_event/measure_event.py" --phase event \
  --archive-dir raw --output build/amazon-broad.json
python scripts/check_rerun.py amazon-broad build/amazon-broad.json
python "$A/webpki_cross_event/attribution_audit.py" \
  --archive-dir raw --output build/amazon.json
python scripts/check_rerun.py amazon build/amazon.json

python "$A/webpki_hierarchy_confirmation/measure_hierarchy.py" \
  --archive-dir raw --registry raw/ccadb-2026-11-27.csv --output build/sectigo.json
python scripts/check_rerun.py sectigo build/sectigo.json

python scripts/retirement.py --archive-dir raw --output build/retirement.json \
  2023-02-01 2023-05-30
python scripts/check_rerun.py retirement build/retirement.json
```

If a script reports a missing archive, confirm the filename and make sure the download finished. If an input hash differs, verify the historical date and download source. If the Sectigo registry hash differs, use the pinned mirror shown above. The Amazon broad test is expected to report a failed primary gate. The same-site follow-up explains the operator-attribution discrepancy separately. A matched observation in a frozen cohort does not imply that every deployment under the same CA behaves identically.

## Verification and interpretation

The broad-window reruns reproduced the reported cohort sizes, concentration ranges, and accounting. The Amazon event, Amazon attribution audit, and Sectigo confirmation matched the saved JSON from the original study. The Amazon retirement audit reproduced 26,839 February and 23 May verified presentations of the old intermediate. One May HTTP timestamp was unreadable. The leaf validity classification describes the leaf's printed date interval at observation time. Browser acceptance and user outages require other evidence.
