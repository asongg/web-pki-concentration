# Web PKI Concentration at Multiple Levels

Austin Song

University of Virginia

This artifact measures CA-owner and issuing-key concentration from archived TLS scans. GPT-6.2 Sol was used to help with parts of ideation for going about coding as well as portions of the actual development itself.

## Quick reproduction

From the repository root, use Python 3.11 or newer.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python scripts/smoke_test.py
python scripts/reproduce.py --output build
```

The smoke test checks SQL parsing, certificate signature verification, and HHI on synthetic data. The quick run rebuilds the figures and CSVs in `build/` from the saved aggregates.

| Output | Expected result |
| --- | --- |
| `broad_hhi.csv`, `broad_hhi.pdf` | Owner HHI rises and key HHI falls in both stable-other windows |
| `decomposition.csv` | Stable-owner sites account for 99.16% and 99.37% of net key-HHI decline |
| `events.csv`, `event_hhi.pdf` | Amazon 1.000 to 0.391; Sectigo 0.365 to 0.188; other CAs 0.562 to 0.553 |
| `largest_key.csv` | Amazon's largest key share falls from 100% to 46.1% |
| `retirement.csv` | 26,839 February and 23 May verified old-chain observations; two May leaves within their printed dates |

## Full reproduction from source archives

Download the two ZIPs for your experiment from the [Crawler.Ninja archive index](https://scans.io/data/crawler.ninja/index.html) into `raw/`. Keep the original filenames and leave the ZIPs packed. Note that this is not a quick download, as the full set of archives is about 30 GB.

| Analysis | Archives |
| --- | --- |
| May 2024 to March 2025 | `01-05-2024.zip`, `01-03-2025.zip` |
| April 2024 to April 2025 | `01-04-2024.zip`, `01-04-2025.zip` |
| Amazon event and attribution audit | `01-09-2022.zip`, `01-12-2023.zip` |
| Sectigo confirmation | `01-04-2025.zip`, `01-12-2025.zip` |
| Amazon retirement audit | `01-02-2023.zip`, `30-05-2023.zip` |

Check downloads by scan date, this example uses the two archives for the Amazon retirement audit.

```sh
mkdir -p raw build
python scripts/check_inputs.py raw 2023-02-01 2023-05-30
```

For Sectigo, also download the pinned CCADB snapshot. The broad windows and Amazon event analysis use the CCADB subset included in the repository.

```sh
curl -fL \
  https://raw.githubusercontent.com/crtsh/ccadb_data/69c03809661d7cfe293554f7c717fac9e6d5b40c/data/AllCertificateRecordsCSVFormatV5 \
  -o raw/ccadb-2026-11-27.csv
```

The snapshot's SHA-256 is `0cb5aab5412c20c0a07145e1279dbc8972961db0639f058ac80c0a64e6d361f2`. If you already have the original CCADB CSV, `--registry` also accepts it (SHA-256 `731818fc9831ae50eaedeab50d74af0c389ad8ca2525111ac3f1c94e0bcb799c`).

Run the commands for the archives you downloaded. `check_rerun.py` compares each result with the saved reference.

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

The Amazon broad run is expected to report a failed primary gate. The attribution audit checks why the operator match returned zero sites.
