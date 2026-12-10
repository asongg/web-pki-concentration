# Web PKI issuing-credential granularity milestone

This is an optional research extension built on the completed multi-provider CA-concentration benchmark. The earlier benchmark and its five-sample metric audit remain an independently usable checkpoint. This milestone asks whether the same set of websites can exhibit different longitudinal concentration trends depending on whether their certifying organizations or their directly presented issuing-CA credentials define the measurement unit.

## Design

The two Crawler.Ninja archives are dated 1 May 2024 and 1 March 2025. The comparison reuses the previous strict matched cohort of 175,589 archive observations at each date (66,530 stable exact Cloudflare-labelled and 109,059 stable other nonlegacy Server-header-labelled observations), including the previous named-issuer requirement. Server headers are observational proxies and are not independently verified hosting relationships. All host matching is performed within the original local analysis environment.

The earlier measurement grouped reported certificate issuer names using the CCADB snapshot and four normalization conventions distinguishing operator versus root owner and snapshots versus historical ownership correction. This milestone additionally decodes the archived leaf and presented chain, verifies the direct issuing certificate signature, and measures the distribution of exact DER SubjectPublicKeyInfo identities, exact CA certificate identities when uniquely identified, and terminal presented CA key identities along uniquely linked verified chains. A fingerprint match to historical-validity-filtered rows in the available CCADB subset is a sensitivity check for owner attribution. The archived chain is not assumed to contain all possible paths or the trust anchor selected by a specific client.

HHI is the sum of squared identity shares. The largest and top-three shares are the sums of the largest one and three groups respectively. The denominator is the full fixed matched cohort, and unresolved observations remain in each endpoint's bounds. For HHI, unresolved mass is permitted to contribute zero to the lower bound and all join the largest observed group for the upper bound. Differences use opposite endpoint bounds. These are conservative missing-identity intervals, not sampling confidence intervals. Identity labels are processed in memory and only aggregate results are saved.

The primary hypothesis and secondary metrics were frozen before the full archive scan, in frozen_protocol.md. The original CA-owner results are checked directly against the previous validated benchmark during the scan. An additional exploratory analysis of the independent HTTP Archive source uses the earlier issuer-name count matrices as a proxy, with their original checksums and omitted-tail bounds. The proxy cannot identify exact issuing keys or certificates.

## Decision and full-scan results

**Advance this extension as a candidate for a stronger contribution. Preserve the earlier benchmark as the fallback.** The primary hypothesis did not pass: pooled issuer-key HHI decreases alongside pooled owner HHI. Several prespecified secondary measurements reveal substantial opposing changes across identity levels. The pooled top-three result is also present in the independent issuer-name sensitivity, which supports further validation at the exact credential level.

The scan processed 419,751 and 830,695 input rows, reproduced all earlier fixed-cohort owner HHI bounds and matched counts, and verified a unique direct issuer public-key identity on 174,014 (99.10%) and 174,174 (99.19%) of the 175,589 paired observations at the two dates. Exact fingerprint-linked owner attribution covers 173,874 (99.02%) and 174,049 (99.12%) observations. Under the operator snapshot mapping, the two attribution methods agree wherever both resolved (173,872 and 174,047 observations). The other three conventions also have zero disagreements wherever both mappings resolve.

The table reports the envelope across all eight owner-definition/mapping combinations (four original name-linked and four exact-certificate-linked conventions), compared with the direct signature-verified issuer key. HHI changes are raw differences and share changes are percentage points. All intervals preserve the entire cohort denominator.

| Population and measure | CA owner | Direct issuer public-key identity |
|---|---:|---:|
| Cloudflare-labelled, HHI | +0.37900 to +0.37944 | +0.44089 to +0.44096 |
| Cloudflare-labelled, largest share (pp) | +42.36 to +42.38 | +42.26 to +42.27 |
| Cloudflare-labelled, top-three share (pp) | -0.08 to -0.06 | +10.17 to +10.17 |
| Other stable headers, HHI | +0.00121 to +0.03522 | -0.18341 to -0.16189 |
| Other stable headers, largest share (pp) | +0.63 to +3.61 | -31.22 to -28.48 |
| Other stable headers, top-three share (pp) | -1.57 to +2.32 | -12.98 to -10.25 |
| Full matched pool, HHI | -0.03144 to -0.00980 | -0.03203 to -0.02005 |
| Full matched pool, largest share (pp) | -11.64 to -9.78 | -4.95 to -3.25 |
| Full matched pool, top-three share (pp) | +0.47 to +3.71 | -4.39 to -2.69 |

The most substantial identity-level reversal in the Crawler.Ninja sample occurs in the 109,059 stable other-header observations. Owner HHI increases under every one of the eight conventions, including the more conservative exact-certificate sensitivity, while direct issuer-key HHI declines by at least 0.16189. Their largest shares also move in opposing directions. The 66,530 Cloudflare-labelled observations exhibit an opposite-sign change in the top-three share (owner −0.081 to −0.063 pp; key +10.165 to +10.171 pp). In the pooled sample the owner top-three share increases by 0.47–3.71 pp, while the direct issuer-key share decreases by 2.69–4.39 pp. Using exact issuer certificate identity yields essentially the same direct-issuer results. Using the terminal presented CA key yields a pooled largest-share increase of 1.19–3.04 pp despite the decrease at the owner level. The terminal identity measurement describes the final presented certificate along the verified chain.

The paired transition accounting provides supporting evidence of activity hidden by organizational grouping. Among observations for which both owner and direct issuing key are resolved at both dates and the operator-snapshot owner is unchanged, 100,585 of 135,581 (74.19%) change their directly observed issuing public-key identity. All 21,877 observations matching the previously validated Cloudflare-associated issuer transfer change their direct issuer key. These transitions are observed endpoints; the data do not establish the reason for every transition. They are compatible with ordinary certificate renewal, issuance redistribution and changes in intermediate certificates.

The arithmetic transfer accounting and additional exact certificate/terminal key measures are retained in results.json. They are secondary sensitivities. Figure granularity_results.png illustrates the HHI and top-three changes, with different horizontal ranges by panel. Dots are the interval midpoints and bars indicate unresolved-identity bounds.

## Novelty judgment

Prior studies already quantify CA ownership, individual intermediate CA usage, certificate chains and cross-signing. The specific candidate contribution is a matched, longitudinal demonstration that the direction of measured Web PKI concentration can depend simultaneously on provider-labelled population and CA identity granularity. The new result persists under robust missing-identity bounds and an exact-certificate registry match. The distinction provides concrete empirical insight adjacent to the open question about provider-associated CA concentration in Habib et al. (SIGCOMM 2025, §8). The difference from earlier intermediate-distribution studies is the fixed-population cross-level comparison in this migration period. See novelty_review.md for closest related work and the scope of the literature search.

The pooled HHI hypothesis was rejected on this sample. The promising results above are prespecified secondary tests, so the strongest next step is a fresh longitudinal confirmation with the exact credential-level data and a frozen hypothesis focused on the pooled top-three discrepancy and the other-header HHI discrepancy. The HTTP Archive issuer-name analysis is corroboration of the former at a proxy identity level, and its sample definitions overlap. The other-header HHI reversal has one direct dataset so far. The sample conditions, CA registry coverage, and dates bound the claims. Credential diversity is distinct from operator independence, infrastructure isolation, trust-path selection, or measured operational resilience. No causal effect of a specific policy is identified by this phase alone.

This is a stronger empirical novelty candidate than the existing benchmark because it shows both an additional measurement dimension and sizeable matched reversals rather than merely introducing another concentration metric. General novelty is plausible on the searched prior work. Top-tier acceptance and comprehensive priority remain unestablished.

## Reproduce

Run the milestone beside the previous project directories in the existing workspace with Python 3, cryptography, and matplotlib. The raw archived data and prior milestone inputs are reused in place.

- `python3 pilot.py --archive-dir PATH --output pilot-rerun.json` checks issuing-key coverage on a bounded sample.
- Run `python3 ../webpki_matched_independent/matched_replication.py --mode full` to generate the owner reference. Then run `python3 measure.py --archive-dir PATH --output measurement-rerun.json` to verify the same archives at the key and certificate levels. Both scripts accept the same archive filenames. The owner reference script expects them in `archives/` beside that script. Use `--source PATH` with `measure.py` if the baseline code, registry, schema, and generated owner reference are in a different location.
- `python3 issuer_name_sensitivity.py --desktop PATH --mobile PATH --output sensitivity-rerun.json` reruns the optional HTTP Archive sensitivity. The desktop folder needs `issuer_counts.tsv` and its `provenance.json`. The mobile folder needs `mobile_issuer_counts.tsv`, `holdout_tail.tsv`, and its own `provenance.json`.
- `python3 plot.py --results measurement-rerun.json --output granularity-rerun.png` plots the new results. Without `--results`, it reads the saved `results.json`.

The source material and comparison to prior published studies are documented in novelty_review.md. This package is an extension of the earlier experiment, which provides the input archives and supporting data; those large inputs are not duplicated.

## Independent issuer-name sensitivity

Four previously evaluated HTTP Archive sample definitions provide an exploratory check at the reported issuer-name level. These include nested and overlapping samples. All comparisons use the fixed population of the respective earlier owner-concentration audit. The owner columns are the envelopes over the four prior mapping conventions. Every change is in percentage points.

| Sample | N | Owner largest share | Issuer-name largest share | Owner top-three share | Issuer-name top-three share |
|---|---:|---:|---:|---:|---:|
| HTTP Archive desktop | 385,189 | -10.95 to -9.39 | -11.24 to -10.01 | +1.11 to +3.04 | -3.20 to -1.97 |
| HTTP Archive mobile | 395,255 | -11.16 to -9.75 | -10.43 to -9.34 | +1.20 to +3.27 | -3.17 to -2.08 |
| Mobile desktop-disjoint | 26,287 | -7.42 to -7.21 | +3.07 to +3.07 | +1.96 to +3.27 | -2.34 to -2.34 |
| Mobile desktop-unseen | 14,544 | -6.17 to -5.90 | +4.28 to +4.28 | +1.66 to +3.77 | -2.76 to -2.76 |

The pooled top-three share changes have opposite signs in all four sample definitions. In the two mobile holdout definitions, the largest share also changes sign across identity levels. Issuer-name aggregation can conflate different certificates or keys and distinguish names assigned to the same key, so this evidence is a name-based sensitivity rather than an exact cryptographic replication.
