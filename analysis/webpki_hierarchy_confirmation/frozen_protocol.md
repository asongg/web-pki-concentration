# Final hierarchy-aware confirmation

Frozen before inspection of post-transition archive outcomes.

## Separate historical event

Sectigo publicly documented its 2025 transition to new public root hierarchies for new TLS issuance, with EV on April 15, OV on May 15, and DV on June 2. Existing certificates may remain valid through expiration. Use the April 1, 2025 Crawler.Ninja archive already available and December 1, 2025, approximately six months after the last listed TLS transition. These dates bracket the documented rollout. The post-date is an intermediate renewal-period observation, not a claim of complete migration. If the archive does not exist, do not choose dates based on concentration outcomes. [Sectigo timeline](https://www.sectigo.com/sectigo-public-root-cas-migration)

The April baseline overlaps the endpoint of the previous 2024–2025 confirmation, but the subsequent window and documented policy are distinct. All data are historical snapshots from the same crawler platform.

## Identity definitions and frozen population

Match unique canonical websites having a named issuer at both dates. Verify the directly presented issuing certificate's signature on the recorded end-entity certificate. Use SPKI identity for the verified direct key. Attribute the exact issuing certificate fingerprint using the full, already downloaded November 27, 2026 CCADB report (10,438 records, SHA-256 731818fc9831ae50eaedeab50d74af0c389ad8ca2525111ac3f1c94e0bcb799c). This is the same registry snapshot used to generate earlier subsets. Restrict certificate records to their recorded validity windows; resolve unique owner labels, retain ambiguity. Define root owner from CA Owner and subordinate operator from Subordinate CA Owner, falling back to CA Owner when blank, as in earlier work. These are snapshot-attributed identities. The registry cannot establish historical operational control for every observation.

Normalize only the known corporate labels Sectigo and Sectigo (Europe) into the Sectigo event category. Keep subordinate and root attribution distinct. The event cohort comprises websites with exact registry root owner Sectigo at both dates. The comparator comprises websites with any other unchanged resolved root owner. The joint-stable event and comparator are the subsets whose exact subordinate-operator label is also unchanged at both dates. Neither definition equates the subordinate operator to the root owner or the certificate's reported issuer organization.

For a fixed set of owner-stable observations, calculate pair-weighted conditional directly verified issuer-key HHI: within each stable owner group compute HHI and weight by squared matched group size, normalized over the selected cohort. Use root-owner groups and separately joint (root owner, subordinate operator) groups. Conditioning on joint-stable groups directly tests redistribution within unchanged attributed ownership layers. Compare event and comparator changes. The two-sided material criterion is specified because a hierarchy replacement may either concentrate or disperse issuing-key usage.

The reported-organization audit uses exact case-folded issuer organization strings Sectigo, Sectigo Limited, Sectigo (Europe), Sectigo Europe Limited, Comodo CA, Comodo CA Limited, and Comodo CA Ltd. Sectigo publicly identifies Comodo CA as its former brand. This cohort requires an event alias at both dates. It is a coverage/attribution audit rather than the exact primary grouping. Do not alter those labels after inspection. [Corporate rebrand](https://www.sectigo.com/resource-library/comodo-ca-rebrands-as-sectigo)

## Primary decision

All of the following are required:
- At least 1,000 event and 10,000 comparator matched observations in both exact root-stable and exact joint-stable tests.
- At least 95% direct-key resolution and exact root and subordinate attribution on each endpoint of the entire matched named-issuer population. The separately defined reported-organization event candidate cohort must contain at least 1,000 observations and achieve the same marginal quality thresholds; report actual root/operator agreements separately without requiring the different ownership layers to be equal.
- In both the root-only and joint tests, the event conditional HHI change has absolute magnitude >= 0.05 and the event-minus-comparator change has absolute magnitude >= 0.05 in the same direction as the event change. The direction of event change must agree across the two tests. Exact attribution requires verified direct key identities, so these are complete-case cohort estimates. Report selection, coverage and fraction of root-stable observations also subordinate-stable.
- Retain the original broad pooled top-three and stable-other HHI reversal tests as secondary scope assessments using all eight name/exact registry attribution conventions and the full matched denominator. Their signs are not part of the hierarchy-aware primary test, because the independent-event evidence concerns the more general within-owner mechanism.

If all gates pass, the two historical episodes with exact stable-owner evidence and this prospectively frozen distinct event support a confident Level 3 rating under the agreed rubric. If not, report the failed criteria and retain the Level 2.5 benchmark. This is an observational study, and causal policy effects, actual physical independence, and client trust-path selection are outside its empirical claims. No site identifiers, certificate materials, key identities or rankings are retained.
