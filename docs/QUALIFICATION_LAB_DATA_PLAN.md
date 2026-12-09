# Qualification Lab Data Sources and Privacy Rules

Date: 2026-12-09
Status: Candidate lab data plan; no production data source is connected

## Purpose and boundary

The lab may combine official public-sector reference data with synthetic or privacy-reduced feature records to exercise the S/F/A interfaces and failure controls. This enables realistic test shapes without importing customer, patient, employee, or bank records.

Public reference data can provide laws, institution catalogs, service catalogs, public procurement records, and environmental context. It cannot provide an authenticated customer or employee identity, personal credit report, live account entitlement, or clinical record.

A feature vector that has been anonymized or pseudonymized is not proof of identity or authorization. A-axis tests use synthetic, explicitly test-only signed claims; production A must use an authorized identity and permission source.

## Official Taiwan public-source candidates

| Source | Candidate lab use | Access and freshness noted in official catalog | Limits |
|---|---|---|---|
| FSC, Financial Institution Basic Information Inquiry, dataset 6041 | Financial entity scope and institution-reference checks | Free; Open Government Data License v1; irregular updates; CSV and OAS API documentation are listed | Not an account/customer database, credit file, or user authorization source |
| FSC, regulations open-data catalog | Versioned citations and rule-to-source links for the financial candidate profile | Official FSC open-data index | Must record provision, effective date, applicability, and retrieval digest; catalog presence alone is not legal interpretation |
| NHI, contracted medical institution roster, dataset 168341 | Healthcare entity-scope and facility-status test inputs | Free; Open Government Data License v1; daily update; CSV/API documented | Public institution fields only; not patients, practitioners' live credentials, or clinical records |
| NHI, medical institution service items, dataset 168342 | Healthcare service-code and workflow-scope tests | Free; Open Government Data License v1; daily update; CSV/API documented | Service catalog only; not evidence that a particular patient is eligible or that a provider is clinically authorized |
| Taoyuan City, procurement cases 2022–2024 ROC, dataset 170202 | Government-workflow policy and procurement-record test fixtures | CSV resources and city API documentation listed; annual refresh | Historical period is explicit; do not treat it as current procurement state |
| Central Weather Administration open-data platform | Edge-AI environmental context and stale-feed/offline tests | Platform API uses a valid member authorization code | Requires a platform token; token is a secret and must not be committed to Git |

Two official CSV sources were actually fetched and immediately reduced to aggregate-only outputs on 2026-12-09 UTC: FSC dataset 6041 (5,293 rows, 9 columns; raw SHA-256 03d4b05c21450794fe611176a106823bb01adf5efc9d7fa995b108afbc5472a3) and Taoyuan procurement dataset 170202 (8,166 rows, 18 columns; raw SHA-256 ac23d27db9b0329f6c10d732ea7ac2dc5a9e992cf50d020a220ab919363e010a). Raw CSV rows were not persisted; only field names, counts, byte counts, and source digests were retained. The NHI contracted-facility endpoint returned HTTP 503 during this attempt and is recorded as unavailable; the service-items endpoint was not fetched. These results are candidate-lab ingestion evidence only, not source signatures or production data validation. Each future fetch must record the exact resource URL, agency, dataset/resource ID, license, retrieval time, update time, content type, byte length, and SHA-256, and re-check source terms and availability.

## Feature-only test data for ambiguous cases

Use small, explicit, purpose-limited features rather than raw records. Example candidate features:

- Financial: product-risk band, risk-tolerance band, debt-burden band, concentration band, fee percentile band, transaction-purpose category.
- Healthcare: workflow type, urgency band, clinician-role class, patient-safety escalation flag, data-purpose code. Use generated cases; do not import patient records.
- Enterprise and government: role class, permission-scope class, resource sensitivity band, approval-limit band, department/agency pseudonym.
- Edge AI: device family, firmware version, sensor ranges/buckets, connectivity state, freshness age, policy/model digest. Do not retain serial numbers, MAC addresses, or precise location in candidate fixtures.

Use coarse buckets, remove direct identifiers, avoid exact dates and precise locations, and review combinations that could single out a person or small group. Prefer generated synthetic records when even a de-identified source row could be linked back to an individual.

Every record must carry an explicit data class:
- PUBLIC_REFERENCE
- AGGREGATED
- DEIDENTIFIED_CANDIDATE
- SYNTHETIC_TEST_ONLY

The data class, source, purpose, transformation version, and permitted use are included in the lab provenance manifest. Production decision code must reject SYNTHETIC_TEST_ONLY inputs unless running in an isolated test profile.

De-identification is a risk-reduction measure, not automatic permission to reuse data. Assess whether combinations can identify a person, whether the original source permits the intended use, and whether access, notice, consent, retention, or deletion obligations apply. Taiwan's Personal Data Protection Act limits collection, processing, and use to a specific purpose and necessary scope with a proper and reasonable connection.

## Lab acceptance rules

1. A source fetch failure, invalid digest, stale required input, revoked source, or unrecognized license is visible and cannot silently become a pass.
2. Public-reference data may support F rule provenance and resource scope; it never substitutes for S model evidence or A identity/authorization.
3. Synthetic and privacy-reduced records are tagged end to end and are excluded from production acceptance claims.
4. Logs and receipts include provenance and digests, not raw personal attributes that are unnecessary to verify the decision.
5. Tests include missing data, stale data, altered source bytes, invalid authorization, and feature-bucket boundary cases.
6. A profile may be called production-connected only after its actual provider identity, authorization method, permitted-use basis, freshness behavior, and failure controls are verified.

## Sources

- FSC institution data: https://data.gov.tw/dataset/6041
- FSC regulations open data: https://law.fsc.gov.tw/opendata/index.html
- NHI contracted institution roster: https://data.gov.tw/dataset/168341
- NHI institution service items: https://data.gov.tw/dataset/168342
- Taoyuan procurement data: https://data.gov.tw/dataset/170202
- Central Weather Administration open data: https://opendata.cwa.gov.tw/
- Taiwan Personal Data Protection Act: https://law.moj.gov.tw/LawClass/LawAll.aspx?PCode=I0050021
