# Qualification Lab Data Minimization

Status: engineering control for qualification-lab fixtures; not a legal opinion
or production privacy approval.

## Purpose and permitted use

The lab uses public or synthetic data only to exercise source ingestion,
schema handling, aggregate-count generation, and receipt workflows. Public
institutional datasets are not evidence of a person's identity, eligibility,
consent, authorization, creditworthiness, health status, or production policy.
They MUST NOT be used to make individual decisions or to infer attributes about
named or identifiable people.

Before adding any source, record its controller, official source URL, stated
purpose, license/terms, fields needed, retrieval time, retention, and the
specific test case it supports. If the source purpose or lawful basis is
unclear, do not fetch it. A public URL alone does not establish that every
downstream use is necessary or lawful.

## Data minimization controls

- Prefer synthetic records. Use public institutional-level data only where it
  adds a necessary test dimension.
- Fetch only from a reviewed HTTPS host and source registry entry. Impose
  response-size and content-type limits.
- Keep source rows in process memory only. Persist aggregate counts, column
  names, retrieval metadata, and cryptographic digests; do not persist raw rows.
- Do not retain direct identifiers, contact details, health data, credentials,
  or customer/bank records in the qualification lab.
- Do not treat hashing, tokenization, masking, or removing names alone as
  anonymization. If a person may be identified directly or indirectly, treat
  the data as personal data and stop unless the purpose, legal basis, notice,
  safeguards, and retention have been approved for that use.
- Keep source access separate from agent execution and signing keys. Do not
  copy data to logs, prompts, receipts, CI artifacts, or external services.
- Add a deletion path and retention deadline before any personal-data source
  is approved. Record access and deletion evidence.

## Taiwan law alignment

The lab's collection and processing must stay within the specific purpose's
necessary scope and maintain a proper and reasonable relationship to that
purpose. Sensitive categories, including medical and health data, require the
separate conditions and safeguards applicable under law. Public availability
does not remove the need to assess purpose and scope.

Reference: Taiwan Personal Data Protection Act, Articles 5 and 6,
https://law.moj.gov.tw/LawClass/LawAll.aspx?pcode=I0050021

This note is an engineering baseline. A future production or customer dataset
requires a separate purpose, legal-basis, field-minimization, retention,
access-control, and security review. The qualification lab is not production
S/F/A acceptance.
