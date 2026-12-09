# Superseded architecture note

This document previously described an “open-source foundation” that included
the runtime gate. That wording conflicts with the product decision to keep the
RRCA core private.

The controlling architecture and publication boundary is now
[Runtime Trust Product Architecture](TRUST_PRODUCT_ARCHITECTURE.md):

- The RRCA decision core, enterprise rule libraries, and customer-specific
  integrations remain private.
- Public release candidates are limited to the receipt specification, offline
  verifier, interoperability vectors, generic SDK/adapter contracts, and
  synthetic demos, subject to clean-room export and independent review.
- Product architecture targets are not implementation or release claims.

Do not use the former open-core tier table in this file for planning or
publication decisions.
