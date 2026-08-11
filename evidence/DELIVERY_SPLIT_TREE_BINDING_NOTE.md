# Delivery assembler — SPLIT acceptance must bind the exact rule tree

The recovered assembler checks only that an existing `SPLIT_ACCEPTANCE.json` says `PASS`, then independently copies the **current** `RUNTIMETRUST_regrule_v1` tree into the package. Without a tree identity inside the acceptance record, a historical PASS for tree A can be combined with a changed tree B.

Candidate fix:

1. compute a deterministic `regulation_rule_tree_sha256` from sorted relative path + file SHA-256 pairs;
2. require SPLIT acceptance to contain that exact value;
3. refuse missing binding as `SPLIT_RULE_TREE_UNBOUND`;
4. refuse mismatch as `SPLIT_RULE_TREE_MISMATCH`;
5. record the same tree SHA in the package manifest.

Focused falsification: **5/5 PASS**. See `DELIVERY_SPLIT_TREE_BINDING_01.json` and `delivery_assembler_split_tree_binding.patch`.

This is an evidence/candidate patch only because the canonical assembler source is not currently present in this repository.
