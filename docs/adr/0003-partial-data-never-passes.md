# Partial data can prove a Finding, but never a pass

`ssc` can run without root, so a Check may be able to read only part of what it needs. A problem found in a partial search is a `FAIL`, because one bad file is enough proof. Finding nothing in a partial search is `SKIPPED`, because the unread part could hold a problem. This gives more skipped Results without root, but a `PASS` can be trusted.

**Decided by**: suggested by Claude, accepted by the project owner, building on the owner's original rule that unknown is not a pass. The owner added that the evidence must say when the search was incomplete.
