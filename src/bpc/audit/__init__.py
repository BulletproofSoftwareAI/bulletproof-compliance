"""bp-audit: one ordered, verifiable timeline of a build, read from every audit trail that exists.

Each Bulletproof tool keeps its own record of what an agent did: this ledger, the
authorization broker's signed decision ledger, governance's audit database, the
validation gate's verdict files, the conductor kernel's audit lines, the event
router's routing log, memory's guardrail proofs and Claude Code's own session
transcript. bp-audit reads whichever of those are present, keeps the entries that
belong to one build (a conductor run id, a Claude Code session id, or any other id
the tools stamped), checks every hash chain and signature it can, and merges the
entries into one timeline.

It is read-only: it never writes to a ledger, a database or a transcript. Its only
output is the timeline itself, as hash-chained JSON lines (optionally closed by a
signed checkpoint in the ledger's own C2SP note format) and as a Markdown report.

A source that is not installed is reported as absent and skipped. Every entry says
how far it can be trusted (`integrity`): verified (a signature or signed checkpoint
over it checked out), chained (its hash chain is intact but nothing pinned signs it),
unverified (the source keeps no tamper evidence) or failed (the source's chain or
signatures did not verify).
"""
