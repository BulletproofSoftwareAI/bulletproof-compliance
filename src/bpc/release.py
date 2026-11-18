"""The published release that setup instructions pin to.

The connect wizard, the README and the witness template tell a team what to
run: a GitHub Action in a job holding an OIDC token or write permission, and a
`pip install` on developer machines. A branch or a tag can be moved by anyone
who can push to this repository, and the code those jobs run would move with
it. So every instruction names a full commit SHA, with the tag beside it for
readers.

A commit cannot contain its own SHA, so these always name the newest release
that is already published. The release process sets both after it pushes a
tag: RELEASE_TAG to the tag and RELEASE_COMMIT to the commit the tag peels to
(`git rev-parse TAG^{commit}`). tests/server/test_deploy_files.py checks that
the files under action/ and the README agree with them.
"""

from __future__ import annotations

REPOSITORY = "BulletproofSoftwareAI/bulletproof-compliance"
RELEASE_TAG = "v0.1.0.dev11"
RELEASE_COMMIT = "ff7c5f316434c0a7c34143e712509486ec6217cd"

# actions/checkout, by commit (the pin used across the organisation's workflows).
CHECKOUT = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4"


def action(name: str) -> str:
    """`uses:` value for one of this repository's Actions (`ingest` or `witness`), pinned to the release commit."""
    return f"{REPOSITORY}/action/{name}@{RELEASE_COMMIT}  # {RELEASE_TAG}"


def package(extra: str = "") -> str:
    """pip requirement for the client (not on PyPI), pinned to the release commit."""
    return f"bulletproof-compliance{f'[{extra}]' if extra else ''} @ git+https://github.com/{REPOSITORY}@{RELEASE_COMMIT}"
