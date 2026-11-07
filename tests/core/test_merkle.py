"""RFC 6962 Merkle tree hashing, inclusion proofs and consistency proofs."""

import hashlib
import itertools

import pytest

from bpc.core.merkle import (
    MerkleError,
    consistency_proof,
    inclusion_proof,
    leaf_hash,
    root_hash,
    verify_consistency,
    verify_inclusion,
)

# Leaves and expected roots from the Certificate Transparency reference test
# vectors (certificate-transparency-go merkletree tests, RFC 6962 hashing).
CT_LEAVES = [
    bytes.fromhex(h)
    for h in [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ]
]
CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


def _leaves(n):
    return [leaf_hash(d) for d in CT_LEAVES[:n]]


def test_empty_tree_root_is_sha256_of_empty_string():
    assert root_hash([]) == hashlib.sha256(b"").digest()


@pytest.mark.parametrize("n", range(1, 9))
def test_ct_reference_roots(n):
    assert root_hash(_leaves(n)).hex() == CT_ROOTS[n - 1]


def test_leaf_and_node_hashes_are_domain_separated():
    # A two-leaf tree's root must not equal the leaf hash of the concatenated
    # leaf hashes (the second-preimage attack RFC 6962's prefixes prevent).
    a, b = leaf_hash(b"a"), leaf_hash(b"b")
    assert root_hash([a, b]) != leaf_hash(a + b)
    assert root_hash([a, b]) == hashlib.sha256(b"\x01" + a + b).digest()


def test_odd_leaf_is_not_duplicated():
    # The legacy bug: duplicating the last node made [a,b,c] and [a,b,c,c]
    # share a root. RFC 6962 trees must not.
    a, b, c = (leaf_hash(x) for x in (b"a", b"b", b"c"))
    assert root_hash([a, b, c]) != root_hash([a, b, c, c])


@pytest.mark.parametrize("n", range(1, 20))
def test_inclusion_proofs_verify_for_every_leaf(n):
    leaves = [leaf_hash(bytes([i])) for i in range(n)]
    root = root_hash(leaves)
    for i in range(n):
        proof = inclusion_proof(leaves, i)
        assert verify_inclusion(leaves[i], i, n, proof, root)


def test_inclusion_proof_rejects_wrong_leaf_index_or_root():
    leaves = [leaf_hash(bytes([i])) for i in range(7)]
    root = root_hash(leaves)
    proof = inclusion_proof(leaves, 3)
    assert not verify_inclusion(leaves[4], 3, 7, proof, root)
    assert not verify_inclusion(leaves[3], 2, 7, proof, root)
    assert not verify_inclusion(leaves[3], 3, 7, proof, b"\x00" * 32)
    assert not verify_inclusion(leaves[3], 3, 7, proof[:-1], root)
    assert not verify_inclusion(leaves[3], 3, 7, proof + [b"\x00" * 32], root)


@pytest.mark.parametrize("m,n", [(m, n) for n in range(1, 18) for m in range(1, n + 1)])
def test_consistency_proofs_verify_for_every_size_pair(m, n):
    leaves = [leaf_hash(bytes([i])) for i in range(n)]
    proof = consistency_proof(leaves, m)
    assert verify_consistency(m, n, root_hash(leaves[:m]), root_hash(leaves), proof)


def test_consistency_detects_rewritten_history():
    old = [leaf_hash(bytes([i])) for i in range(5)]
    forked = old[:2] + [leaf_hash(b"forged")] + old[3:] + [leaf_hash(b"new")]
    proof = consistency_proof(forked, 5)
    assert not verify_consistency(5, 6, root_hash(old), root_hash(forked), proof)


def test_consistency_rejects_tampered_proofs():
    leaves = [leaf_hash(bytes([i])) for i in range(11)]
    for m in (3, 4, 7):
        proof = consistency_proof(leaves, m)
        old_root, new_root = root_hash(leaves[:m]), root_hash(leaves)
        for i in range(len(proof)):
            bad = list(proof)
            bad[i] = hashlib.sha256(bad[i]).digest()
            assert not verify_consistency(m, 11, old_root, new_root, bad)
        assert not verify_consistency(m, 11, old_root, new_root, proof + [b"\x00" * 32])


def test_consistency_same_size_needs_empty_proof_and_equal_roots():
    leaves = [leaf_hash(bytes([i])) for i in range(4)]
    r = root_hash(leaves)
    assert consistency_proof(leaves, 4) == []
    assert verify_consistency(4, 4, r, r, [])
    assert not verify_consistency(4, 4, r, b"\x00" * 32, [])


def test_invalid_arguments_raise():
    leaves = [leaf_hash(b"x")]
    with pytest.raises(MerkleError):
        inclusion_proof(leaves, 1)
    with pytest.raises(MerkleError):
        consistency_proof(leaves, 2)
    with pytest.raises(MerkleError):
        consistency_proof(leaves, 0)
    assert not verify_consistency(2, 1, b"", b"", [])
    assert not verify_inclusion(leaves[0], 1, 1, [], root_hash(leaves))


def test_proof_sizes_are_logarithmic():
    leaves = [leaf_hash(i.to_bytes(4, "big")) for i in range(1000)]
    for i in itertools.islice(range(0, 1000, 97), None):
        assert len(inclusion_proof(leaves, i)) <= 10
