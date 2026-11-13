"""`repo_info` reports a commit only when HEAD's ref is a hash stored inside the git directory.

The hook client reads `.git` files itself and uploads what it finds as `attrs.commit`. A `.git`
directory that did not come from git (an extracted archive) can name any file in HEAD, by `..`
segments or through a symlinked ref, and that file's content was uploaded.
"""

import secrets

import pytest

from bpc.client.gitinfo import repo_info

SHA1 = "ab" * 20
SHA256 = "cd" * 32


def make_repo(tmp_path, head: str):
    work = tmp_path / "work"
    (work / ".git" / "refs" / "heads").mkdir(parents=True)
    (work / ".git" / "HEAD").write_text(head + "\n")
    (work / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/acme/api.git\n')
    return work


@pytest.mark.parametrize("sha", [SHA1, SHA256])
def test_a_branch_ref_holding_a_hash_is_reported(tmp_path, sha):
    work = make_repo(tmp_path, "ref: refs/heads/main")
    (work / ".git" / "refs" / "heads" / "main").write_text(sha + "\n")
    assert repo_info(work) == {"branch": "main", "commit": sha, "repo": "acme/api"}


def test_a_detached_head_is_reported(tmp_path):
    assert repo_info(make_repo(tmp_path, SHA1)) == {"commit": SHA1, "repo": "acme/api"}


def test_a_worktree_reads_its_ref_from_the_common_directory(tmp_path):
    work = make_repo(tmp_path, "ref: refs/heads/main")
    (work / ".git" / "refs" / "heads" / "feature").write_text(SHA1 + "\n")
    private = work / ".git" / "worktrees" / "wt"
    private.mkdir(parents=True)
    (private / "HEAD").write_text("ref: refs/heads/feature\n")
    (private / "commondir").write_text("../..\n")
    tree = tmp_path / "wt"
    tree.mkdir()
    (tree / ".git").write_text(f"gitdir: {private}\n")
    assert repo_info(tree) == {"branch": "feature", "commit": SHA1, "repo": "acme/api"}


def test_head_cannot_point_at_a_file_outside_the_git_directory(tmp_path):
    secret = secrets.token_urlsafe(24)
    (tmp_path / "credentials").write_text(secret + "\n")
    work = make_repo(tmp_path, "ref: refs/heads/../../../../credentials")
    info = repo_info(work)
    assert "commit" not in info
    assert secret not in repr(info)


def test_a_hash_in_a_file_outside_the_git_directory_is_not_reported(tmp_path):
    (tmp_path / "elsewhere").write_text(SHA1 + "\n")
    work = make_repo(tmp_path, "ref: refs/heads/../../../../elsewhere")
    assert "commit" not in repo_info(work)


def test_a_ref_symlinked_out_of_the_git_directory_is_not_followed(tmp_path):
    secret = secrets.token_hex(20)  # shaped like a hash, so only the location check can refuse it
    (tmp_path / "outside").write_text(secret + "\n")
    work = make_repo(tmp_path, "ref: refs/heads/main")
    (work / ".git" / "refs" / "heads" / "main").symlink_to(tmp_path / "outside")
    info = repo_info(work)
    assert "commit" not in info
    assert secret not in repr(info)


def test_a_file_inside_the_git_directory_that_is_not_a_hash_is_not_reported(tmp_path):
    secret = secrets.token_urlsafe(24)
    work = make_repo(tmp_path, "ref: refs/heads/../../token")
    (work / ".git" / "token").write_text(secret + "\n")
    info = repo_info(work)
    assert "commit" not in info
    assert secret not in repr(info)
