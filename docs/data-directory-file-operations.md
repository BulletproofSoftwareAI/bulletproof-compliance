# What bpcd does to files in its data directory

Every file-system operation that `bpcd init`, `bpcd init --check` or `bpcd serve` can reach on the data
directory or on a file named in its settings, with what it follows and what it can change. Line numbers
are for the commit that added this table; the function names stay valid after later edits.

## The rules

- **The data directory may be a link; nothing beneath it may be.** You can point `--data-dir` (or
  `BPCD_DATA_DIR`) at a symbolic link, for example `/data -> /mnt/volume/bpcd`. bpcd resolves it once,
  when it reads its settings (`os.path.realpath` in `ServerConfig`), and from then on uses the target as
  the data directory. The link can be dangling before the first init: init creates the target. The
  directory that holds the data directory (and the link) is yours. bpcd does not check it, so keep it
  writable only by you.
- **Every directory beneath it is a real directory of bpcd's user that only that user can write.**
  That covers the data directory itself (the resolved target), `keys/`, `blobs/`, each `blobs/<project>/`,
  `documents/` and each `documents/<project>/<type>/<id>/`. Each must be a directory (checked with
  `lstat`, so a symbolic link is refused, never followed), owned by the uid bpcd runs as, with no group or
  other write bit (`mode & 0o022` is 0: 0700, 0750 and 0755 pass, 0770 and 0775 are refused). Group or
  other read is allowed. One check (`app.directory_problems`) runs in init (after it creates the data
  directory and `keys/`), in `init --check` (which writes nothing), in serve before it listens, and
  before every other command. `--check` and serve report the same list. The code that creates these
  directories checks each one as it creates it.
- **Fixed names in the data directory are never followed.** The lock, the databases (and their `-wal`
  and `-shm`), the keys, the init record, blobs and document files are opened without following a
  link at the last component, or checked with `lstat` first.
- **Threat model.** These rules stop entries that bpcd did not make from redirecting it: a link
  restored from a backup, another user or container on a shared volume, or an operator's mistake.
  Once every directory passes the rule, only bpcd's own user (or root) can change a name in it. So a
  check followed by a use (`lstat`, then open by name) is only open to bpcd's own user, which can
  already change every file. Those rows are marked "own user only".

To fix a refused directory: `chown <bpcd user> DIR` and `chmod go-w DIR`, or replace the link with the
directory it points to.

## The table

F = follows a symbolic link at the last component. P = follows a link in a parent directory. Change = can
create (C), truncate (T), overwrite (O) or delete (D). "rule" means the parents pass the directory rule
above, so none of them is a link.

| # | Where | Path | Operation | F | P | Change | Mode | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | config.py:65 | data dir | `os.path.realpath` | yes | yes | - | - | Safe: the operator's link is resolved once and its target becomes the root (abcafb0) |
| 2 | setup.py:318 | data dir's parents | `Path.mkdir(parents=True)` | yes | yes | C | umask | Pre-existing, left: the operator's path; init always created them |
| 3 | setup.py:320 | data dir | `os.mkdir(0o700)` | no | resolved | C | 0700 | Fixed now (abcafb0) |
| 4 | setup.py:322-330 | data dir | `open(O_DIRECTORY\|O_NOFOLLOW)`, fstat uid, `fchmod` | no | resolved | mode | 0700 | Fixed now (abcafb0). Was `chmod` by name; another user's directory gave a traceback |
| 5 | app.py:361-404 | root, keys/, blobs/, blobs/\*, documents/\*/\*/\* | `lstat`, `scandir` (the directory rule) | no | no | - | checks `0o022`, uid | Fixed now (abcafb0): new; init, --check, serve, every command |
| 6 | setup.py:346 | keys/ | `ensure_directory` | no | rule | C | 0700 | Fixed now (abcafb0). Was `mkdir(exist_ok=True)`, which took a link |
| 7 | signing.py:129-131 | keys/ (new ledger key) | `ensure_directory` | no | rule | C | 0700 | Fixed now (abcafb0) |
| 8 | seal.py:48-50 | keys/ (seal) | `ensure_directory` | no | rule | C | 0700 | Fixed now (abcafb0). A resumed init wrote the seal through a linked keys/ |
| 9 | ledger.py:164-169 | data dir, blobs/ | `mkdir(exist_ok)` of the parent, `ensure_directory(blobs)` | no | rule | C | 0700 | Fixed now (abcafb0) |
| 10 | ledger.py:438-449 | blobs/\<project\>/ | `ensure_directory` (write), `directory_problem` (read, erase) | no | rule | C | 0700 | Fixed now (abcafb0) |
| 11 | issue.py:194-196 | documents/ ... /\<id\>/ | `ensure_directory` at each level | no | rule | C | 0750 | Fixed now (abcafb0). Was `mkdir(parents=True)`: followed a link at any level, and the levels above \<id\> got the umask mode |
| 12 | app.py:143 | lock's directory | `directory_problem` | no | - | - | rule | Fixed now (abcafb0). Was `mkdir(parents=True)` |
| 13 | config.py:120 | data dir | `mkdir(parents, exist_ok)` in `save()` | yes | yes | C | 0700 | Safe: only the finish step calls it, after init made and checked the directory |
| 14 | app.py:149-164 | bpcd.lock | `open(O_CREAT\|O_NOFOLLOW\|O_NONBLOCK)`, fstat, `flock`, then `ftruncate`, `write` | no | rule | C, T | 0600 | Safe (85e2536): regular, own uid, one link, owner only, before anything is written |
| 15 | app.py:427 | bpcd.lock | `lstat` (startup check) | no | rule | - | - | Safe: read only |
| 16 | config.py:128-131 | bpcd.json | `is_symlink`, then `read_text` | no (own user only) | rule | - | - | Safe: public settings, link refused |
| 17 | config.py:122, signing.py:259 | bpcd.json | `replace_file`: temporary + `os.replace` | no | rule | O | 0644 | Safe: the name is replaced, never its target |
| 18 | signing.py:224-233 | `.<name>.<random>.partial` | `mkstemp` (O_EXCL), `fchmod`, write, fsync; unlink on error | no | rule | C, D | as asked | Safe (d8cf999): unpredictable name, exclusive create |
| 19 | signing.py:247-250 | keys, cert, init record | `write_new_file`: `os.link`, unlink the temporary | no | rule | C | 0600 / 0644 | Safe: `link` never follows or replaces (EEXIST) |
| 20 | signing.py:269 | keys/, data dir | `sync_directory`: `open(O_RDONLY)`, fsync | yes | rule | - | - | Safe: fsync only |
| 21 | signing.py:181 | init record, ledger key, seal key | `read_private_file`: `open(O_NOFOLLOW\|O_NONBLOCK)`, fstat | no | rule | - | owner only | Safe (24c0178, 6f50bf1, 2e7104b) |
| 22 | signing.py:139, seal.py:61-63 | ledger key, seal key, seal.crt | `write_new_file` | no | rule | C | 0600, 0600, 0644 | Safe: never overwrites |
| 23 | setup.py:230, 245, 265 | bpcd.init.json | `write_new_file`; `replace_file` | no | rule | C, O | 0600 | Safe: as rows 17 and 19 |
| 24 | seal.py:126, pdf.py:87, 122 | seal.crt | `read_bytes`; pyhanko `load_cert_from_pemder` | yes | rule | - | - | Pre-existing, left: a public certificate, accepted as a link (pinned in the parity test); it must certify the seal key |
| 25 | seal.py:32, 46, 55; app.py:456 | seal.crt | `exists`, `is_file` probes | yes | rule | - | - | Safe: read only |
| 26 | setup.py:146, 159-168 | data dir, keys/ | `listdir`, `lstat` (empty-directory test) | no | rule | - | - | Safe: read only; keys/ listed only if it is a real directory |
| 27 | setup.py:175, 257 | ledger key | `exists`, `lexists` probes | - | rule | - | - | Safe: what is there is loaded by row 21 |
| 28 | setup.py:484-489 | data dir, keys/ | `glob` own temporaries, `lstat`, `unlink` | no | rule | D | - | Fixed now (abcafb0): skips a directory that fails the rule. Before, a linked keys/ was listed |
| 29 | store.py:67-78, 94 | \*.sqlite, -wal, -shm | `lstat`; `stat` of the -wal | no | rule | - | - | Safe: read only (85e2536) |
| 30 | store.py:110 | server.sqlite | SQLite `mode=ro&immutable=1` | (checked first) | rule | - | - | Safe: links refused first; creates nothing |
| 31 | store.py:132 | server.sqlite, -wal, -shm | SQLite read-write (WAL) | yes (SQLite) | rule | C, O | SQLite's | Safe: serve opens it only after the startup check refused links; init only after the empty-directory and record checks. Pre-existing, left: file modes are SQLite's (0644 under umask 022), protected by the 0700 data directory |
| 32 | ledger.py:170 | ledger.sqlite, -wal, -shm | SQLite read-write (WAL) | yes (SQLite) | rule | C, O | SQLite's | Same as 31 |
| 33 | ledger.py:761 | ledger.sqlite | SQLite `immutable=1` (startup check) | (checked first) | rule | - | - | Safe: links refused first (row 29); read only |
| 34 | setup.py:366-368 | server.sqlite | `_read_only_store` (immutable) | no | rule | - | - | Fixed now (0ad62ff). Read a linked store's target |
| 35 | setup.py:382-384 | server.sqlite | resume probe, SQLite `mode=ro` (may create -shm) | no | rule | C (-shm) | - | Fixed now (0ad62ff). Opened a linked store, and SQLite put -shm next to the target |
| 36 | setup.py:465 | server.sqlite | finished-setup comparison | no | rule | - | - | Fixed now (0ad62ff): a link is left for the check that follows, which names it |
| 37 | setup.py:440-457 | \*.sqlite | `settle_databases`: read-write connect, `wal_checkpoint` | no | rule | O | - | Fixed now (abcafb0): skipped when a directory fails the rule; links and non-regular entries were already skipped (85e2536) |
| 38 | ledger.py:454-462 | blobs/\<p\>/\<ref\> | `open(O_CREAT\|O_EXCL)`, fsync, `fchmod(0o444)`; unlink on error | no | rule | C, D | 0444 | Fixed now (0ad62ff): the mode was set by name with `chmod` |
| 39 | ledger.py:466-485 | blobs/\<p\>/\<ref\> | `read_blob`: `open(O_NOFOLLOW\|O_NONBLOCK)`, fstat regular | no | rule | - | - | Fixed now (0ad62ff). Was `read_bytes`, which followed a link |
| 40 | ledger.py:263, 345 | blobs/\<p\>/\<ref\> | unlink of a blob just written, after a failed append | no | rule | D | - | Safe: its own new name, in a checked directory |
| 41 | ledger.py:602-603 | blobs/\<p\>/\<ref\> | erasure: directory check, then `unlink` | no | rule | D | - | Fixed now (abcafb0): a linked blobs/\<p\> could delete a file elsewhere |
| 42 | bundle.py:126 | blobs | export reads through `read_blob` | no | rule | - | - | Fixed now (0ad62ff). A linked blob's target went into the auditor bundle |
| 43 | bundle.py:137-138 | documents/ files | `is_file and not is_symlink`, then `read_bytes` | no (own user only) | rule | - | - | Safe as is |
| 44 | portal_audit.py:200-211, bundle.py:148-149 | data dir `bpc-bundle-*.tar` | `mkstemp`, `tarfile.open("w")`, `FileResponse`, `unlink` | yes, its own new name | rule | C, T, D | 0600 | Safe: a name created O_EXCL in a directory only bpcd's user can write |
| 45 | issue.py:105 | documents/ ... files | `open(O_CREAT\|O_EXCL, 0o444)` | no | rule | C | 0444 | Safe: never follows or overwrites |
| 46 | issue.py:87-101; app.py:748-751; portal.py:427-430 | documents/ ... files | `stored_output`: each directory checked, file `lstat` regular; then `read_bytes` / `FileResponse` | no (own user only) | rule | - | - | Fixed now (0ad62ff). Was `is_file()`: a link's target was served (200) |
| 47 | app.py:347, cli.py:283 | summary token file (setting) | `read_private_file` | no | yes (operator's path) | - | no other access, no group write | Safe (6ca94fb, 581f6a2). The path is resolved when init records it |
| 48 | cli.py:289-290 | password, TOTP files (init flags) | `read_private_file` | no | yes (operator's path) | - | as 47 | Safe |
| 49 | app.py:355, engine.py:136 | controls file (setting) | `read_text` | yes | yes | - | - | Pre-existing, left: public configuration you chose, accepted as a link (pinned in the parity test) |

Not reachable from init, `--check` or serve, so not listed: `bpcd controls export DIR`, `population
--out`, `bpcd export DIR` (they write where you tell them), `bpcd token generate` (`write_new_file`,
never overwrites), `bpcd token register` (row 48's reader) and `bpc verify`'s bundle reader.
