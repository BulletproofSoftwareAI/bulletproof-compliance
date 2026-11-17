# What bpcd does to files in its data directory

Every file-system operation that `bpcd init`, `bpcd init --check` or `bpcd serve` can reach on the data
directory or on a file named in its settings, with what it follows and what it can change. Line numbers
are for the commit that added this table, or for the later commit named in a row that was changed; the
function names stay valid after later edits.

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
  other read is allowed beneath the data directory; the data directory itself allows neither (next
  rule). Whatever is at one of those names must be that directory: a regular file, a
  FIFO, a socket or a device there is refused like a link (74768f0; before, only links and directories
  were judged beneath `blobs/` and `documents/`, so a file at `blobs/<project>` passed and the first
  payload for that project failed). One check (`app.directory_problems`) runs in init (after it
  creates the data directory and `keys/`), in `init --check` (which writes nothing), in serve before
  it listens, and before every other command. `--check` and serve report the same list. The code that
  creates these directories checks each one as it creates it.
- **The data directory gives the group and others no access at all.** It holds `server.sqlite`
  (password hashes and the raw TOTP secrets, `store.py` `users`) and the keys. Its mode (the resolved
  target's, when the setting is a link) must have no group or other bit: `mode & 0o077` is 0
  (`signing.data_directory_problem`, 0b34b93). 0700 passes; 0750, 0755, 0711, 0710 and 0701 are refused
  by the same check (`directory_problems`) in init, `--check`, serve and every other command, and by
  the process lock, with `chmod 700 <dir>` in the message. Before 0b34b93 the data directory had only the
  write rule above, so at 0755 `--check` and serve passed while any local user could enter it and copy a
  database SQLite had created 0644. init makes the directory it sets up 0700 (rows 3 and 4), fresh or
  resumed, so an untouched install never meets the refusal. Once the root is 0700, nothing beneath it
  is reachable by another user, whatever the modes beneath: the modes below are the second barrier.
- **bpcd sets the mode of what it creates (07ec675).** The Mode column gives it; "exact" means bpcd sets
  it on a descriptor with `fchmod`, so the umask has no effect. Both databases are created 0600 exact
  (`signing.create_private_database`: `O_CREAT|O_EXCL`, `fchmod`, before the first connection). SQLite
  gives every `-wal`, `-shm` and `-journal` it creates, at any time and from any connection, the mode of
  the database file (less the umask, which can only narrow it), so the sidecars are 0600 as well, also
  when one is recreated while bpcd serves. An existing database keeps its mode: one an earlier version
  created 0644 (with 0644 sidecars) is accepted by `--check` and serve, not refused and not changed,
  because refusing it would refuse every existing install; the 0700 data directory keeps it from other
  users. To tighten it, stop bpcd and `chmod 600 <data dir>/*.sqlite*`. Every directory bpcd creates
  gets exactly the mode it asks for (`ensure_directory`), so a umask can neither widen nor, as 0277
  would, leave a directory bpcd cannot write.
- **Parents of the data directory.** They are the operator's (row 2): init creates missing ones with the
  umask's mode and checks none of them. That alone exposes no secret once the root is 0700: bpcd writes
  nothing into them (the lock, the temporaries and the portal's bundle are all inside the root), and a
  parent only lets another user see the root's name, not enter it. A parent another user can write is
  still yours to prevent: that user could move the data directory away (bpcd's next file operation
  fails, and a directory of theirs put in its place is refused: not bpcd's uid), though still not read
  anything in it.
- **Names reserved for regular files hold regular files.** `bpcd.json`, the init record, the lock, the
  ledger key, the seal key, `seal.crt`, both databases and their `-wal`, `-shm` and `-journal`, every blob
  (`blobs/<project>/<ref>`) and every document file (`documents/<project>/<type>/<id>/<file>`): a
  directory, FIFO, socket or link there is refused, naming it, by init (fresh and resumed), `init
  --check` and serve alike (9082b30). Blobs and document files are judged by `directory_problems`
  from the directory listing's `lstat` type, so every command refuses them too. Two public files may
  be links, as before: `seal.crt` and the controls file named in the settings; the link must lead to a
  regular file.
- **No check blocks.** Nothing at a fixed name is opened for reading without `O_NONBLOCK` or an
  `lstat` first, so a FIFO is refused instead of hanging the command (before 9082b30, a FIFO at
  `bpcd.json` hung init, `--check` and serve, at the controls file `--check` and serve, and at
  `seal.crt` a resumed init).
- **Fixed names in the data directory are never followed.** The lock, the databases (and their `-wal`,
  `-shm` and `-journal`), the keys, the init record, blobs and document files are opened without
  following a link at the last component, or checked with `lstat` first. Every SQLite connection bpcd
  opens, for reading or writing, comes after `signing.database_link_problem` on that database (rows 29
  to 37 and 56 to 58); the unattended rerun's own connection was the last without it (8eeaff1).
- **An established ledger is never replaced by a new one.** The first start creates `ledger.sqlite`;
  until then a missing ledger is a fresh install. Right after the ledger exists, bpcd records which
  ledger this data directory has in `server.sqlite` (table `ledger_established`, one row, never
  changed): the anchor key and the time the ledger was created, both from the ledger's append-only
  `meta` table. From then on `init --check`, serve, the unattended init rerun and every command that
  opens the ledger refuse a missing `ledger.sqlite`, one with no ledger in it, or another ledger
  (also one made for the same origin with the same key), naming the recovery, and create nothing
  (872bb16). Before, such a loss was taken for a first start: `--check` said complete and the next
  start made a new, empty ledger. The row lives in the store because removing the ledger's files does
  not remove the store, and a missing store is refused by every command, never recreated (row 59).
  The ledger is created first and the row second, so a kill between the two leaves a ledger without
  a row, which the next start or unattended rerun records; a row without a ledger cannot arise. An
  install from before 872bb16 has a ledger and no row and is recorded the same way. Not detected: an
  older copy of the same ledger (a restored backup is exactly that, and is accepted), and a ledger
  and store replaced together; the signed checkpoints published to the witness are what show those.
  To recover, restore `ledger.sqlite` from a backup. To start over on purpose, with no history,
  remove the whole data directory (or empty it) and run `bpcd init` again; removing the ledger
  alone no longer does that.
- **The lock lasts as long as the ledger work.** See "The process lock at shutdown" below.
- **Threat model.** These rules stop entries that bpcd did not make from redirecting it: a link
  restored from a backup, another user or container on a shared volume, or an operator's mistake.
  Once every directory passes the rule, only bpcd's own user (or root) can change a name in it. So a
  check followed by a use (`lstat`, then open by name) is only open to bpcd's own user, which can
  already change every file. Those rows are marked "own user only".

To fix a refused directory: `chmod 700 DIR` for the data directory itself, `chown <bpcd user> DIR` and
`chmod go-w DIR` beneath it, or replace the link with the directory it points to. To fix a refused file: remove the entry and restore the file from a backup.

## The process lock at shutdown

`bpcd serve` holds an exclusive `flock` on `bpcd.lock` while it runs, so a second bpcd (serve, init or
any command that opens the ledger) is refused. At shutdown it waits up to 10 s (`SHUTDOWN_WAIT_S`) for
ledger work still running in a worker thread: a `/v1/summary` computation abandoned at its deadline, or
a checkpoint, GitHub sync or retention job whose task was cancelled while its body ran. If that work
has ended, it closes the ledger and releases the lock as before. If not, it keeps both (390fd04): the
ledger connection until the process exits, and the lock until the last such thread returns, when that
thread releases it, or until the process exits, when the OS does. Before, the lock was released as
the lifespan returned, so a replacement bpcd could open the ledger beside the old worker. The decision
is made in a `finally`, so a final checkpoint that fails, or a cancelled wait, does not release the
lock under running work either. `bpcd init`, the unattended rerun's `settle_databases` and the other
commands hold the lock around synchronous work only, so it is released only when their work is done.

What you see: bpcd logs `shutdown: ledger work still running in a worker thread after 10 s; ... the
lock on .../bpcd.lock is kept until that work ends (another bpcd is refused until then)`. A second
`bpcd serve` started meanwhile exits 1. Usually the startup check refuses it first, because the old
process's open connections leave their write-ahead logs non-empty (`.../server.sqlite-wal holds
changes not yet in server.sqlite (bpcd is running, or stopped without a checkpoint)`); with the logs
settled, the lock refuses it (`another bpcd process holds .../bpcd.lock; bpcd runs as exactly one
worker`). Start it again once the old process has exited.

## The table

F = follows a symbolic link at the last component. P = follows a link in a parent directory. Change = can
create (C), truncate (T), overwrite (O) or delete (D). "rule" means the parents pass the directory rule
above, so none of them is a link. Mode = the mode a created file or directory gets: "exact" is set with
`fchmod` (the umask has no effect), "less umask" is the umask-reduced mode (never wider than shown), "the
database's" is the mode SQLite copies from the database file; "checks" is what a check refuses.

| # | Where | Path | Operation | F | P | Change | Mode | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | config.py:65 | data dir | `os.path.realpath` | yes | yes | - | - | Safe: the operator's link is resolved once and its target becomes the root (abcafb0) |
| 2 | setup.py:318 | data dir's parents | `Path.mkdir(parents=True)` | yes | yes | C | 0777 less umask | Pre-existing, left: the operator's path; init always created them. bpcd writes nothing into them, so they expose no secret once the root is 0700 (see "Parents of the data directory") |
| 3 | setup.py:320 | data dir | `os.mkdir(0o700)` | no | resolved | C | 0700 exact (row 4) | Fixed now (abcafb0) |
| 4 | setup.py:322-330 | data dir | `open(O_DIRECTORY\|O_NOFOLLOW)`, fstat uid, `fchmod` | no | resolved | mode | 0700 exact | Fixed now (abcafb0). Was `chmod` by name; another user's directory gave a traceback. Also makes a data directory the operator made wider (or a resumed setup's) 0700, as before, so init never meets the owner-only rule (row 52) |
| 5 | app.py:465-531 (9082b30) | root, keys/, blobs/, blobs/\*, documents/\*/\*/\* | `lstat`, `scandir` (the directory rule) on every entry at those levels | no | no | - | checks `0o077` (root, 0b34b93), `0o022` (beneath), uid | Fixed now (abcafb0): new; init, --check, serve, every command. 74768f0: a file, FIFO or socket at a directory-only level was skipped; now refused like a link. 0b34b93: the root is judged by `data_directory_problem` (row 52) |
| 6 | setup.py:346 | keys/ | `ensure_directory` | no | rule | C | 0700 exact (row 53) | Fixed now (abcafb0). Was `mkdir(exist_ok=True)`, which took a link |
| 7 | signing.py:129-131 | keys/ (new ledger key) | `ensure_directory` | no | rule | C | 0700 exact | Fixed now (abcafb0) |
| 8 | seal.py:48-50 | keys/ (seal) | `ensure_directory` | no | rule | C | 0700 exact | Fixed now (abcafb0). A resumed init wrote the seal through a linked keys/ |
| 9 | ledger.py:164-169 | data dir, blobs/ | `mkdir(exist_ok)` of the parent, `ensure_directory(blobs)` | no | rule | C | 0700 exact | Fixed now (abcafb0) |
| 10 | ledger.py:438-449 | blobs/\<project\>/ | `ensure_directory` (write), `directory_problem` (read, erase) | no | rule | C | 0700 exact | Fixed now (abcafb0) |
| 11 | issue.py:197-199 (07ec675) | documents/ ... /\<id\>/ | `ensure_directory` at each level | no | rule | C | 0700 exact | Fixed now (abcafb0). Was `mkdir(parents=True)`: followed a link at any level, and the levels above \<id\> got the umask mode. 07ec675: 0700, was 0750 |
| 12 | app.py:169 (0b34b93) | lock's directory | `data_directory_problem` | no | - | - | checks `0o077` | Fixed now (abcafb0). Was `mkdir(parents=True)`. 0b34b93: the lock's directory is the data directory, judged by its rule |
| 13 | config.py:120 | data dir | `mkdir(parents, exist_ok)` in `save()` | yes | yes | C | 0700 less umask | Safe: only the finish step calls it, after init made and checked the directory, so it never creates one |
| 14 | app.py:165-200 | bpcd.lock | `open(O_CREAT\|O_NOFOLLOW\|O_NONBLOCK)`, fstat, `flock`, then `ftruncate`, `write` | no | rule | C, T | 0600 less umask (never wider) | Safe (85e2536): regular, own uid, one link, owner only, before anything is written. It holds a pid only. Released by `ProcessLock.release` (row 50) |
| 15 | app.py:427 | bpcd.lock | `lstat` (startup check) | no | rule | - | - | Safe: read only |
| 16 | config.py:128-170 (9082b30) | bpcd.json | `_read_settings`: `open(O_NOFOLLOW\|O_NONBLOCK)`, fstat regular, bounded read | no | rule | - | - | Fixed now (9082b30). Was `is_symlink`, then `read_text`: a FIFO hung init, --check and serve; a directory gave serve and init a traceback |
| 17 | config.py:122, signing.py:259 | bpcd.json | `replace_file`: temporary + `os.replace` | no | rule | O | 0644 exact | Safe: the name is replaced, never its target. Holds no secret (config.py) |
| 18 | signing.py:224-233 | `.<name>.<random>.partial` | `mkstemp` (O_EXCL), `fchmod`, write, fsync; unlink on error | no | rule | C, D | 0600, then as asked, exact | Safe (d8cf999): unpredictable name, exclusive create; mode set before any byte is written |
| 19 | signing.py:247-250 | keys, cert, init record | `write_new_file`: `os.link`, unlink the temporary | no | rule | C | 0600 / 0644 exact (row 18) | Safe: `link` never follows or replaces (EEXIST) |
| 20 | signing.py:269 | keys/, data dir | `sync_directory`: `open(O_RDONLY)`, fsync | yes | rule | - | - | Safe: fsync only |
| 21 | signing.py:181 | init record, ledger key, seal key | `read_private_file`: `open(O_NOFOLLOW\|O_NONBLOCK)`, fstat | no | rule | - | owner only | Safe (24c0178, 6f50bf1, 2e7104b) |
| 22 | signing.py:139, seal.py:61-63 | ledger key, seal key, seal.crt | `write_new_file` | no | rule | C | 0600, 0600, 0644 exact | Safe: never overwrites. seal.crt is public |
| 23 | setup.py:230, 245, 265 | bpcd.init.json | `write_new_file`; `replace_file` | no | rule | C, O | 0600 exact | Safe: as rows 17 and 19 |
| 24 | seal.py:127-153 (9082b30); pdf.py:87, 122 | seal.crt | `load_certificate`: `open(O_NONBLOCK)`, fstat regular, bounded read; pyhanko `load_cert_from_pemder` when sealing | yes | rule | - | - | Fixed now (9082b30): was `read_bytes`, which blocked a resumed init on a FIFO and gave a traceback for a directory. Still a public certificate, accepted as a link to a regular file (pinned in the parity test); it must certify the seal key. pdf.py reads it again only after the startup check (own user only) |
| 25 | seal.py:33, 47; app.py:589 (9082b30) | seal.crt | `exists` (create_seal), `lexists` probes | no | rule | - | - | Safe: read only. 9082b30: `lexists` instead of `exists`/`is_file`, so a FIFO, directory or dangling link is judged by row 24 instead of taken for missing |
| 26 | setup.py:146, 159-168 | data dir, keys/ | `listdir`, `lstat` (empty-directory test) | no | rule | - | - | Safe: read only; keys/ listed only if it is a real directory |
| 27 | setup.py:175, 257 | ledger key | `exists`, `lexists` probes | - | rule | - | - | Safe: what is there is loaded by row 21 |
| 28 | setup.py:484-489 | data dir, keys/ | `glob` own temporaries, `lstat`, `unlink` | no | rule | D | - | Fixed now (abcafb0): skips a directory that fails the rule. Before, a linked keys/ was listed |
| 29 | store.py:67-78, 94 | \*.sqlite, -wal, -shm | `lstat`; `stat` of the -wal | no | rule | - | - | Safe: read only (85e2536) |
| 30 | store.py:110 | server.sqlite | SQLite `mode=ro&immutable=1` | (checked first) | rule | - | - | Safe: links refused first; creates nothing |
| 31 | store.py:135-136 (07ec675); setup.py:278 (9082b30) | server.sqlite, -wal, -shm, -journal | `database_link_problem` inside `Store()` itself (530d83b: every command, not only init, `--check` and serve), `create_private_database` (row 54), then SQLite read-write (WAL) | yes (SQLite) | rule | C, O | 0600 exact; sidecars the database's | Safe: serve opens it only after the startup check refused links and non-regular entries; init's admin step only after `database_link_problem` (9082b30: a resumed init with a link at server.sqlite wrote the whole store into the link's target; a directory or FIFO gave a traceback). Fixed now (07ec675): SQLite created the store 0644 less the umask, and its sidecars with the database's mode, so password hashes and TOTP seeds were readable by anyone who could enter the data directory, which the rule then allowed at 0755 (fixed by 0b34b93). An existing 0644 store is left and accepted |
| 32 | ledger.py:176-191 (872bb16) | ledger.sqlite, -wal, -shm, -journal | `database_link_problem` inside `Ledger()` itself (530d83b), `create_private_database`, then SQLite read-write (WAL) | yes (SQLite) | rule | C, O | 0600 exact; sidecars the database's | Same as 31. Fixed now (872bb16): with a ledger remembered in the store (row 57), a missing database is refused before `create_private_database`, and one with no ledger or another ledger is refused through the connection before the first write, which is then closed; nothing is created or initialised. Before, every open initialised whatever was missing |
| 33 | ledger.py:827-852 (872bb16) | ledger.sqlite | `ledger_file_problem`: SQLite `immutable=1` (startup check) | (checked first) | rule | - | - | Safe: links refused first (row 29); read only. 872bb16: also judges a missing or empty database against the remembered ledger (row 56), with the function `Ledger()` uses (`_established_problem`), so `--check` and serve agree with every command |
| 34 | setup.py:366-368 | server.sqlite | `_read_only_store` (immutable) | no | rule | - | - | Fixed now (0ad62ff). Read a linked store's target |
| 35 | setup.py:382-384 | server.sqlite | resume probe, SQLite `mode=ro` (may create -shm) | no | rule | C (-shm) | the database's | Fixed now (0ad62ff). Opened a linked store, and SQLite put -shm next to the target |
| 36 | setup.py:465 | server.sqlite | finished-setup comparison | no | rule | - | - | Fixed now (0ad62ff): a link is left for the check that follows, which names it |
| 37 | setup.py:445-463 (8eeaff1) | \*.sqlite, -wal, -shm, -journal | `settle_databases`: `database_link_problem`, then read-write connect, `wal_checkpoint` | no | rule | O | - | Fixed now (abcafb0): skipped when a directory fails the rule; a link or non-regular entry at the database, its -wal or its -shm was already skipped (85e2536). Fixed now (8eeaff1): the -journal was not looked at, so with a link, FIFO or directory there the unattended rerun still connected, and SQLite, looking for a hot journal, gave a traceback (link, directory) or hung (FIFO). It now runs the check `Store()` and `Ledger()` run, and the setup check that follows refuses the entry by name |
| 38 | ledger.py:453-466 (07ec675) | blobs/\<p\>/\<ref\> | `open(O_CREAT\|O_EXCL, 0o600)`, fsync, `fchmod(0o400)`; unlink on error | no | rule | C, D | 0400 exact | Fixed now (0ad62ff): the mode was set by name with `chmod`. 07ec675: 0400, was 0444 (a payload is evidence) |
| 39 | ledger.py:466-485 | blobs/\<p\>/\<ref\> | `read_blob`: `open(O_NOFOLLOW\|O_NONBLOCK)`, fstat regular | no | rule | - | - | Fixed now (0ad62ff). Was `read_bytes`, which followed a link |
| 40 | ledger.py:263, 345 | blobs/\<p\>/\<ref\> | unlink of a blob just written, after a failed append | no | rule | D | - | Safe: its own new name, in a checked directory |
| 41 | ledger.py:602-603 | blobs/\<p\>/\<ref\> | erasure: directory check, then `unlink` | no | rule | D | - | Fixed now (abcafb0): a linked blobs/\<p\> could delete a file elsewhere |
| 42 | bundle.py:126 | blobs | export reads through `read_blob` | no | rule | - | - | Fixed now (0ad62ff). A linked blob's target went into the auditor bundle |
| 43 | bundle.py:137-138 | documents/ files | `is_file and not is_symlink`, then `read_bytes` | no (own user only) | rule | - | - | Safe as is |
| 44 | portal_audit.py:200-211, bundle.py:151-156 (07ec675) | data dir `bpc-bundle-*.tar` | `mkstemp`, `open_private_output` (row 55) and `tarfile.open(fileobj=...)`, `FileResponse`, `unlink` | yes, its own new name | rule | C, T, D | 0600 exact | Safe: a name created O_EXCL in a directory only bpcd's user can write |
| 45 | issue.py:104-110 (07ec675) | documents/ ... files | `open(O_CREAT\|O_EXCL, 0o400)`, `fchmod(0o400)` | no | rule | C | 0400 exact | Safe: never follows or overwrites. 07ec675: 0400 exact, was 0444 less the umask |
| 46 | issue.py:87-101; app.py:748-751; portal.py:427-430 | documents/ ... files | `stored_output`: each directory checked, file `lstat` regular; then `read_bytes` / `FileResponse` | no (own user only) | rule | - | - | Fixed now (0ad62ff). Was `is_file()`: a link's target was served (200) |
| 47 | app.py:347, cli.py:283 | summary token file (setting) | `read_private_file` | no | yes (operator's path) | - | no other access, no group write | Safe (6ca94fb, 581f6a2). The path is resolved when init records it |
| 48 | cli.py:289-290 | password, TOTP files (init flags) | `read_private_file` | no | yes (operator's path) | - | as 47 | Safe |
| 49 | app.py:459, engine.py:136-154 (9082b30) | controls file (setting) | `_read_controls_file`: `open(O_NONBLOCK)`, fstat regular | yes | yes | - | - | Fixed now (9082b30): was `read_text`, which hung --check and serve on a FIFO. Still public configuration you chose, accepted as a link to a regular file (pinned in the parity test) |
| 50 | app.py:138-162, 755-772 (390fd04) | bpcd.lock | `ProcessLock.release` (`close`) at shutdown, or `keep_until(WorkerThreads.when_idle)` | - | - | - | - | Fixed now (390fd04): kept while a worker thread still uses the ledger after the 10 s wait, released by the last such thread or at process exit; before, released as the lifespan returned, so a second bpcd could start beside the old worker |
| 51 | app.py:490-505 (9082b30) | blobs/\<p\>/\*, documents/\<p\>/\<t\>/\<id\>/\* | `scandir` entry type (`is_file(follow_symlinks=False)`) | no | rule | - | - | Fixed now (9082b30): new; a link, directory or FIFO at a blob or document file is refused by every command, nothing is opened |
| 52 | signing.py:318-352 (0b34b93); app.py:169, 523; setup.py:329, 387 | data dir (resolved) | `data_directory_problem`: `directory_problem` plus no group or other bit | no | no | - | checks `0o077` | Fixed now (0b34b93): new. Before, the root had only the `0o022` rule, so at 0750 or 0755 --check and serve passed while any local user could traverse to a 0644 server.sqlite. The message names `chmod 700 <dir>` |
| 53 | signing.py:355-382 (07ec675) | a directory `ensure_directory` just created | `_set_new_directory_mode`: `open(O_DIRECTORY\|O_NOFOLLOW)`, fstat uid, `fchmod` | no | rule | mode | exactly as asked | Fixed now (07ec675): `os.mkdir` applied the umask (never wider, but 0277 left a directory bpcd could not write). Only a directory it created; one that was there keeps its mode and is judged by the rule |
| 54 | signing.py:267-282 (07ec675) | server.sqlite, ledger.sqlite (missing) | `create_private_database`: `open(O_CREAT\|O_EXCL)`, `fchmod(0o600)` | no (O_EXCL) | rule | C | 0600 exact | Fixed now (07ec675): new. An empty file is an empty database; SQLite then gives each sidecar this mode, whenever any connection creates one (tested under umask 000 and 022, and for a sidecar recreated by a later connection) |
| 55 | signing.py:285-296, bundle.py:151-169, cli.py:516-520 (07ec675) | `bpcd export DEST`, portal bundle, `population --out` | `open_private_output`: `open(O_CREAT)`, `fchmod(0o600)`, `ftruncate`; tree directories `mkdir(0o700)` one level at a time | yes (operator's path) | yes (operator's path) | C, T | 0600 exact; directories 0700 less umask | Fixed now (07ec675): were 0644 / 0755 under umask 022 and world-writable under umask 000, though a bundle holds payloads and documents. An existing file is made 0600 before it is truncated |
| 56 | store.py:114-130 (59f8d5d); app.py:592-598 (872bb16) | server.sqlite | `established_ledger_recorded`: `database_link_problem`, then SQLite `immutable=1` (startup check, unattended rerun) | (checked first) | rule | - | - | Fixed now (872bb16): new. Reads which ledger the data directory established, without writing; a store from before the table existed remembers none |
| 57 | app.py:101-105, store.py:176-183 (872bb16); setup.py:466-484 | server.sqlite | `Store.establish_ledger`: one `INSERT OR IGNORE` into `ledger_established`, then `wal_checkpoint`; from `open_services` (serve and every command that opens the ledger) right after `Ledger()` returned, and from the unattended rerun of a finished init (`remember_established_ledger`, under the process lock, after the setup check passed) | (row 31) | rule | O | - | Fixed now (872bb16): new. Written once and never changed; ledger first, row second, so a kill between the two is repaired by the next run. `init --check` never writes it. A never-started setup has no ledger, so the rerun opens nothing for writing |
| 58 | ledger.py:809-824 (59f8d5d) | ledger.sqlite | `stored_ledger_identity`: `database_link_problem`, then SQLite `immutable=1` (unattended rerun only) | (checked first) | rule | - | - | Safe: read only, after the setup check passed |
| 59 | cli.py:388-392 (872bb16) | server.sqlite | `lexists` before `Store()` in `project`, `token`, `user` and the commands that open the ledger | no | rule | - | - | Fixed now (872bb16): these commands created a new, empty store when it was missing (serve and `--check` already refused that), and with it a data directory with no users and no remembered ledger. A missing store is refused; only init creates one |

Not reachable from init, `--check` or serve, so not listed: `bpcd controls export DIR` (the public
controls catalog, written where you tell it with your umask), `bpcd token generate` (`write_new_file`,
0600 exact, never overwrites), `bpcd token register` (row 48's reader) and `bpc verify`'s bundle reader.
`bpcd export DIR` and `population --out` also write where you tell them; they are row 55 because what
they write is private. bpcd writes no log files (it logs to standard error) and no backups.
