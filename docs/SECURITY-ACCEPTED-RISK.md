# Accepted security risk — container image — bulletproof-compliance

Generated 2026-11-28 by `image-risk.py` from `trivy image --severity HIGH,CRITICAL` (Trivy 0.69.1) on the
release image of 0.1.0.dev15 (`deploy/Dockerfile`, `docker build --pull --no-cache`, linux/amd64 and
linux/arm64; both platforms report the same findings; the 0.1.0.dev14 code on `main` gave the same list).
Base OS: debian 12.15. The previous list, of 2026-10-29, accepted 70 (CRITICAL 3, HIGH 67); the increase is
new CVEs without a Debian fix, mostly in Kerberos (`libkrb5-3`, `libgssapi-krb5-2`, `libk5crypto3`,
`libkrb5support0`), `libexpat1` and `libsqlite3-0`.

These HIGH/CRITICAL findings are in **base operating-system packages for which the distribution has published no fixed version**. They cannot be removed by upgrading. They are accepted until a fix ships; rebuilding the image picks the fix up automatically if the Dockerfile upgrades OS packages at build time (check that it does).
Any vulnerability that HAS a fix, and any vulnerability in an application (language) dependency, blocks a release instead and is never listed here.

Accepted: **111** (CRITICAL 3, HIGH 108).

| Severity | Package | Installed | CVE |
|---|---|---|---|
| CRITICAL | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58016 |
| CRITICAL | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2025-7458 |
| CRITICAL | zlib1g | 1:1.2.13.dfsg-1 | CVE-2023-45853 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | gzip | 1.12-1 | CVE-2026-41992 |
| HIGH | libacl1 | 2.3.1-3 | CVE-2026-54369 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libexpat1 | 2.5.0-1+deb12u5 | CVE-2026-113351 |
| HIGH | libexpat1 | 2.5.0-1+deb12u5 | CVE-2026-115506 |
| HIGH | libexpat1 | 2.5.0-1+deb12u5 | CVE-2026-117610 |
| HIGH | libexpat1 | 2.5.0-1+deb12u5 | CVE-2026-118370 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58010 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58011 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58012 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58013 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58014 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58015 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-107364 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112315 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112316 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112317 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112318 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112319 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112320 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112321 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112322 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-112323 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-118380 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-119079 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-71199 |
| HIGH | libgssapi-krb5-2 | 1.20.1-2+deb12u5 | CVE-2026-71200 |
| HIGH | libharfbuzz-subset0 | 6.0.0+dfsg-3 | CVE-2023-25193 |
| HIGH | libharfbuzz0b | 6.0.0+dfsg-3 | CVE-2023-25193 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-107364 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112315 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112316 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112317 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112318 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112319 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112320 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112321 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112322 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-112323 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-118380 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-119079 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-71199 |
| HIGH | libk5crypto3 | 1.20.1-2+deb12u5 | CVE-2026-71200 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-107364 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112315 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112316 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112317 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112318 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112319 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112320 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112321 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112322 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-112323 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-118380 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-119079 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-71199 |
| HIGH | libkrb5-3 | 1.20.1-2+deb12u5 | CVE-2026-71200 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-107364 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112315 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112316 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112317 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112318 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112319 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112320 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112321 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112322 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-112323 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-118380 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-119079 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-71199 |
| HIGH | libkrb5support0 | 1.20.1-2+deb12u5 | CVE-2026-71200 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libncursesw6 | 6.4-4 | CVE-2025-69720 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2026-11822 |
| HIGH | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2026-11824 |
| HIGH | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2026-119373 |
| HIGH | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2026-119374 |
| HIGH | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2026-119379 |
| HIGH | libsystemd0 | 252.39-1~deb12u2 | CVE-2026-16742 |
| HIGH | libtinfo6 | 6.4-4 | CVE-2025-69720 |
| HIGH | libudev1 | 252.39-1~deb12u2 | CVE-2026-16742 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libzstd1 | 1.5.4+dfsg2-5+deb12u1 | CVE-2026-124851 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | ncurses-base | 6.4-4 | CVE-2025-69720 |
| HIGH | ncurses-bin | 6.4-4 | CVE-2025-69720 |
| HIGH | perl-base | 5.36.0-7+deb12u4 | CVE-2026-9538 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | zlib1g | 1:1.2.13.dfsg-1 | CVE-2026-85091 |
