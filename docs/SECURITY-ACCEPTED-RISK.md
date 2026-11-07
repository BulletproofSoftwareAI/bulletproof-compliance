# Accepted security risk — container image — bulletproof-compliance

Generated 2026-10-29 by `image-risk.py` from `trivy image --severity HIGH,CRITICAL` on the release image.
Base OS: debian 12.15.

These HIGH/CRITICAL findings are in **base operating-system packages for which the distribution has published no fixed version**. They cannot be removed by upgrading. They are accepted until a fix ships; rebuilding the image picks the fix up automatically (the Dockerfile upgrades OS packages at build time).
Any vulnerability that HAS a fix, and any vulnerability in an application (language) dependency, blocks a release instead and is never listed here.

Accepted: **70** (CRITICAL 3, HIGH 67).

| Severity | Package | Installed | CVE |
|---|---|---|---|
| CRITICAL | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58016 |
| CRITICAL | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2025-7458 |
| CRITICAL | zlib1g | 1:1.2.13.dfsg-1 | CVE-2023-45853 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-76642 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-78408 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-78409 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | gzip | 1.12-1 | CVE-2026-41992 |
| HIGH | libacl1 | 2.3.1-3 | CVE-2026-54369 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-76642 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-78408 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-78409 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58010 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58011 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58012 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58013 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58014 |
| HIGH | libglib2.0-0 | 2.74.6-2+deb12u9 | CVE-2026-58015 |
| HIGH | libharfbuzz-subset0 | 6.0.0+dfsg-3 | CVE-2023-25193 |
| HIGH | libharfbuzz0b | 6.0.0+dfsg-3 | CVE-2023-25193 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-76642 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-78408 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-78409 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libncursesw6 | 6.4-4 | CVE-2025-69720 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-76642 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-78408 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-78409 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2026-11822 |
| HIGH | libsqlite3-0 | 3.40.1-2+deb12u2 | CVE-2026-11824 |
| HIGH | libsystemd0 | 252.39-1~deb12u2 | CVE-2026-16742 |
| HIGH | libtinfo6 | 6.4-4 | CVE-2025-69720 |
| HIGH | libudev1 | 252.39-1~deb12u2 | CVE-2026-16742 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-76642 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-78408 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-78409 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-76642 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-78408 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-78409 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | ncurses-base | 6.4-4 | CVE-2025-69720 |
| HIGH | ncurses-bin | 6.4-4 | CVE-2025-69720 |
| HIGH | perl-base | 5.36.0-7+deb12u4 | CVE-2026-9538 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-76642 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-78408 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-78409 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-76642 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-78408 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-78409 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-78410 |
