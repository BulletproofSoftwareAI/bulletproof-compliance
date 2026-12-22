# Provenance of harvested code

Code copied or adapted from the three earlier repositories this project replaces. Each entry names the source file and commit, and what changed.

| This repository | Source | Commit | Changes |
|---|---|---|---|
| `src/bpc/server/headers.py` | `bulletproof-compliance-portal` `src/portal/middleware/security_headers.py` | `549984be86f1257f1e87408b7bb580334b70f83a` | Removed the development mode that allowed inline scripts and `unsafe-eval`; `style-src` no longer allows `unsafe-inline`; rewritten as pure ASGI middleware. |

Considered and **not** harvested, with the reason:

- `portal/auth/mfa.py`: it has no TOTP (only a step-up nonce manager). TOTP (RFC 6238) is written fresh in `src/bpc/server/auth.py`.
- `portal/middleware/csrf_mw.py`: a 306-line double-submit middleware that buffers request bodies. Sessions here are server-side, so a session-bound token checked per form is simpler (`src/bpc/server/portal.py`).
- `portal/pdf/url_fetcher.py`: it allows `data:` and `file://` under a static root. Documents here use only inline CSS, so the renderer refuses every fetch (`src/bpc/docs/pdf.py`).

# Provenance of vendored standards data

| This repository | Source | sha256 | Terms |
|---|---|---|---|
| `src/bpc/controls/catalogs/nist/NIST_SP800-218_ver1_catalog.json` | `usnistgov/oscal-content` `nist.gov/SP800-218/ver1/json/` at `f0de6d8d8c059d374f15e0ae07508d82e370fc1d` | `fb864f27ccfe2c501737455180db91d8c05285a2ebb3fe1bdf1e193b06081634` | US Government work, public domain; CC0 1.0 worldwide. Unchanged. |
| `src/bpc/controls/catalogs/nist/NIST_AI-RMF_v1_catalog.json` | `usnistgov/oscal-content` `nist.gov/AI100-1/ver1/json/` at the same commit | `09de09ecd15f861c4ec05aa192872dc2faafc3bef41c4bc57e19247e84f92545` | As above. Unchanged. |
| `schemas/oscal/1.2.3/oscal_{assessment-results,catalog,mapping}_schema.json` | `usnistgov/OSCAL` release `v1.2.3` assets | `4034e203…ff42c`, `ab95836e…74fc2`, `ed28b68c…8817e` | Public domain; CC0. Unchanged. |
| `src/bpc/controls/catalogs/nist-derived/nist-sp-800-218a.json` | Extracted by `tools/build_nist_profiles.py` from https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218A.pdf (sha256 `e088c8bc75716824dae7c36a987f408364638561d381ed001b5c12254a7b10d8`), Table 1 | `88ff0e5be927ca7ac3324837337a937b65fa82ac33db6435d99c8679e33e41cc` | US Government work, public domain. Task text, priorities and the profile's recommendations are verbatim; NIST publishes no OSCAL for this profile. |
| `src/bpc/controls/catalogs/nist-derived/nist-ai-600-1.json` | Extracted by `tools/build_nist_profiles.py` from https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf (sha256 `6e73620ab6b64e90ef2c04bf0e0d6246185a2f4b1b13cab0df494496cff89b6a`), section 3 | `3af3ad8831ad9f4c0c9d7b58996431e166050ff03090c3fadf961c51de09ed60` | US Government work, public domain. Action text verbatim; one misprinted id (`GV4.3--001`) and NIST's shortened risk tags corrected, as listed in the catalog's metadata. Subcategory statements are taken from the AI RMF catalog above. |
| `src/bpc/controls/catalogs/bpc/*.json` | Written by `tools/build_catalogs.py` | n/a | Our own work. SOC 2 (AICPA), ISO/IEC 27001, ISO/IEC 42001, SLSA, the EU AI Act, NYDFS Part 500 and NAIC Model #668 appear only as requirement identifiers with one-sentence summaries in our own words; no text from those publications is included. The SOX IT general controls catalog is our own model. NAIC section lettering was checked against https://content.naic.org/sites/default/files/model-law-668.pdf. The legacy `bulletproof-compliance-jobs` report types used identifiers that do not exist in the sources (`MDL-2024-AI-01`, `ITGC-01` to `ITGC-03`); these catalogs replace them. |
| `src/bpc/controls/catalogs/law/gdpr-2016-679.json` | Written for this project and checked entry by entry, on 2026-12-22, against Regulation (EU) 2016/679, OJ L 119, 4.5.2016, p. 1, English, from the Publications Office (http://publications.europa.eu/resource/celex/32016R0679, sha256 `962539af03738bf552319ff4ce42d69e5f95a576307c4dfed7bf87e81b646b9d`) and its corrigendum OJ L 127, 23.5.2018, p. 2 (CELEX 32016R0679R(02)), which changes no paragraph listed. The corrigenda (01) and (03) have no English version. The Publications Office listed no amending act on that date. | n/a | Our own work: article numbers with short summaries in our own words. No passage of the Regulation is copied. Reuse of documents the Publications Office holds for the Commission is governed by Decision 2011/833/EU (reuse allowed, source acknowledged). |
| `schemas/cyclonedx/1.7/{bom-1.7,spdx,jsf-0.82,cryptography-defs}.schema.json` | `CycloneDX/specification` tag `1.7.2`, commit `349314a9d7671d7d2ca5b711a725f49a73979da6`, `schema/` | `73308ede…76ce`, `4b345e23…b359`, `8bae002c…0aae`, `027b059a…5b44` | Apache-2.0 (CycloneDX specification). Unchanged. |
| `schemas/oscal/1.2.3/oscal_poam_schema.json` | `usnistgov/OSCAL` release `v1.2.3` asset | `f4fd94487408a9589954b5b92d88965c984d4f79b85365cc574b860898759437` | Public domain; CC0. Unchanged. |
| `schemas/openvex/0.2.0/openvex_json_schema.json` | `openvex/spec` commit `a68ccd19b15a9604d28ef66ebf33f27a772ba4ec` (the `v0.2.0` tag predates the schema file) | `9373597734ed1d3ea5161a8b46d3866c4a8cfe76fd632fdd16aef01fb34b3238` | Apache-2.0. Unchanged. |
| Section III and the SSDF mapping in `src/bpc/docs/cisa.py` | CISA Secure Software Development Attestation Form v1.0, final of 2024-03-08, https://www.cisa.gov/sites/default/files/2024-03/Self-Attestation-Common-Form-03082024-FINAL.pdf | `4727826e65cea8ce347a48cb4c5e13ea98e093f880828d70954a2b4619629924` | US Government work, public domain. Quoted verbatim; task ids normalised (`PO 1.1` → `PO.1.1`). |

`src/bpc/controls/frameworks.py` pins the NIST catalog hashes, vendored and extracted, and refuses a catalog that does not match. `tools/build_nist_profiles.py` refuses a PDF whose hash differs, and checks the extraction against the vendored SSDF and AI RMF catalogs; with `BPC_NIST_PDF_DIR` set, a test regenerates both files byte for byte.
