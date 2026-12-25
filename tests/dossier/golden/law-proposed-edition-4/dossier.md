# Proof dossier: demo

Build `build-0001` · started 2026-12-14T12:00:00Z · tier STANDARD · commit `7897df7bc685f74f129043423e6fef759513f966` · dossier made 2026-12-19T12:00:00.000000Z

## What this document is

This dossier joins, for one build, every requirement the build was asked to meet to the tests that check it, the recorded test run those tests passed or failed in, the security scans, and the sign-offs. Every file it cites is inside this folder, and the whole folder is signed. If one line of any file changes, the check below fails. The one exception is an output that stayed with the project: its record here gives the output's hash.

**Result: 2 of 5 requirements are proven by a passing test in a recorded run. 1 have a failing test. 2 are not proven.**

A test counts for a requirement because its name, its file or a design rule says so. That link is the builder's claim: nothing here shows that the test really checks what the requirement asks, so read the tests of the requirements that matter most to you.

## How to check it

Get the signer's public key from someone you trust, not from this folder. Install `bpc` from bulletproof-compliance and run:

    bpc dossier verify <this folder> --anchor <public key>

It prints VERIFIED or FAILED and needs no network. This dossier was signed by key `cSuEm0v8o5ho-yxypFReN5OcpnhJ1WcsHqScbjGuAWM`. A signature shows who made the dossier and that nothing changed since; it does not show that the recorded run happened as recorded. The run's own file is in `evidence/runs/` to compare with your CI's copy.

## The matrix

One row per requirement: the tests that check it and what the recorded run says about them. The scans and the sign-off cover the whole build; they follow the matrix.

| Requirement | What it asks | Tracker says | Tests | Recorded run | Verdict |
|---|---|---|---|---|---|
| FR-1 | Shorten a URL. | complete | 2 | 2 passed | Proven |
| FR-2 | Reject bad URLs \| with a pipe and a newline. | complete | 2 | 2 passed | Proven |
| FR-10 | Count clicks. | complete | 1 | 1 failed | Failing |
| NFR-1 | Fast enough. | implemented | 2 | 1 passed, 1 skipped | Not proven |
| SC-1 | Scan for secrets. | implemented | 0 | no test | Not proven |

Proven: every test for it passed in a recorded run that counts, and every test file the tracker lists for it shows in the recorded runs. Failing: a test for it failed or errored. Not proven: otherwise. A run that names another commit than this build's, or a record of other code, does not count.

## Recorded runs

| Run file | When | Passed | Failed | Errors | Skipped | On another commit | SHA-256 |
|---|---|---|---|---|---|---|---|
| `evidence/runs/01-junit.xml` | 2026-12-19T08:14:11.131715-05:00 | 4 | 1 | 0 | 1 | 0 | `4b6b3f3532076a58985841415062a6c55ad3403489a684440d07a1b72262ddfd` |

## Scans

| Scan file | Tool | Findings | SHA-256 |
|---|---|---|---|
| `evidence/scans/01-gitleaks.json` | gitleaks | 2 | `8835b50feef2f484f3281d4c1b3f6d9813d9b9ff0b9efea4b9820f6caf2d0e44` |
| `evidence/scans/02-semgrep.json` | semgrep | 0 | `c05f24b6468cb71c21a9d183d0c65a303274dc7fa9902c2921136d15d0778e6e` |
| `evidence/scans/03-trivy.json` | trivy | 1 | `59bcce131d466b4d1ebdf315d719b4ea1d203f0fd1788dc9371c3f36ad9624ea` |
| `evidence/scans/04-grype.sarif` | grype | 3 | `dec2575ff3366007b5bc25debc3e3e0effc45df069e45cee8329768247e6e915` |

## EU General Data Protection Regulation (GDPR), Regulation (EU) 2016/679: what software evidence can support

**40 entries: 2 evidence shown (0 whose runs name the commit, 2 only by the statement of whoever made the dossier), 0 evidence incomplete, 38 no evidence; 1 cited by a reference proposed by an agent, not confirmed by a person.**

Text: OJ L 119, 4.5.2016, p. 1, with the corrigendum OJ L 127, 23.5.2018, p. 2, https://eur-lex.europa.eu/eli/reg/2016/679/oj (entries checked against it on 2026-12-22).

- This shows evidence, not a legal opinion. It never says that a product or an organisation complies with the GDPR.
- Only paragraphs that software and its build evidence can speak to are listed. A paragraph that is not listed, such as the legal basis in Article 6 or transfers in Chapter V, is not looked at.
- Whether the GDPR, or one of these paragraphs, applies to the software is a legal question that this catalog does not answer.

Evidence shown: Every test of every requirement that cites the entry passed in a run that counts for the release, and no control mapped to it failed. A run counts when it names the release commit, or whoever made the dossier states it, or gave the fingerprint of the code. A run that names the commit does not show changes that were not committed when it ran. Evidence incomplete: a citing requirement is not proven by recorded test runs, no release commit was named, a control failed, or only a build control speaks to the entry. No evidence: nothing in this build speaks to it.

To get an entry to "evidence shown", give the build a requirement that cites it (`legal_refs` in BRD-tracker.json) and a test for that requirement that passes in a run of the release. A scan or a gate alone stops at "evidence incomplete".

| Entry | State and what stands behind it | What this cannot show | Stays an organisational or legal duty |
|---|---|---|---|
| Art.5.1.b: Purpose limitation. Personal data is collected for stated, legitimate purposes and not used later in a way that is incompatible with them. Archiving in the public interest, scientific or historical research and statistics under Article 89(1) count as compatible. | **No evidence**. Would support it: A requirement that ties each stored personal field to its purposes, with a test that a use not on the list of compatible uses is refused. | Whether the purposes are legitimate, or whether staff reuse the data outside the software. | Deciding and stating the purposes, and judging whether a new use is compatible. |
| Art.5.1.c: Data minimisation. Personal data is adequate, relevant and limited to what the purposes need. | **No evidence**. Would support it: A requirement that lists the personal fields collected, with a test that other fields are refused or not stored. | Whether each listed field is really needed. | Judging what is necessary for each purpose. |
| Art.5.1.d: Accuracy. Personal data is accurate and, where necessary, kept up to date. Every reasonable step is taken to erase or correct without delay data that is inaccurate for the purposes it is processed for. | **No evidence**. Would support it: A requirement for validating and correcting personal data, with a test that a correction replaces the old value. | Whether the stored data is true. | Taking reasonable steps to keep the data accurate in daily work. |
| Art.5.1.e: Storage limitation. Data that identifies people is kept no longer than the purposes need. It may be stored longer only if it is used solely for archiving in the public interest, scientific or historical research or statistics under Article 89(1), with appropriate safeguards. | **No evidence**. Would support it: A requirement with a retention period, with a test that expired personal data is deleted or made anonymous. | Whether the period is justified, or whether copies and backups outside the tested system expire too. | Setting and justifying each retention period. |
| Art.5.1.f: Integrity and confidentiality. Personal data has appropriate security, with protection against unauthorised or unlawful processing and against accidental loss, destruction or damage. | **No evidence**. Would support it: A requirement for access control or protection against loss of personal data, with a passing test. | Whether the protection is appropriate to the risk, or works in production. | Choosing measures that fit the risk and running them. |
| Art.5.2: Accountability. The controller is responsible for the principles in paragraph 1 and must be able to demonstrate compliance with them. | **No evidence**. Would support it: A requirement for records that show how personal data was handled, with a passing test. | That the principles are followed; the records are one input to that. | Carrying the responsibility and demonstrating compliance to the authority. |
| Art.7.1: Proof of consent. Where processing rests on consent, the controller can demonstrate that the person consented. | **No evidence**. Would support it: A requirement to record who consented to what and when, with a passing test. | Whether the consent was freely given, specific, informed and valid. | Deciding whether consent is the right legal basis, and its wording. |
| Art.7.3: Withdrawal of consent. A person can withdraw consent at any time and is told so before giving it. Withdrawing is as easy as giving consent, and does not make the earlier processing unlawful. | **No evidence**. Would support it: A requirement for withdrawing consent, with a test that processing that rests only on it stops afterwards. | Whether withdrawing is as easy in practice as giving consent. | Informing people of the right, and stopping processing outside the software. |
| Art.12.3: Answering requests in time. The person is told what was done about a request under Articles 15 to 22 without undue delay and within one month of its receipt. Two more months are possible where the complexity and number of requests make it necessary, if the person is told of it and why within the first month. An electronic request is answered electronically where possible, unless the person asks otherwise. | **No evidence**. Would support it: A requirement that records each request with its date of receipt and due date, with a test that a late one is flagged. | Whether real requests were answered in time. | Handling each request, deciding on extensions and explaining delays. |
| Art.13.1: Information at collection. When data is collected from the person, they are told who the controller is and how to reach it, its representative and its data protection officer, if any; the purposes and the legal basis; the legitimate interests, if relied on; the recipients, if any; and any intended transfer to a third country or international organisation, with the adequacy decision or its absence, or the safeguards and how to get a copy. What the person already knows need not be repeated (paragraph 4). | **No evidence**. Would support it: A requirement that the notice is shown when data is collected, with a test that it appears and has a text for each of these points that applies. | Whether the notice is true, complete and clear. | Writing the notice and keeping it correct. |
| Art.13.2: Further information at collection. The person is also told the storage period or how it is set; their rights, including withdrawal of consent where processing rests on it; the right to complain to an authority; whether the data are required by law, by a contract or to enter into one, whether they must provide it and what follows if they do not; and any automated decision under Article 22, with its logic and consequences. What the person already knows need not be repeated (paragraph 4). | **No evidence**. Would support it: A requirement that the notice covers each of these points that applies, with a test that each is present. | Whether the information matches what really happens. | Writing the information and keeping it correct. |
| Art.15.1: Right of access. A person can learn whether their data is processed and, if so, get access to it and to these details: purposes, categories of data, recipients, the storage period or how it is set, their rights and the right to complain, what is known of the source if the data did not come from them, and any automated decision under Article 22, with its logic and consequences. | **No evidence**. Would support it: A requirement for an access function, with a test that it returns the person's data and each of these details that applies. | Whether data held outside the tested system is included. | Checking identity and answering each request in full. |
| Art.15.3: Copy of the data. The person gets a copy of the data being processed. A reasonable fee may be charged for further copies. An electronic request is answered in a commonly used electronic form, unless the person asks otherwise. | **No evidence**. Would support it: A requirement for an export, with a test that the copy holds all data stored about the person. | Whether a copy harms the rights of others (paragraph 4). | Reviewing copies for other people's data and handing them over safely. |
| Art.16: Right to rectification. A person can have inaccurate data about them corrected without undue delay. They can have incomplete data completed, as far as the purposes of the processing call for it, also by adding a statement. (The article has one paragraph.) | **Evidence shown**. FR-1: Proven (a run names no commit; whoever made the dossier states it) | Whether a disputed fact is true. | Deciding on disputed corrections, and on what the purposes need to be complete. |
| Art.17.1: Right to erasure. A person can have their data erased without undue delay when one of the listed grounds applies, for example that the data is no longer needed, or that consent was withdrawn and no other legal ground remains. The exceptions are in paragraph 3. | **Evidence shown**. FR-1: Proven (a run names no commit; whoever made the dossier states it) (reference proposed by an agent, not confirmed by a person) | Whether a ground or an exception (paragraph 3) applies, or whether copies outside the tested system are erased. | Deciding on each request, and erasing in backups and at processors. |
| Art.17.2: Telling others about erasure. A controller that made the data public and must erase it takes reasonable steps, given the available technology and the cost, to inform controllers that process the data that the person asked them to erase links to it and copies of it. | **No evidence**. Would support it: A requirement to notify other systems of an erasure, with a test that the notice is sent. | Whether the others act on it, or whether the steps are reasonable. | Deciding which steps are reasonable, and taking them. |
| Art.18.1: Right to restriction. A person can have processing restricted in the listed cases, for example when they contest the accuracy of the data, for as long as the controller needs to check it. | **No evidence**. Would support it: A requirement to mark data as restricted, with a passing test. | Whether one of the cases applies. | Deciding on each request. |
| Art.18.2: Effect of restriction. Restricted data may be stored. Any other use needs the person's consent, or must serve legal claims, the protection of another person's rights, or an important public interest of the Union or a Member State. | **No evidence**. Would support it: A requirement that restricted data is left out of normal processing, with a test that shows it. | Whether an exception was used rightly. | Approving any use of restricted data. |
| Art.19: Telling recipients. Each recipient of the data is told about a correction under Article 16, an erasure under Article 17(1) or a restriction under Article 18, unless that is impossible or takes disproportionate effort. The person is told who the recipients are on request. (The article has one paragraph.) | **No evidence**. Would support it: A requirement to pass changes on to recipients, with a test that the message is sent. | Whether the list of recipients is complete, or whether they acted. | Keeping the list of recipients. |
| Art.20.1: Right to portability. Where automated processing rests on consent or a contract, a person can get the data about them that they provided in a structured, commonly used, machine-readable format, and pass it on to another controller without hindrance. | **No evidence**. Would support it: A requirement for a machine-readable export, with a test that it can be read back. | Whether the right applies to the processing. | Deciding which data falls under the right, and answering requests. |
| Art.20.2: Direct transfer. When a person uses the right in paragraph 1, they can have the data sent directly from one controller to another where that is technically feasible. | **No evidence**. Would support it: A requirement for a direct transfer, with a passing test. | Whether the right in paragraph 1 applies, or whether transfer to a given controller is feasible. | Agreeing the transfer with the other controller. |
| Art.21.1: Right to object. A person can object at any time, on grounds of their particular situation, to processing that rests on Article 6(1)(e) (public interest or official authority) or (f) (legitimate interests), including profiling. It then stops, unless the controller demonstrates compelling legitimate grounds that override the person's interests, rights and freedoms, or needs the data for legal claims. | **No evidence**. Would support it: A requirement to record an objection and stop the processing, with a passing test. | Whether the controller's grounds are compelling, or whether legal claims need the data. | Weighing each case; the controller has to demonstrate its grounds. |
| Art.21.3: Objection to direct marketing. After an objection to direct marketing, the data is no longer used for it. | **No evidence**. Would support it: A requirement that an objection stops marketing, with a test that no message goes out afterwards. | Whether marketing outside the tested system also stops. | Passing the objection on to every marketing channel and supplier. |
| Art.22.3: Human review of automated decisions. Where a solely automated decision with legal or similarly significant effect is allowed because entering into or performing a contract with the person needs it, or because of explicit consent, the controller takes suitable measures to safeguard the person's rights, freedoms and legitimate interests. These are at least the right to get human intervention, to give their view and to contest the decision. | **No evidence**. Would support it: A requirement that sends a contested decision to a person, with a passing test. | Whether the human review is real, or whether the automated decision was allowed at all. | Providing reviewers with the authority to change the decision. |
| Art.25.1: By design. Both when the means are chosen and during processing, the controller takes appropriate measures, such as pseudonymisation, that put the principles into effect and build in the safeguards. What is appropriate depends on the state of the art, the cost, the nature, scope, context and purposes of the processing, and the risks to people. | **No evidence**. Would support it: A privacy requirement written before the code, with a passing test for its safeguard. | Whether the measures are appropriate, given all of these factors. | Weighing these factors, and reviewing the measures during use. |
| Art.25.2: By default. By default only the data needed for each purpose is processed; this covers how much is collected, how far it is processed, how long it is stored and who can reach it. Data is not open to an indefinite number of people without the person's action. | **No evidence**. Would support it: A requirement for private default settings, with a test of a new account's defaults. | Whether the defaults are the least that the purpose needs, or are kept in production. | Deciding what is necessary for each purpose. |
| Art.30.1: Controller's record. The controller, and its representative if there is one, keeps a record of processing: names and contacts; purposes; categories of people, data and recipients; any transfers with the country or organisation they go to and, for transfers under the second subparagraph of Article 49(1), the safeguards; and where possible erasure limits and security measures. Paragraph 5 exempts some organisations under 250 people. | **No evidence**. Would support it: A requirement for a data map kept with the code, with a test that every stored personal field is in it. | Whether the record covers processing outside this software. | Keeping the organisation's record and giving it to the authority on request. |
| Art.30.2: Processor's record. A processor, and its representative if there is one, keeps a record of the kinds of processing done for each controller: names and contacts; any transfers with the country or organisation they go to and, for transfers under the second subparagraph of Article 49(1), the safeguards; and where possible security measures. Paragraph 5 exempts some organisations under 250 people. | **No evidence**. Would support it: A requirement that processing is recorded per customer, with a passing test. | Whether the record is complete for all customers and services. | Keeping the record and giving it to the authority on request. |
| Art.32.1: Security appropriate to the risk. Controller and processor take technical and organisational measures that give a level of security appropriate to the risk. They take into account the state of the art, the cost, the nature, scope, context and purposes of the processing, and how likely and how severe the harm to people's rights and freedoms is. | **No evidence**. BPC-BLD-02: nothing recorded; BPC-BLD-08: nothing recorded; Would support it: A security requirement with a passing test. The build's security review and its check of third-party components add to it. | Whether the level fits the risk, or how the running system is protected. | Weighing these factors, and organisational measures such as training and access rules. |
| Art.32.1.a: Pseudonymisation and encryption. Pseudonymisation and encryption of personal data, as appropriate to the risk. | **No evidence**. Would support it: A requirement to encrypt or pseudonymise personal data, with a test that the stored form is unreadable or not linked to the person. | Whether keys are kept safely, or production uses the tested settings. | Managing keys and deciding where encryption is needed. |
| Art.32.1.b: Lasting security of systems. The ability to keep processing systems and services confidential, intact, available and resilient on an ongoing basis, as appropriate to the risk. | **No evidence**. Would support it: A requirement for access control, integrity or resilience, with a passing test. | Whether the running service stays so over time. | Operating, monitoring and staffing the service. |
| Art.32.1.c: Recovery. The ability to restore availability of and access to personal data in time after a physical or technical incident, as appropriate to the risk. | **No evidence**. Would support it: A requirement for restore, with a test that restores personal data from a backup. | How long a restore takes in a real incident. | Making backups, rehearsing recovery and setting recovery times. |
| Art.32.1.d: Regular testing of measures. A process to test, assess and evaluate regularly how effective the technical and organisational security measures are, as appropriate to the risk. | **No evidence**. BPC-BLD-05: nothing recorded; BPC-BLD-06: nothing recorded; BPC-BLD-07: nothing recorded; Would support it: A requirement for repeated security tests, with a passing test. The build's code review, security scan and penetration test each show one such check. | That testing is regular, since one build shows one point in time, or that organisational measures work. | Running the process on a schedule and acting on the results. |
| Art.32.4: Access only on instructions. Controller and processor take steps to ensure that people under their authority with access to personal data process it only on the controller's instructions, unless Union or Member State law requires them to. | **No evidence**. Would support it: A requirement that limits access by role, with a test that other roles are refused. | Whether people with access follow the instructions. | Giving the instructions and making sure they are followed. |
| Art.33.1: Notifying the authority. The controller notifies a breach to the competent supervisory authority (Article 55) without undue delay and, where feasible, within 72 hours of becoming aware of it, unless a risk to people's rights and freedoms is unlikely. A later notice gives the reasons for the delay. | **No evidence**. Would support it: A requirement that a detected breach raises an alert with its time, with a passing test. | Whether a real breach would be noticed or notified in time. | Judging the risk and notifying the authority. |
| Art.33.2: Processor tells the controller. A processor notifies the controller without undue delay after becoming aware of a breach. | **No evidence**. Would support it: A requirement for a breach notice to the controller the data is processed for, with a test that it is sent. | Whether a real notice would go out without undue delay. | Notifying the controller. |
| Art.33.5: Record of breaches. The controller documents every breach: the facts, its effects and the remedial action. | **No evidence**. Would support it: A requirement for a breach log with these fields, with a passing test. | Whether every breach was recorded. | Keeping the record so that the authority can check it. |
| Art.34.1: Telling the people affected. When a breach is likely to put people's rights and freedoms at high risk, the controller tells the people concerned without undue delay. | **No evidence**. Would support it: A requirement to find and contact affected people, with a test that finds them. | Whether the risk is high, or an exception (paragraph 3) applies. | Judging the risk, and writing and sending the message. |
| Art.35.1: Assessment before high-risk processing. Before processing that, given its nature, scope, context and purposes, is likely to put people's rights and freedoms at high risk, the controller assesses its impact on the protection of personal data. One assessment may cover a set of similar operations with similar high risks. Paragraph 10 exempts some processing whose legal basis was already assessed. | **No evidence**. Would support it: A requirement that high-risk processing stays off until an assessment that covers it is recorded, with a passing test. | Whether the processing is high-risk, or whether the assessment is sound. | Deciding whether an assessment is needed and carrying it out. |
| Art.35.7: Content of the assessment. The assessment holds at least a systematic description of the processing and its purposes, with the legitimate interest if relied on; an assessment of necessity and proportionality; an assessment of the risks to people's rights and freedoms; and the measures against those risks, including safeguards, security and ways to demonstrate compliance, with regard to the rights and interests of the persons concerned. | **No evidence**. Would support it: A requirement that the assessment holds each of these parts, with a test that they are present. | Whether the content is right. | Writing the assessment, with the data protection officer's advice where there is one. |


## Sign-off

No person's sign-off is recorded in this build's evidence. The gates below are the verdicts the build agent recorded.

| Gate | Verdict |
|---|---|
| post\_implementation | pass |
| post\_qa | advisory\_pass\_with\_findings |
| pre\_release | pass |

Release candidate v1.0.0-rc.1: refused; missing: secret\_findings.

## Other evidence

- `evidence/build/BRD-tracker.json`: the requirements as the build tracked them (`5915c4c9b249e5b9936883d57bea7dda2cb67fedfb6d99740921d43a6ed900e2`)
- `evidence/build/conductor-state.json`: the build's own state and gate records (`432d6d6180eccdaaaa55422276d295c5fad232a05a0b664c91547293ae26e46b`)
- `evidence/attachments/01-threat-model.md` (`1e24355686a4999b01d1b49ffc1351beea211039b6f335cc3d873ce44e0aa0d6`)

## Requirement detail

### FR-1: Proven

- `tests.test_links::test_FR_1_FR_2_round_trip`: passed (the test names it), in `evidence/runs/01-junit.xml`
- `tests.test_links::test_FR_1_create_returns_201`: passed (the test names it), in `evidence/runs/01-junit.xml`

### FR-2: Proven

- `tests.test_links::test_FR_1_FR_2_round_trip`: passed (the test names it), in `evidence/runs/01-junit.xml`
- `tests.test_urls::test_FR_2_rejects_javascript[javascript:x]`: passed (the test names it), in `evidence/runs/01-junit.xml`

### FR-10: Failing

- `tests.test_clicks::test_FR_10_counts`: failed (the test names it), in `evidence/runs/01-junit.xml`

### NFR-1: Not proven

- `tests.test_perf::test_latency_budget`: passed (the test is in a file the tracker lists for it), in `evidence/runs/01-junit.xml`
- `tests.test_perf::test_latency_cold`: skipped (the test is in a file the tracker lists for it), in `evidence/runs/01-junit.xml`

### SC-1: Not proven

No test in a recorded run checks this requirement.

## Notes

- evidence/runs/01-junit.xml: names no commit for 6 of its tests; that they ran on this build's commit is the word of whoever made this dossier
