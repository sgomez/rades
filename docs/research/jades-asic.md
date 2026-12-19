# Whether ASiC with JAdES has a baseline level

Resolves [#384](https://github.com/sgomez/rades/issues/384). Researched 2026-12-19 from the texts listed in [Sources](#sources).

**P1** is EN 319 162-1 V1.1.1 and **P2** EN 319 162-2 V1.1.1, both 2016-04. **J** is TS 119 182-1 V1.2.1 (2024-07), **J-EN** the public draft EN 319 182-1 V1.2.4 (2026-06). *Inference* marks what follows from the text but is not written in it.

## 1. Published texts

| Fact | Source |
| --- | --- |
| P1 and P2 V1.1.1 are the latest published versions: the `deliver` folders hold only 1.0.0, 1.1.0 and 1.1.1 | etsi.org `deliver` listings, read 2026-12-19 |
| P1 lists the formats ASiC supports: CAdES, XAdES, RFC 3161 time-stamp tokens and RFC 4998/6283 evidence records. JAdES is not among them | P1 §1 |
| A signature file holds "one CAdES object" or "one or more XAdES signatures"; nothing else | P1 §4.1.2 |
| Baseline levels exist for ASiC-S with CAdES, ASiC-S with XAdES and ASiC-E with XAdES only; a baseline container "shall contain only" CAdES or XAdES baseline signatures | P1 §5.1 |
| P2 adds only ASiC-E with CAdES and the time-assertion containers; no JSON form | P2 §4.2, §4.3 |
| Neither J nor J-EN mentions ASiC or EN 319 162; their "container" is the time-stamp container `tstContainer` | J, J-EN (full-text search) |

So no published or draft ETSI text defines ASiC with JAdES. **No file name, root or coverage rule exists for a JAdES signature in ASiC-S or ASiC-E**: `META-INF/signatures.json` or similar would be our invention. *Inference*: a container holding one cannot claim a baseline level under P1 §5.1.

## 2. Work in progress

| Fact | Source |
| --- | --- |
| Work item REN/ESI-0019162-1v121 revises P1 to V1.2.1. Its scope: "implement CR 001 on EN 319162-1 Version 1.1.1 as in document ESI(22)076005 and other CRs", plus Plugtests outcomes and editorial issues | ETSI work programme, WKI 66160 |
| Its draft V1.1.4 reached "Final draft for approval" on 2026-12-08; next status "TB approval" | same |
| ETSI's own summary of that revision: "Adding alternative forms (e.g. time assertion)". JAdES is not named | ETSI ESI update to the CA/B Forum, 2024-10, slide 8 |
| The draft is not public: neither `docbox.etsi.org/ESI/Open/Latest_Drafts` nor its archive holds an EN 319 162 draft. CR 001 (ESI(22)076005) is members-only | docbox listings, read 2026-12-19 |
| No revision of P2 appears in the ESI work programme | ETSI work programme |
| JAdES itself is becoming EN 319 182-1 (work item at "Start of EN Approval Procedure", 2026-12-21); its public draft V1.2.4 adds nothing on containers | ETSI work programme; J-EN |

**Whether P1 V1.2.1 adds JAdES is UNVERIFIED**: the draft cannot be read, and the only public description of it does not mention JAdES.

## 3. DSS

| Fact | Source |
| --- | --- |
| DSS 6.5.1 (the oracle tag) has ASiC modules for CAdES and XAdES only (`dss-asic-cades`, `dss-asic-xades`); none for JAdES | DSS checkout, module list |
| `dss-asic-common` and `dss-jades` never reference each other: no JAdES signature file name is recognized in a container | DSS checkout, full-text search |
| No commit in the DSS history mentions ASiC with JAdES | DSS `git log --all` |
| DSS's documentation lists "JAdES" and "ASiC-S/ASiC-E" as separate forms; JAdES appears next to ASiC only in features shared by all formats (counter-signatures, `SignaturePolicyStore`) | DSS cookbook, generic information and release notes |

DSS neither creates nor validates ASiC with JAdES, in any version up to 6.5.1, so there is no oracle for it either.

## 4. Law

CIR 2026/248 Annex I lists the containers public bodies must accept: P1 V1.1.1, plus P2 for ASiC-E with CAdES ([standards inventory](ades-standards-inventory.md), row CIR 2026/248). Neither defines ASiC with JAdES, so nothing obliges anyone to accept one.

## Recommendation

**Out of scope for the JAdES B-B and B-T spec.** No standard defines the form (names, roots, coverage), so there is no row to check and no level to declare complete (ADR-0001, "a format is done when its row … is covered"). DSS has no oracle for it and CIR 2026/248 does not require it.

Revisit trigger: the publication of EN 319 162-1 V1.2.1, checking whether it adds a JSON signature file. If it does, it fits M5 or M5b as a new container form, not M6.

Rejected:

- Inventing a layout (`META-INF/signatures.json`, a JSON manifest): no standard, no validator, and a form rades would have to keep reading forever.
- Waiting for P1 V1.2.1 before closing the JAdES scope: the draft is not public, its announced change is time assertions, and JAdES B-B/B-T does not depend on it.

## Sources

- [EN 319 162-1 V1.1.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/01.01.01_60/en_31916201v010101p.pdf) and [its `deliver` folder](https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/); [EN 319 162-2 V1.1.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31916202/01.01.01_60/en_31916202v010101p.pdf) and [its folder](https://www.etsi.org/deliver/etsi_en/319100_319199/31916202/)
- [TS 119 182-1 V1.2.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/01.02.01_60/ts_11918201v010201p.pdf) and [V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/01.01.01_60/ts_11918201v010101p.pdf)
- [Draft EN 319 182-1 V1.2.4](https://docbox.etsi.org/ESI/Open/Archive/Latest_Drafts/ETSI%20DRAFT%20EN_319_182-1v1.2.4-public.pdf) (work in progress)
- ETSI work programme: [ESI work items](https://portal.etsi.org/Portal_WI/Form1.asp?SupCrit=ESI+++++++++++++++++++++++19102-243381&PersonId=0&TbId=0&TabId=&SubTB=&WIcritID=18&NbToDisplay=30) and [WKI 66160](https://portal.etsi.org/webapp/WorkProgram/Report_WorkItem.asp?WKI_ID=66160)
- ETSI public drafts: [Latest_Drafts](https://docbox.etsi.org/ESI/Open/Latest_Drafts/) and [its archive](https://docbox.etsi.org/ESI/Open/Archive/Latest_Drafts/)
- [ETSI ESI standardisation update for the CA/B Forum, 2024-10](https://cabforum.org/2024/10/08/minutes-of-the-f2f-63-meeting-in-seattle-wa-usa-october-8-10-2024/11-ETSI-ESI_Standardisation_Update_for_CAB-Forum-10-2024.pdf)
- DSS 6.5.1, local checkout (read only; nothing copied)
- CIR 2026/248, as recorded in [the standards inventory](ades-standards-inventory.md); not read again
