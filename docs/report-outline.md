# Report outline and checklist

Based on our task plan (16 December 2026), not the brief itself. Check every section
against the brief and its marking criteria. **Deadline: 1 pm, Tuesday 12 January 2027.**
Aim to submit on 11 January.

About 4,000 words in total: about 3,000 for the report plus the 1,000-word reflective
diary. The reference list does not count. Check whether the diary is per person.

## Sections, in the brief's order

| Section | Words | Must include | Draft |
|---|---|---|---|
| Introduction and assumptions | 250 | How we read the scenario. Our assumptions and scope decisions, including availability (task 2.2). Markers said past groups left these out | [drafts.md](drafts.md#introduction-and-assumptions) |
| Step 1: Security challenges | 250 | Which of the ten challenges matter for messaging, with a reason each. A table of challenges against confidentiality, integrity, authentication and non-repudiation | [drafts.md](drafts.md#step-1-security-challenges) (needs the brief's list) |
| Step 2: Attacker model and assets | 250 | Dolev-Yao attacker and assumptions. Every Figure 1 entity classified by zone, data and role. Annotated Figure 1 showing zones and encrypted links | [drafts.md](drafts.md#step-2-attacker-model-and-assets) (needs Figure 1) |
| Step 3: Design, build and results | 1,000 | Architecture, trust, key exchange, cipher, signatures, replay protection, key sizes, message format and files, each with a reason and source. Both diagrams. Test results. Measurements and what they show | [drafts.md](drafts.md#step-3-design-reasons), [PROTOCOL.md](../PROTOCOL.md), [results/summary.md](../results/summary.md) |
| Step 4: Attack simulations | 500 | Eavesdropping, man-in-the-middle and replay, each working on the baseline and failing on ours. Evidence before and after | [drafts.md](drafts.md#step-4-attack-simulations), [evidence.md](../results/attacks/evidence.md) |
| Step 5: Security analysis | 500 | Each Dolev-Yao capability and how we stop it. Each Step 1 challenge revisited. What the protocol cannot fix and the controls needed. Strengths, weaknesses, improvements. Evaluate, do not just describe | [drafts.md](drafts.md#step-5-security-analysis) |
| Part b: Fun activity | 500 | The cipher, the audience, key generation, encryption and decryption as three hands-on steps, what we changed after trying it | Not drafted: it should be the group's own idea |
| Contributions | Table | Who did what, from the Owner column | Not drafted |
| Reflective diary | 1,000 | Each person's role, what they understood, challenges, lessons, how they overcame problems | **Not drafted: it must be your own words** |
| References | - | Harvard style | [drafts.md](drafts.md#references) |
| Appendices | - | Link to the private repository, extra results | - |

## Checklist before submitting

- [ ] Every Figure 1 name written exactly as in the brief
- [ ] One diagram style, readable when printed
- [ ] Harvard references, each checked by the person who cites it
- [ ] Every number taken from `results/`, not retyped from memory
- [ ] Word count checked
- [ ] Each section checked against the marking criteria
- [ ] Any use of AI declared, if the module asks for it
- [ ] Report named by group ID, for example `Group1.pdf`
- [ ] Code, slides and activity materials packaged as the module lead asks
- [ ] Submission receipt checked and copies kept

## Still to do, by person

Fill in names.

| Task | Who | Done |
|---|---|---|
| Step 1 and Step 2, including the annotated Figure 1 | | |
| Step 3 write-up, using the drafts and results | | |
| Step 4: screenshots, Wireshark capture, demo recording, write-up | | |
| Step 5 | | |
| Fun activity, tried on a non-technical person | | |
| Slides | | |
| Report editing and submission | | |
| Reflective diary | Everyone | |
| Two timed rehearsals | Everyone | |
