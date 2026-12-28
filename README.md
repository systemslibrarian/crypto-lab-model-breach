# crypto-lab-model-breach

*When the Contract Breaks.*

## What It Is

A live case study in the most important and most misunderstood idea in
applied cryptography: security claims are contracts, and the threat model
is the fine print.

HiAE (ePrint 2025/377) is a real AEAD scheme achieving 340 Gbps on x86
and 180 Gbps on ARM — the fastest cross-platform AEAD ever published.
It claims 256-bit security against key-recovery attacks in the
nonce-respecting setting. The designers restrict that claim to their stated model.

This demo uses the algebraic attack from ePrint 2025/1203 (Xichao Hu, revised
16 April 2026 — https://eprint.iacr.org/2025/1203.pdf) as a live illustration
of what happens when an adversary operates outside the assumed boundaries:
under a stronger model where the attacker can submit unlimited forgeries
to the decryption oracle, Hu reports about 2^209 time and 2^130 data. That paper's
framing moved while its arithmetic did not: the first version (seven authors —
Xichao Hu, Lin Jiao, Dengguo Feng, Yonglin Hao, Senpeng Wang, Yongqiang Li,
Xinxin Gong — titled "Breaking The Authenticated Encryption scheme HiAE",
[IACR News item 26111](https://iacr.org/news/item/26111), 30 June 2025) reported
the same 2^209 / 2^130 figures as "breaking the claimed 256-bit security against
key-recovery attacks", and the 16 April 2026 revision, which lists Xichao Hu
alone, states instead that the attack "does not invalidate its original security
claims". The HiAE designers responded in ePrint 2025/1235 (Han Chen, Tao Huang,
Phuong Pham, Shuang Wu) to that first version, maintaining their claims are intact under
the original model. These are attributed claims under different models, not an adjudication of deployment safety.

Implements real AESL (one AES round, zero round key, verified against the
FIPS-197 round vector), a custom AESL-based **four-block** teaching cipher inspired by HiAE, and a live
key-recovery attack that is **genuinely computed from oracle output**:

The toy is not a reduced implementation of HiAE. Real HiAE keeps sixteen 128-bit state blocks and uses
different initialization, message injection, output and tag rules; this demo uses four blocks, eight custom
initialization updates, the `AESL(S0 ⊕ S2)` output predicate and a folded-state teaching tag.

1. **Observe** — one encryption-oracle query leaks the toy's keystream block
   `AESL(S0 ⊕ S2)` of the target's post-init state (`ct ⊕ pt`). That is this
   four-block toy's own output rule. Real HiAE computes
   `t = AESL(S0 ⊕ S1) ⊕ mi` and `ci = t ⊕ S9` over sixteen state blocks
   ([draft-pham-cfrg-hiae-07 §3.4.2.2](https://datatracker.ietf.org/doc/draft-pham-cfrg-hiae/07/)).
2. **Guess-and-determine** — the attack searches an *honestly disclosed reduced
   toy keyspace* (a public function of a seed, up to 16 bits) for the one key
   whose derived keystream reproduces what was observed. The width of that
   keyspace and the seed itself are both the learner's to set, and every run
   records what it cost — candidates tested and search time — in a table.
3. **Forge** — it builds a ciphertext+tag with the recovered key and, *if the
   selected deployment exposes a decryption oracle*, confirms the **oracle
   accepts it** (and rejects a random-tag forgery). Under Scenario A or C the
   attack is handed no oracle at all, so this phase is blocked and the run ends
   with the key phase 2's keystream equation already singled out and a forgery
   nothing will judge — one no-decryption-query scenario enforced rather than described.

The recovered toy key is checked byte-for-byte against the instance and is never
read from oracle metadata. **The reduced keyspace is the toy** — recovering a
full random 256-bit HiAE key is the 2^209-time / 2^130-data result of ePrint
2025/1203, which is annotated, never executed in-browser. A **differential-step panel**
runs one local AES S-box DDT consistency illustration in the browser and *measures* it; it does not implement
Theorem 1 unknown-state recovery or the paper's meet-in-the-middle chain. Press it and the page plants an AESL input
pair differing by α, reads the real output difference β = AESL(x) ⊕ AESL(x ⊕ α),
solves each active S-box from the AES difference distribution table, and reports
the collapse it produced — 2^32 possibilities over the four active bytes knowing
α alone, typically 2^4–2^8 knowing β too, a measured ~2^24–2^28 cut. It verifies only that the planted fixture's active bytes occur among those candidates; inactive bytes are supplied, so this is not unknown-state recovery.
The DDT census beside it is counted on load, not quoted: 65,280 solutions over
65,280 possible cells. The all-cell mean is one only because impossible cells are included; conditioned on an observed possible differential, the AES S-box has 2.03125 candidates on average. What remains
annotated rather than executed is *chaining* that step across the full 2048-bit
state, which is where 2^209 comes from — and the panel says so on the page.
No backends, no mocks, no recordings.

A **Challenge** panel at the end of the page lets students write the seed search themselves in
Python and measure how often it wins: first with one known plaintext and no decryption oracle,
then with a decryption oracle and no known plaintext.

The browser recovery is shown as what it actually is — **exhaustive search of a disclosed tiny seed domain** using an algebraic predicate. The captured toy keystream `A(S0 ⊕ S2)` is treated as a
constraint: candidate keys are re-derived live and lit up **byte-by-byte** where
they satisfy the equation, so wrong keys visibly fail on mismatched bytes and the
recovered key satisfies all sixteen. A companion panel isolates *why the oracle
matters* — with nothing but an intercepted ciphertext the same candidate cannot be
ruled out, while a real decryption-oracle **accept** confirms it in the toy scenario that exposes those queries — and a
closing accept/reject contrast shows the forgery going through as the concrete
meaning of "the contract broke." Panel A opens with a plain-language gloss of the
four assumed terms (AEAD, nonce, nonce-respecting, decryption oracle), and its
full-HiAE state grid animates the full cipher's update path
`S15 ← A(S0 ⊕ S1) ⊕ A(S13) ⊕ X` on Run
Attack rather than pulsing on a disconnected timer.

For a newcomer, the mechanism is now made concrete before the argument leans on it.
An always-visible **known-plaintext keystream observation** micro-explainer encrypts a block
of zeros live and shows three byte rows — zero plaintext, ciphertext, and the
derived keystream — so the learner *sees* that `ct` of zeros literally **is** the
toy's keystream block `A(S0 ⊕ S2)`, and why a single query leaks a testable constraint.
Once an instance exists those rows show *its* leak — the exact block phase 1
captures — rather than an unrelated fixed key. A **method-honesty callout** states
plainly that the browser's exhaustive seed search and the paper's 2^209
meet-in-the-middle differential attack are *different techniques* — not one method
at two sizes — so nobody leaves thinking the real attack is just this search scaled
up. The oracle bridge runs a real computation on **both** sides of the same
candidate list: the ciphertext-only side computes, for each candidate key, the
plaintext that key implies for the intercepted ciphertext, and finds every one of
them consistent — 0 of 5 eliminated, a counted dead end rather than a spinner —
while the decryption-query side submits the same candidates as forgeries and the
oracle eliminates four and confirms one. The state
grid narrates itself with a per-cell caption tying each highlighted block back to
the leak, and the threat-model gap is drawn as **log-scale magnitude bars**
(2^256 vs 2^209, ≈ 2^47 easier) instead of a decorative gradient.

## When to Use It

- You need to teach the difference between a security claim and absolute safety.
- You are evaluating an AEAD for a deployment and need to reason about your actual adversary model, not just the scheme's stated security level.
- You want to understand why "no known attack" always has an asterisk.
- You are building systems that expose decryption as a service and need to understand the implications.
- Do NOT treat this as production code or a definitive verdict on HiAE — it is a teaching demo running toy-scale parameters to illustrate a threat-model argument.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-model-breach](https://systemslibrarian.github.io/crypto-lab-model-breach/)**

The demo implements real AESL (one AES round with a zero round key) inside a custom AESL-based four-block teaching cipher inspired by HiAE — not a structural implementation of HiAE, which keeps sixteen 128-bit state blocks. It exhaustively searches a disclosed reduced seed domain for the toy key whose keystream matches the known-plaintext observation. In Scenario B it then asks a toy decryption oracle to accept a forgery; Scenarios A and C expose no such oracle. This does not reproduce the Hu or Bille–Tischhauser attacks and does not adjudicate HiAE's full-scheme claim.

## Research update — 1 November 2026

[HiAE draft-07, §§6.1 and 6.3](https://datatracker.ietf.org/doc/draft-pham-cfrg-hiae/07/)
acknowledges a statistical attack requiring an impractically large amount of known
plaintext and ciphertext to distinguish HiAE output from random data. This result
does not establish key recovery or message forgery. It is an **individual
Internet-Draft, not a final standard**. Key recovery, forgery and statistical
distinguishability are separate goals; the draft’s claims retain their stated
assumptions. This browser’s reduced-keyspace demonstration does not reproduce
the statistical attack.

The dated source note is visible in **The Academic Record**, under **Research
update — 1 November 2026**, and linked from **The Security Contract**. Reviewed
and incorporated on 2 November 2026.

**Sources re-checked 15 November 2026:** the keystream rule in step 1 above is
this four-block toy's own. Real HiAE computes `t = AESL(S0 ⊕ S1) ⊕ mi` and
`ci = t ⊕ S9` over sixteen 128-bit state blocks
([draft-pham-cfrg-hiae-07 §§3.1 and 3.4.2.2](https://datatracker.ietf.org/doc/draft-pham-cfrg-hiae/07/)),
so the page's full-state grid now marks S0, S1 and S9 as the blocks its keystream
comes from, and the `S15 ← A(S0 ⊕ S1) ⊕ A(S13) ⊕ X` line is labelled as the full
cipher's. The oracle panels were re-read against this lab's own phase 2 and the
abstract of [ePrint 2025/1203](https://eprint.iacr.org/2025/1203): the keystream
block an encryption-oracle query leaks is already a predicate a candidate key
must satisfy, and the paper's decryption-oracle queries are how the state is
recovered at all — "leveraging both encryption and decryption oracles" — not a
closing check on a key already found. ePrint 2025/1180 was re-read the same day from the local IACR OAI-PMH harvest of 14 November 2026 (record `oai:eprint.iacr.org:2025/1180`, datestamp 2026-06-16) and from the paper page itself: the title is *Cryptanalysis of the Authenticated Stream Cipher HiAE*, the authors are Alexander Bille and Elmar Tischhauser, and the publication info reads "A minor revision of an IACR publication in TOSC 2026" (DOI 10.46586/tosc.ak5womx4wo3r). The page had the short title "Cryptanalysis of HiAE" and called the paper an independent confirmation of a different forged-tag-query result; the abstract claims neither, so the title is now the full one and the entry says what the abstract says — 2^128 data, at most 2^129 time, nonce-respecting, using decryption queries. The eprint.iacr.asia mirror still shows this record as "Preprint." with no DOI and is stale on that field.

## Challenge: Search the Toy Keyspace, With and Without the Decryption Oracle

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-model-breach/#challenge) lets
students write and run Python in the page. It has two exercises at intermediate level, on the same
search space: the four-block teaching cipher with a disclosed keyspace of 4,096 seeds (0 to 4,095),
each key made by the page's own `deriveToyKey`, under the page's `TOY_NONCE` and `TOY_AD`.

| Exercise | What the program receives | What it must return |
| --- | --- | --- |
| One known plaintext, no decryption oracle (as in Scenario A) | one encryption of a 16-byte message with the secret key (`oracle.encrypt`, once per game) | the secret seed as an `int` |
| Decryption oracle, no known plaintext | the 16-byte ciphertext of a secret random message, without its tag, and `oracle.decrypt(pairs)`, which says for each `[ciphertext, tag]` pair whether the server accepts it | the secret seed as an `int` |

In both exercises `oracle.encrypt_candidates(seeds, message)` returns the `[ciphertext, tag]` that
the key made from each candidate seed sends for a 16-byte message. A game allows 8,192 queries:
the `encrypt` call, each seed sent to `encrypt_candidates` and each pair sent to `decrypt` cost one
query each, with up to 512 items in one call and up to 64 such calls. `oracle.info()` is free, up
to 8 times. Every game draws a new secret seed and, in the second exercise, a new secret message.

A game is won when the key made from the returned seed produces the same first keystream block as
the secret key (the lab's `encryptToyHiAE` of one zero block). Only the secret seed does that.

Predicted results, from the analysis: both worked solutions win every game. The first encrypts
16 zero bytes once, so the ciphertext is the secret keystream block, and compares it with every
candidate (at most 4,097 queries). The second makes a forgery with every candidate key and lets
the decryption oracle accept the one made with the secret key (at most 8,192 queries). A program
without such a test, including one that looks only at the intercepted ciphertext, wins 1 game in
4,096: every candidate key turns that ciphertext into some plaintext, and the message is random.
One known plaintext tests every candidate at once; one decryption query tests one. The oracle does
not make the search space smaller. It supplies the test that the missing plaintext took away.
An exception, a wrong return type, a broken limit or a timeout stops the run as an error and is
never counted as a win. The result is about this toy cipher only, not about full HiAE.

The rules of the game are in `src/challenge/candidate-search.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `model-breach-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **The threat model mismatch:** This attack requires both an encryption oracle
  AND a decryption oracle that accepts 2^128 forgery attempts. If your deployment
  cannot expose a decryption oracle to adversaries, that specific attack model
  does not apply; this alone does not prove HiAE’s 256-bit claim or settle other security goals.
- **Toy scale vs full scale:** The live recovery brute-forces a *disclosed
  toy keyspace of the learner's chosen width, up to 2^16,* against real oracle output. The separate differential panel is only a seeded AESL DDT-consistency illustration — this is what makes an
  end-to-end, honestly-verified key recovery browser-runnable. It is not the
  full algebraic attack: recovering a full random 256-bit key is 2^130 data /
  2^209 time (ePrint 2025/1203) and is annotated, never executed. The paper's
  AESL differential machinery is not reproduced end to end in the browser;
  the reduced keyspace is what drives the toy recovery.
- **The distinct, stronger result:** Alexander Bille & Elmar Tischhauser, [*Cryptanalysis of the Authenticated Stream Cipher HiAE*, ePrint 2025/1180](https://eprint.iacr.org/2025/1180) — a minor revision of an IACR publication in ToSC 2026, revised 16 June 2026. Its abstract reports complete recovery of the 256-bit key "with a complexity of 2^128 data and at most 2^129 time", and states the model: "Our attack model is nonce-respecting and uses decryption queries." It also allows a trade-off in the number of queries, 1 ≤ q ≤ 2^128, with the ratio of total cost to success probability always at most 2^129. This is not Hu’s 2^209-time / 2^130-data result. Both full-size costs remain infeasible; the reduced-seed browser search reproduces neither. The visible comparison keeps source version, success and oracle access separate.

## Real-World Usage

- Related analyses of AEGIS, Rocca and HiAE use explicitly stated oracle and nonce assumptions; those model details must be compared separately rather than grouped under one “extended” label.
- If you are designing a new AEAD, state nonce rules, encryption access, decryption access and forgery restrictions independently, including any access excluded from a scoped claim.
- HiAE is described in the individual Internet-Draft draft-pham-cfrg-hiae, not a final standard; deployment decisions should account for whether the target environment (e.g. 6G or GPU/NPU interconnect) can expose decryption oracles to adversaries capable of 2^128 queries.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-model-breach
cd crypto-lab-model-breach
npm install
npm run dev
```

## Build & Verify

```bash
npm test                          # the Python kit tests and the unit tests
npm run build                     # reading check, type check and production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **66 unit tests**, 9 of them for the Challenge. They include the FIPS 197 round vectors.
- **17 tests for the Python kit**, which has its own separate Python version of the toy cipher
  and of the game.
- **35 browser tests**, 16 of them for the Challenge. They run real Python in the page, and they
  check the finished panel for accessibility problems on a desktop and on two phone widths.
- **66 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/candidate-search.json` holds the values that the page and the kit must both
reproduce: the FIPS 197 Appendix B round values for AESL, and toy keys, keystream blocks, tags and
one game, computed by an independent Python script, not with this lab's code.

## Stack

Vite + TypeScript strict + vanilla CSS. GitHub Pages. No backends.
No external crypto libraries — the AES round function (AESL) and the toy HiAE
are hand-implemented in `src/` and unit-tested with `vitest` (FIPS-197 round
vector, AEAD round-trip, forgery rejection, and a black-box end-to-end recovery
that would fail if the key were ever read from oracle metadata). WebCrypto
supplies randomness only (the secret toy seed and forgery-probe tags).

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Definition of AEAD.** Phillip Rogaway. Authenticated-Encryption with Associated-Data. Proceedings of the 9th ACM Conference on Computer and Communications Security (CCS 2002), ACM, 2002, pp. 98-107. [doi:10.1145/586110.586125](https://doi.org/10.1145/586110.586125). Gives authenticated encryption with associated data its definition and its name and studies nonce-based ways to build it: the first of the four terms glossed in The Security Contract, and the kind of scheme HiAE is.
- **Key recovery on HiAE with decryption queries.** Alexander Bille, Elmar Tischhauser. Cryptanalysis of the Authenticated Stream Cipher HiAE. IACR Transactions on Symmetric Cryptology 2026(2), 2026. [doi:10.46586/tosc.ak5womx4wo3r](https://doi.org/10.46586/tosc.ak5womx4wo3r). Recovers the full 256-bit HiAE key with 2^128 data and at most 2^129 time in a nonce-respecting model with decryption queries (the designers' key-recovery claim excludes repeated tag guessing), and adds key recovery under nonce misuse and released unverified plaintext; this is the Bille–Tischhauser row of The Threat Model Map, and its decryption-query model is the one the Challenge's second exercise uses on the toy cipher.
- **Decryption-oracle key recovery on Rocca.** Akinori Hosoyamada, Akiko Inoue, Ryoma Ito, Tetsu Iwata, Kazuhiko Minematsu, Ferdinand Sibleyras, Yosuke Todo. Cryptanalysis of Rocca and Feasibility of Its Security Claim. IACR Transactions on Symmetric Cryptology 2022(3), 2022, pp. 123-151. [doi:10.46586/tosc.v2022.i3.123-151](https://doi.org/10.46586/tosc.v2022.i3.123-151). Recovers the full 256-bit key of Rocca, an AEAD scheme for beyond-5G/6G systems, with about 2^128 data and time from encryption and decryption oracles under unique nonces, and asks whether such a security claim can be met at all; the Bille–Tischhauser abstract names this attack as the closest to its own model, and The Threat Model Map draws the same gap between a key-recovery claim and decryption queries for HiAE.
- **AES component.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). The defining AES construction specification for the component named in the lab.
- **Exhaustive key search.** Whitfield Diffie, Martin E. Hellman. Exhaustive Cryptanalysis of the NBS Data Encryption Standard. Computer 10(6), IEEE, 1977, pp. 74-84. [doi:10.1109/c-m.1977.217750](https://doi.org/10.1109/c-m.1977.217750). The classic study of breaking DES by trying every key; the live simulation and the first Challenge exercise run the same kind of search, over a disclosed toy keyspace of at most 2^16 seeds, which is why they finish in a browser.
- **Differential cryptanalysis.** Eli Biham, Adi Shamir. Differential Cryptanalysis of DES-like Cryptosystems. Advances in Cryptology - CRYPTO '90, Springer, 1991, pp. 2-21. [doi:10.1007/3-540-38424-3_1](https://doi.org/10.1007/3-540-38424-3_1). Differential cryptanalysis of DES-like ciphers, the family of techniques behind the differential-consistency check in the live simulation, which uses the AES S-box difference distribution table to narrow the inputs of four active bytes of one AESL step.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Ascon](https://systemslibrarian.github.io/crypto-lab-ascon/)
- [AEGIS Gate](https://systemslibrarian.github.io/crypto-lab-aegis-gate/)
- [Protocol Compose](https://systemslibrarian.github.io/crypto-lab-protocol-compose/)

<!-- END GENERATED RELATED DEMOS -->
