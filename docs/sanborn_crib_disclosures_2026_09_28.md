# Deep Research: What Sanborn has said about K4's crib positions

Compiled 2026-09-28 from a firecrawl sweep of about 45 public sources: three researchers, each followed by an adversarial verifier who re-fetched every quote. Every quotation below was fetched and matched verbatim in this session; each carries its source. Creator statements are classified as "[PUBLIC FACT] that Sanborn said X": the content is creator testimony (Tier-3 by `feedback_sanborn_epistemic_weight`). Positions are 1-indexed unless marked; the repo's 0-indexed 21-33 / 63-73 are the same slots.

## Executive Summary

**Plaintext positions: concrete and consistent.** Every source puts EASTNORTHEAST at 22-34 and BERLINCLOCK at 64-74 of a 97-character text. The strongest item is Sanborn's own. In a 2025 image (WIRED, "Courtesy of the Artist") he wrote "HI, THESE ARE THE 97 CHARACTERS OF K4 WITH THE CLUES I HAVE ALREADY GIVEN IN RED". It shows the carved K4 with the 24 clue letters substituted into exactly those slots; this was checked by program against `kernel.constants`.

**Carved-letter-to-plaintext alignment: never stated by Sanborn in his own quoted words.**
- The sentences naming NYPVTT (2010) and MZFPK (2014) at those positions are New York Times narration and graphics credited "Sources: Jim Sanborn".
- Asked the distinction directly in 2013, the NYT reporter said it was never discussed, and Sanborn replied only "see Elonka Dunins Kryptos website".
- The one-to-one confirmations ("N decodes to B ... Emphatically", 2013; "one-to-one match", 2019) are second-hand accounts of dinner conversations.
- One attendee's notes from the 2019 meeting say he "backed off".

**Your instinct is half right.** Sanborn has been concrete about where the words sit in the plaintext. He has never, on the record, said the encryption keeps letters in place. The community consensus nonetheless reads the clues as co-linear (plaintext letter i under carved letter i). That reading rests on the relayed dinner remarks and on Bean 2021, which puts a blogger's paraphrase in quotation marks as a Sanborn quote.

## Key Findings

1. **[PUBLIC FACT] K4 = 97 characters, in Sanborn's own words.** "the last 97 characters" (NPR 2005); "six characters out of 97" (NPR 2010); "97-character string" (NPR 2020); "the 97-character K4 code section of my sculpture" (open letter, 14 Aug 2025).
2. **[PUBLIC FACT] Sanborn called the solution "a 97-character phrase" (NPR, 30 Jan 2020).** In 2025 the writer who assembled the recovered scraps said the text is "exactly the right length", and the NYT narrated "Together, there were 97 characters, the number of characters in K4". This is the strongest public evidence that the plaintext is also 97 letters; it is testimony, and the plaintext is unpublished.
3. **[PUBLIC FACT] Sanborn's 2025 layout image places the cribs at 22-34 and 64-74** in the carved-letter slots; every other letter is the carved text unchanged. Verified: 22 differences from `CT`, all at crib slots and equal to the crib letters. The 2 remaining crib slots (0-idx 32 'S', 73 'K') equal the carved letter.
4. **[PUBLIC FACT] The NYT tied carved letters to positions only in narration and graphics:**
   - 2010 article: "The characters that are the 64th through 69th in the final series on the sculpture read NYPVTT. When deciphered, they read BERLIN."
   - 2014 graphic: "the 70th through 74th positions, which read MZFPK , will read CLOCK when decoded. Sources: Jim Sanborn; Central Intelligence Agency".
   - 2020: the article text gives positions without carved letters; its data file pairs QQPRNGKSS, NYPVTT and MZFPK with the clue letters in place.
5. **[PUBLIC FACT] The same 2010 article also says** "the other 91 characters and their proper order are yet to be determined" (narration; source of the phrase not stated).
6. **[PUBLIC FACT] 2013, asked in writing** whether the clue meant "the 64th-69th letters in the message are BERLIN or that the letters NYPVTT (#64-69) become BERLIN":
   - the NYT reporter: "I do not believe that we discussed that possible distinction.";
   - Sanborn: "see Elonka Dunins Kryptos website, best, j".
7. **[PUBLIC FACT, second-hand] The relays conflict.**
   - Oct 2011 dinner: "Mr. Sanborn indicated this is a one-to-one mapping."
   - Oct 2013 dinner: "Jim confirmed it does. Emphatically. Jim Sanborn rattled through the entire crib: N = B, Y = E, P = R, V = L, T = I, T = N ... Jim stated "decodes"". A first-hand attendee post in the Kryptos list archive corroborates it (local copy, not reproduced).
   - March 2019: one attendee (Bogart) reports "a one-to-one match"; another (Dunin) records that Sanborn "backed off and said he would only commit to the fact that K4 is exactly 97 characters long, and that BERLIN is plaintext that starts at exactly the 64th character, but he wouldn't go further than that."
8. **[PUBLIC FACT] EAST (2020) was never given a numeric position by any primary source.**
   - The NYT reporter's tweet: "EAST, which goes just before the recently released NORTHEAST".
   - Sanborn: "I released this layout to several people as early as April".
   - Wikipedia's "positions 22 through 25, ciphertext "FLRV"" cites a tweet that contains neither detail.
   - The 2025 image (finding 3) is the first Sanborn artifact to show EAST in place.
9. **[PUBLIC FACT] 2025-2026 status.**
   - Sanborn, 12 Nov 2025: "K4 has not been solved or decrypted. The scrambled plain text was found, but without the coding method or key, this is a very important distinction." The plaintext "is still unpublished".
   - The "scrambled plaintext" is sentence strips Sanborn cut and taped out of order for the CIA review (RR Auction blog). It is **not** evidence of a cipher transposition.
   - The buyer (Paradigm, June 2026) keeps the answer behind a hash verifier "without us ever seeing the answer". This is consistent with the standing ruling that the CTF carries no K4 information.

## Detailed Analysis

### A. The four clue releases, by speaker

| Clue (year) | Sanborn's own words | Positions / carved letters | Given by |
|---|---|---|---|
| BERLIN (Nov 2010) | "it's six characters out of 97" (NPR); "It just makes that many fewer characters people have to figure out" (Wired) | 64-69, NYPVTT | NYT narration and graphic ("Sources: Jim Sanborn") |
| CLOCK (Nov 2014) | "There are several really interesting clocks in Berlin." | 70-74 (article); MZFPK (graphic only) | NYT narration and graphic |
| NORTHEAST (Jan 2020) | "The new clue is the word northeast." | 26-34 (article); QQPRNGKSS only in the NYT data file | NYT narration and data file |
| EAST (2020) | "I released this layout to several people as early as April" | "just before ... NORTHEAST" (tweet); slots 22-25 in the 2025 image | reporter tweet; group relay; 2025 image |

The NYT text defines the clues as cribs: "a word or phrase that appears in the decrypted text" (2020). Sanborn's own 2010 quote about screening solutions is positional in the plaintext: "What do you have in letter-position 27?". It says nothing about carved letters.

### B. Evidence on plaintext positions (22-34, 64-74)

The sources agree with each other:
- Sanborn's 2025 image;
- Dunin's 2019 note ("BERLIN is plaintext that starts at exactly the 64th character");
- the NYT 2010/2014/2020 narration;
- the Wired 2025 narration ("the plaintext in positions 26 through 34 was NORTHEAST");
- the 2025 finder's statement that "the known plaintexts are exactly in the right position".

That last check is partly circular: he compared against the NYT-published positions. No source proposes other positions. **Verdict: well supported (creator artifact plus consistent reporting).**

### C. Evidence on carved-letter alignment (co-linearity)

**For co-linearity:**
- NYT narration, and graphics credited to Sanborn, pair specific carved letters with clue letters in place.
- Two independent dinner relays (2011; 2013, corroborated) report an explicit one-to-one, letter-by-letter confirmation with the direction "decodes".
- Bogart's 2019 report.
- Sanborn's 2025 image draws the clue letters in the carved slots. That is suggestive, but a layout drawing is not a statement about the cipher.

**Against, or unresolved:**
- No on-record Sanborn quote states it.
- The reporter never discussed the distinction.
- Sanborn deflected the written question in 2013.
- Dunin's 2019 notes say he declined to commit.
- Sanborn says he has tried to "actively forget ... the plaintext, forget the methods" (2019).
- The 2010 article's "their proper order are yet to be determined".

**Verdict: co-linearity is the best-supported reading, but it rests on relayed oral remarks, not on a primary statement.**

### D. Length and the "?"

Sanborn repeatedly says 97, and the consensus treats "?" as the end of K3. The only 98-letter support is a flippant 2013 email answer, "try both", on a page whose other answers include "a Vulcan".

### E. What this means for this repo [DERIVED FACT unless marked]

1. **If the co-linear reading holds**, every transposition layer must leave the 24 crib slots in place (or cancel on them). The key values at those slots then equal the direct-frame values, which already rule out periodic additive keys at periods 1-26. Periodic-key-plus-transposition models, including E-KEYDISC-01's F1/F2 families, then contradict the clue as relayed. Their negatives stay exact, but conditional on A1 (spec erratum E3(iv)).
2. **Co-linearity does not forbid every transposition.** A 2014 commenter noted that transpositions on both sides of the substitution can preserve it. Algebraically, PT -> T1 -> periodic key -> T1^-1 -> CT gives CT[i] = PT[i] + k[sigma(i) mod p]. That is a direct-frame cipher whose keystream is a periodic key read in a transposed order. [HYPOTHESIS] This class is compatible with the co-linear reading and hand-executable. It is exactly testable against the 24 known direct-frame key values: at small p there are many residue collisions, so a hit would be significant. **A prior-art check is needed before any compute** (compare the 624-keystream and tape work).
3. **Plaintext length.** Sanborn's "a 97-character phrase" and the 2025 finder's "exactly the right length" bear on `feedback_pt_length_open_question`. They are testimony, not proof, and the memory is Colin's call.
4. **The Bean 2021 attribution.** Bean's one-to-one "quote" is Bogart's paraphrase. The Bean constraints themselves are algebra over the co-linear pairing and do not depend on the quote's wording.

## Contrarian Views And Risks

- **Relay reliability.** Dinner relays are second-hand, and the questions asked may have been ambiguous: Dunin's notes say Sanborn "was confused when we mentioned masking technique". Scheidt spoke of "a masking technique" (2020, reporter paraphrase) and of "more than one stage" (2015, per Bean 2021).
- **The 2025 image.** It shows where the clue words sit. Its maker has said the method need not be mathematical ("Who says it is even a math solution?", Nov 2025). The image does not show how carved letters become plaintext.
- **Ordering.** Klaus Schmeh (2019) doubted even the letter order ("KCOLCNILREB is also an option"). The 2025 image rules that reading out for the plaintext frame.

## Open Questions

- Did Sanborn ever state co-linearity in a recorded or written form (video of the 2013 dinner was mentioned in a list post)?
- Where did the NYT's "proper order" phrase come from?
- Is the "masking technique" a positional or a letter-level operation?

## Sources

**New York Times**
- NYT 2010 article (archive): https://web.archive.org/web/20230419162546/https://www.nytimes.com/2010/11/21/us/21code.html?hp
- NYT 2010 graphic: https://web.archive.org/web/20120304112140id_/http://www.nytimes.com/interactive/2010/11/20/us/code.html?ref=us
- NYT 2014 article: https://web.archive.org/web/20240224133656/https://www.nytimes.com/2014/11/21/us/another-kryptos-clue-is-offered-in-a-24-year-old-mystery-at-the-cia.html
- NYT 2014 graphic (names MZFPK): https://web.archive.org/web/20240314140257/https://www.nytimes.com/interactive/2014/11/21/science/new-clue-to-kryptos.html
- NYT 2020 article: https://web.archive.org/web/20240504215836/https://www.nytimes.com/interactive/2020/01/29/climate/kryptos-sculpture-final-clue.html
- NYT 2020 data file: https://static01.nyt.com/newsgraphics/2020/01/29/kryptos-last-clue/0f687c489a91d80eeb1ed6841e068292007232d1/Kryptos.csv
- NYT 2025 (archive find): https://web.archive.org/web/20251123091957/https://www.nytimes.com/2025/10/16/science/kryptos-cia-solution-sanborn-auction.html

**NPR transcripts**
- 2005: https://www.npr.org/transcripts/4684720
- 2010: https://www.npr.org/transcripts/131520768
- 2020: https://www.npr.org/transcripts/801323608

**Wired**
- 2010: https://www.wired.com/2010/11/kryptos-clue/ and https://www.wired.com/2010/11/clue-kryptos/
- 2014: https://www.wired.com/2014/11/second-kryptos-clue/
- 2025 (image "Courtesy of the Artist"): https://www.wired.com/story/plaintext-kryptos-code-artificial-intelligence/

**EAST releases (reporter tweets)**
- https://twitter.com/jswatz/status/1297658577914667008
- https://twitter.com/jswatz/status/1297660064535371779

**Sanborn letters and the 2025 sale**
- Sanborn open letter, Aug 2025: https://www.elonka.com/kryptos/OpenLetterAug2025.html
- Sanborn open letter, Nov 2025: https://www.documentcloud.org/documents/26229389-adobe-scan-nov-12-2025/
- RR Auction blog: https://content.rrauction.com/kryptos-k4-discovered-not-solved-heres-what-actually-happened/
- Finder interview: https://zonamotel.substack.com/p/interview-kryptos-k4-uncovered-jarett
- Paradigm: https://paradigm.xyz/2026/06/kryptos

**Community sources**
- Dunin 2019 notes (via Schmeh): https://scienceblogs.de/klausis-krypto-kolumne/2019/03/15/cnn-documentary-about-kryptos-a-making-of-report-with-many-photographs/
- 2013 written question: https://kryptosfan.wordpress.com/2014/01/01/no-transposition-in-k4/
- 2013 dinner relay: https://kryptosfan.wordpress.com/2013/10/28/kryptos-notes-from-the-aca-convention/
- 2011 relay compilation: https://kryptools.com.about.ag/hints.htm
- 2013 email Q&A ("try both"): https://kryptosfan.wordpress.com/2013/05/30/jim-sanborn-answers-kryptos-questions/
- Elonka Dunin: https://elonka.com/kryptos/ and https://elonka.com/kryptos/faq.html

**Academic**
- Bean 2021: https://ecp.ep.liu.se/index.php/histocrypt/article/download/153/109

**Encyclopedic**
- Wikipedia (overstates attribution): https://en.wikipedia.org/wiki/Kryptos

## Rerun Inputs

```
workflow: firecrawl-deep-research
topic: Sanborn/Scheidt public statements on K4 crib positions, length, "?", and community consensus
depth: thorough (3 researchers + 3 adversarial verifiers; about 106 firecrawl credits)
output: markdown
run: wf_c29a33b3-69a (raw output and fetched copies in the session scratchpad, not retained)
```
