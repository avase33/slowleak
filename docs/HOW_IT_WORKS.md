# How it works

By Akhil Vase

## The problem with four digits

Take 2,000 customers with a card number each. A random four-digit number fits somewhere in about two of those card numbers. An office sends
thousands of numbers a day. So "this piece fits a customer" means nothing, and a tool that reports it would never stop talking.

What does mean something: several pieces fit the **same** customer, and together they cover most of the number.

## The score

The score answers one question: how many tries would ordinary traffic need to do this by chance? It is counted in bits. 10 bits is about 1 in 1,000,
14 bits about 1 in 16,000, 20 bits about 1 in a million.

For a set of pieces:

| Step | Effect on the score |
|---|---|
| Every matching digit | + 3.3 bits (1 in 10) |
| Numbers sent between the first and the last piece | each piece had that many chances to turn up, so minus log2 of that, per piece |
| Number of customers | any of them would have done, so minus log2 |
| When it happened | any other stretch of traffic would have done, so minus log2 of how many there were |
| Where the pieces sit in the number, and how they were found | minus log2 of the number of possibilities |
| Pieces everybody sends, such as `2026` | capped by how many other senders have sent them |

Example: 2,000 customers, a 16-digit card, three pieces of four digits, with four numbers sent in that time.
That is 39.9 bits for the digits, minus 6 for the chances, minus 11 for the customers, minus 2 for the ways to look, plus or minus a little: about 20 bits.
With 60 numbers in between it would be about 9 bits, and no alert.

Two rules on top:

- At least three quarters of the secret part of a value has to be out. Digits that most values share do not count as secret.
- If several customers each score well, the scores add up, but only the part above 8 bits. Busy traffic always holds some weak matches.

## Does the score mean what it says?

If it does, the number of false alarms should drop by about half with every extra bit. `attacks/quiet.py` checks that. See the README for the numbers.

## Three ways of looking

A piece can turn up in different ways, and each has its own count of chances:

- **Alone**: the whole number is a piece, like `0052` in "locker 0052". Few numbers in normal traffic have exactly that length, so this is strong.
- **Inside** a longer number, forwards or backwards. Every long number contains many four-digit stretches, so this is weaker.
- **Across a seam**: digits from the end of one message and the start of the next one from the same place. This is how one digit at a time is caught.

## Three memories

Pieces are added up for every sender (one person, many websites), every destination (many people, one website), and every pair.
A pair sees the least noise, so it is usually the first to notice.

A short piece loses value with every number that is sent after it. When it is worth less than three bits it is dropped, so the memory stays small.

## The index

For each value, the index stores fingerprints of its pieces, whose value it was, and where in the value the piece sat. A fingerprint is
BLAKE2b with a secret key. The whole file is sealed with HMAC-SHA256, so changes are noticed.

There are only 10,000 possible four-digit pieces. Anyone who has **both** the index and the key can rebuild the data, so treat the two together as if they were the data.
