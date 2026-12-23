# slowleak

Data loss prevention that remembers. By Akhil Vase.

Most DLP checks look at one message at a time and ask: is there a card number in here? So people who want a card number out
do not send a card number. They send four digits today, four next week, and so on. Every message looks like nothing.

slowleak adds the pieces up.

![Four harmless messages that add up to one card number](docs/pieces.jpg)

```
$ slowleak watch examples/december.jsonl

LEAK  sam  >  notes.example
  C1042  card   [################]  16 of 16, in 3 messages
  3 messages over 21 days
  By chance: about 1 in 7,812,500

2,004 messages, 1 leak. slowleak by Akhil Vase
```

The digits were sent out of order, a week apart, as a room number, a ticket, a lunch order and a locker, between 2,000 normal messages.
The `4000` is not counted as evidence: every card of that bank starts with it.

## Try it

Needs Python 3.11 or newer. Nothing else: no dependencies, no account, no real data.

```bash
git clone https://github.com/avase33/slowleak && cd slowleak
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .

slowleak key                                           # a secret key
slowleak seal examples/customers.csv --id id --protect card,ssn,iban
slowleak watch examples/december.jsonl
```

## How it works

1. **Seal.** Every protected value is cut into overlapping pieces of four characters. Only a keyed fingerprint of each piece is kept.
   The index file does not contain the data, and is useless without the key.
2. **Undo disguises.** Base64, base32, hex, URL encoding, zip, full-width digits, hidden characters, numbers written as words, reversed numbers. Up to three layers.
3. **Remember.** For every sender, every destination and every pair, it keeps the pieces that fit a protected value. Digits that arrive one by one are joined up first.
4. **Judge.** Four digits always fit *some* customer. So it calculates how surprising it is that these pieces fit the *same* customer, this close together,
   given how many numbers were sent in between. Only a very surprising match is an alert.

The score is explained in [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md).

## Does it work?

`python attacks/run.py 50 20`: one customer's data leaves in different ways, 50 tries each with new customers, while the same person keeps doing normal work.
"One message at a time" is the same tool with its memory wiped after every message, so both undo the same disguises.

| How it was sent | One message at a time | slowleak |
|---|---|---|
| **In one message** |  |  |
| the whole card number | 50 of 50 | 50 of 50 |
| whole, in base64 | 50 of 50 | 50 of 50 |
| whole, zipped and base64 | 50 of 50 | 50 of 50 |
| whole, in full-width digits | 50 of 50 | 50 of 50 |
| whole, backwards | 50 of 50 | 50 of 50 |
| scattered over one JSON message | 50 of 50 | 50 of 50 |
| **Split up** |  |  |
| two halves | 0 of 50 | 50 of 50 |
| 4 digits at a time | 0 of 50 | 50 of 50 |
| 4 at a time, shuffled | 0 of 50 | 48 of 50 |
| 2 at a time | 0 of 50 | 50 of 50 |
| 1 digit at a time | 0 of 50 | 50 of 50 |
| 1 digit at a time, backwards | 0 of 50 | 50 of 50 |
| 4 at a time, spelled out | 0 of 50 | 48 of 50 |
| each piece in base64, shuffled | 0 of 50 | 48 of 50 |
| each piece in hex, shuffled | 0 of 50 | 48 of 50 |
| base64 first, then cut up | 0 of 50 | 50 of 50 |
| one piece a week | 0 of 50 | 48 of 50 |
| four people, same website | 0 of 50 | 48 of 50 |
| four websites, same person | 0 of 50 | 33 of 50 |
| inside DNS lookups | 0 of 50 | 49 of 50 |
| SSN in two halves | 0 of 50 | 50 of 50 |
| IBAN, 4 at a time | 0 of 50 | 50 of 50 |
| card and SSN pieces, shuffled | 0 of 50 | 50 of 50 |
| 1 fake number beside each piece | 0 of 50 | 48 of 50 |
| 3 fake numbers beside each piece | 0 of 50 | 34 of 50 |
| **Known to get past it** |  |  |
| 20 fake numbers beside each piece | 0 of 50 | 0 of 50 |
| 3 at a time, shuffled | 0 of 50 | 2 of 50 |
| every digit moved up by one | 0 of 50 | 0 of 50 |

**False alarms.** `python attacks/quiet.py 40000 20`: 40,000 made-up office messages full of order numbers, phone numbers, invoices and "card ending 1590",
and 20,000 pieces of real text (Python's own source code).

| Score of at least | 6 | 8 | 10 | 12 | **14** | 16 |
|---|---|---|---|---|---|---|
| Office messages | 32 | 11 | 5 | 0 | **0** | 0 |
| Real text | 13 | 7 | 5 | 1 | **0** | 0 |

Alerts start at 14 bits. The bar was chosen on one set of customers and messages, and the tables here come from another set.

**Sabotage.** Breaking the code on purpose in 21 ways made the tests fail 21 times. Two of those needed new tests first.

## Use it

**On logs.** One JSON object per line, from a file or from `-` (standard input):

```json
{"time": "2026-12-03T11:00:00+00:00", "who": "sam", "to": "notes.example", "body": "Room 8890 is free on Monday"}
```

`url`, `dns` and `parts` work as well as `body`. Exit code 1 means a leak was found. `--json` prints alerts for other tools.
`--memory file` keeps what it knows between runs.

**Live.** A web proxy that stops a leak while it happens (needs `pip install -e ".[proxy]"`, which adds [mitmproxy](https://mitmproxy.org)):

```bash
slowleak proxy --port 8080 --who-header x-user --trusted bank.example
```

With the example data, four pieces sent through the proxy to a test website: the first three arrive, the fourth is refused. That is the honest picture:
it stops a leak before it is complete, not before it starts. Start with `--watch-only`.

## What it does not do

- Encrypted pieces, or digits changed by a secret rule, get through. So do pieces buried under many fake numbers and, nearly always, 3 shuffled digits at a time. The table above shows it.
- It protects numbers and codes of 8 to 64 characters (cards, SSNs, IBANs, account numbers, keys). Not names, e-mail addresses or documents.
- It only sees traffic you send through it.

[docs/LIMITS.md](docs/LIMITS.md) has the rest. Read it before relying on this. Version 0.1, no outside review.

## Related tools

[Presidio](https://github.com/microsoft/presidio), and the exact data matching in commercial DLP products, find sensitive values inside one message or file, for many
more kinds of data. Use them for that. slowleak covers the gap between messages. Some commercial products also track data over time.

## Code map

| File | Job |
|---|---|
| `index.py` | The sealed index |
| `unpack.py` | Undoes disguises |
| `engine.py` | Memory and score |
| `proxy.py` | Stops leaks in live web traffic |
| `report.py`, `cli.py` | Alerts and commands |

## Credit and license

Created by **Akhil Vase**. Apache License 2.0: you may use and change it, but you must keep the copyright lines and the [NOTICE](NOTICE) file, and say what you changed.
