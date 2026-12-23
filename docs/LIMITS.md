# Limits

By Akhil Vase. Version 0.1, no outside review.

## What gets past it

- **Encryption**, or any secret rule for changing digits. Nothing that reads content can see through that.
- **Three shuffled digits at a time.** Pieces shorter than four are only caught when they arrive in order, forwards or backwards, from the same place in the message.
- **Noise.** Each fake number of the same length beside a real piece lowers the score. With 20 fakes per piece nothing is left.
- **Four websites and four people at once.** Each memory then holds too little.
- Pictures, voice, handwriting, and encodings that are not on the list.
- Traffic that does not pass through it.

## What it protects

Values of 8 to 64 letters and digits, at least half of them digits. Names, e-mail addresses and documents are not covered.

## What it stores

- The **index** holds keyed fingerprints and the record labels (such as customer numbers) as they are.
- The **key** and the index together are as sensitive as the data.
- The **memory file** holds who sent how much to whom and which pieces matched, not the numbers. Streams of single digits are not saved, because they would be readable.
  So a restart in the middle of a one-digit-at-a-time leak loses its beginning.
- While it runs, the last few characters of small messages are in memory.

## The proxy

- It stops a leak before it is complete, not before it starts. Some digits will be out.
- To read HTTPS it has to be trusted by the computers behind it, like any inspecting proxy. That is a serious step. Ask your legal and security teams first.
- `--who-header` believes whatever the header says. Only use it behind something that sets the header itself.
- After an alert it blocks that sender and destination until it is restarted.

## Size and speed

Measured on one core: about 200 messages a second with 2,000 customers and several numbers in every message. More customers means more work per number,
and lower scores, because more people could have matched by chance. It has not been tested above 2,000 customers.

## Reading an alert

It is a strong hint, not proof of intent. A person can send the same customer's details in several messages for a good reason. Talk to them first.

## Patents

Other people hold patents on detecting leaks by putting data segments back together. This project does not rebuild the data, but that is a description, not legal advice.
If you want to build a product on it, ask a lawyer.
