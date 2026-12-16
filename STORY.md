# Build Five: Integrations Push

Build Four's case file closed with Marisol Fenn asking how many more
times "pivot" was going to get used as a word for "paint." Nobody
answered her. Build Five answered for them: not a pivot at all this
time, officially -- a "push." Palimpsest Retail is opening itself to
third-party supplier integrations, and someone on staff is very proud
of the word "push," because it appears in four different internal
slide decks Marisol was cc'd on by accident.

The actual engagement letter is about exactly three things again,
same as last time, same shape, new nouns: whether a "verify this
supplier webhook" feature can be pointed somewhere it has no business
reaching, whether the new bulk supplier-catalog importer trusts the
XML it's handed any further than it should, and whether a "ping this
supplier endpoint" diagnostic tool is actually just running whatever
string you hand it.

All three, as it turns out, and worse than she expected on two of
them. The webhook verifier fetches any URL at all, server-side, no
allowlist, no check on scheme or host -- and it happens to sit in the
same container as a small internal "integrations control-plane" that
was bound to loopback specifically so nothing outside could ever
touch it. Nothing outside can. The webhook verifier isn't outside. It
asks nicely, on the box's own behalf, and the control-plane answers.
The bulk catalog importer parses attacker-supplied XML with a parser
that has external entity resolution switched fully on, and an
`<!ENTITY ... SYSTEM "file://...">` smuggled into a `<name>` tag reads
back whatever local file you pointed it at, verbatim, in the sync
response. And the ping tool builds a shell command out of string
concatenation and a user-supplied hostname, semicolons included free
of charge.

That was the brief. It is not, Marisol finds within the hour, the
whole story -- it never is. The same internal account, still
numbered 2, still answering anyone who asks, now also handing out the
internal control-plane's own address and auth token right alongside
the SSH password, which means the IDOR that's been unfixed since
Build One is now doing double duty as the SSRF's reconnaissance step.
The same injectable search box, now searching integration exports
instead of seller exports, still feeding the same path traversal --
except this time what it leaks the path *to* is a file that only
exists because the image uploader, also still unfixed, accepted a
disguised `.html` file as a product photo months ago and nobody
noticed it sitting there. The same review field, still rendering back
exactly what's typed into it, gated behind an admin "verify seller"
action that still never checks who's asking or whether the browser
loading it is sitting at a desk inside the building -- except now
getting a seller into a state where verifying them even matters
requires first abusing an "integration credits" ledger that trusts a
shopper's own arithmetic the same way checkout always has. Four bugs
deep just to light up one `<div>`, and every one of them older than
the feature it's hiding inside.

Marisol's new case file doesn't open with a question this time. It
opens with a running tally, because somewhere around the fourth
relaunch she stopped expecting anyone to be surprised by it: the
count of infrastructure decisions this company has made that it has
never once had to actually defend, because nobody has ever made it
finish auditing the last one before shipping the next.
