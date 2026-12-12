# Runbook: software signatures

Stage 7 plan, "Software signatures"; S-1, X-05. A supplier declares where
it publishes software (`/portal/software`): OpenPGP repositories and keys,
X.509 signing certificates, Sigstore bundles, container images (cosign
tags and Notary Project signatures) and Go checksum keys. Every buyer that
monitors the supplier sees these. A buyer with the flag `software` may
declare one privately for a supplier on its list. The probe hosts read
each channel weekly (probe `SW`), on a hashed day from a rotating region:
HTTPS only, at most three redirects, files up to 4 MB.

Under method 1.3 a channel counts in dimension 2 only when its weakest key
is disallowed (DSA, RSA below 2,048 bits, SHA-1: a penalty) or
post-quantum (a credit). Keys in between are reported and left out. A
channel not read in 21 days drops out.

## "Unread"

A channel that could not be read is shown as unread, with the reason:
refused, not found, too large, not a format we read. It is never shown as
unsigned, and it adds nothing to a rating. Common causes:

- the URL needs a login, or is behind a bot check: ask the supplier for a
  public URL;
- a registry that refuses anonymous tokens: the image is private, and we
  read only public ones;
- a redirect to plain HTTP: refused by design.

## A supplier disputes a weak key

The channel's page shows each key and its algorithm. If the supplier has
rotated, the next weekly read picks it up. They may also remove the old
channel and declare the new one. A wrongly parsed signature is a bug: keep
the file (from the probe's result record) and add it to the `swsig` tests.
