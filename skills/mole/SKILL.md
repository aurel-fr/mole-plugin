---
name: mole
description: Fetch MoLE-protected URLs with the mole_fetch tool. Use it for URLs the person says are MoLE-protected and for any URL that answers 401 with "WWW-Authenticate: Mole".
---

# Fetching MoLE-protected URLs

Use `mole_fetch` instead of other fetch tools for URLs the person says are MoLE-protected and for any URL that answered 401 with `WWW-Authenticate: Mole`. Other tools only see the 401.

## Signing in

When `mole_fetch` or `mole_get_endorsements` returns a World ID link instead of a result:

1. Ask the person to open the link and approve.
2. If the page they land on doesn't load, ask them to paste its address and pass it to `mole_finish_sign_in`.
3. Call the tool again.

## Getting endorsements ahead of time

Before a run of MoLE fetches, call `mole_get_endorsements` with the number you expect to need. Endorsements expire at the end of the month.

## Results

`mole_fetch` returns the status, headers, a `MoLE:` line about the credential and up to 100 KB of the body. It doesn't follow redirects.

## Errors

- A spent endorsement budget: tell the person the retry time and don't retry sooner.
- A missing `MOLE_MODERATOR_CONFIGURATION_URL`, or a Moderator that doesn't accept the World IdP anchor: tell the person; retrying won't help.

Retry other failures at most once.
