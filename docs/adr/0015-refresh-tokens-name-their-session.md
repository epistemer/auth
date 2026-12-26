# ADR 0015: Refresh tokens name their session

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-26 |
| Roadmap item | A58 |
| Deciders | Claude, as owner |

## Context

`Refresh` replaces the token it gets, and a replaced one that comes back ends
the session, however late (§5.6.8). A session should keep the same few records
whatever its age, and a replaced token should go on ending it.

## Options

1. **Keep the last few replaced tokens.** Simple, but an older one would then be
   an unknown token: it would be refused and the session would go on. The rule
   says it ends.
2. **A MAC in each token**, over the session's ID and the random part, under a
   key derived from the master secret. A token that verifies and isn't the
   current one was replaced. It is known only while the secret it was made under
   is the current or the previous one, so two changes of the secret would again
   leave an older token unknown.
3. **A part that all of a session's tokens share** (the family). The token
   carries it and the session keeps its SHA-256. Whoever presents a family that
   the session knows held a token of that session. A change of the secret adds a
   family and forgets none.

## Decision

Option 3. A refresh token is

    <session ID> . <family> . <256 random bits>

where the family is `HMAC(refresh key, session ID)`, base64url as the rest. The
`refresh` key is a purpose of its own (ADR 0005). The store finds a current token
by the SHA-256 of all of it, as before.

- **What is kept:** the record of the current token, and that of the one before,
  whose sealed successor answers a client that lost the answer (`refresh.grace`).
  When the current one is replaced, the one before it goes.
- **A token with no record** ends its session if the session is live and knows its
  family. Anything else is `ErrNoSession` and changes nothing. A session's ID
  isn't secret, so the ID alone ends nothing.
- **Why the family is an HMAC and not random:** a step-up makes a new token without
  having an old one at hand, and the store mustn't hold the family itself. The
  store alone can't make one, and neither can somebody who has another session's
  token.
- **Tokens from before** name no session. Their records stay until their session
  ends, and the first refresh gives the client a token of the new form.
- **`Sweep`** looks for what is over in read transactions, which hold up nobody, and
  removes it 500 records to a write transaction. It judges each record again as it
  removes it, since it may have been used in between. Stopped half way, it leaves
  the rest to the next.

Measured with 500,000 counters that stay and 50,000 flows that go: the sweep takes
0.44 s, and another write waits for 24 ms at most.

## Consequences

- A session has at most two refresh records, and one family for each secret under
  which it was refreshed: 32 bytes for each change of the secret in its life.
- A refresh token is 110 characters, where it was 43. It stays opaque: an app that
  keeps it in a column or checks its length needs room for it.
- A purpose that isn't derived now panics where it is used, so a new one can't be
  forgotten and leave a MAC under an empty key.
- An older binary refreshes a current token of the new form and answers
  `ErrNoSession` to a replaced one with no record.
