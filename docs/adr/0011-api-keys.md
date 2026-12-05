# ADR 0011: API keys

- Status: accepted 2026-12-02 (neozp D13, decided by epistemer; amendment A33)
- Source: Confab's hand-written partner keys (about 190 lines), finding F56

## Context

A partner's program calls the JSON API with a long-lived secret, not a
person's session. auth listed it "Out of v0.3". Confab wrote its own and the
review of that code (F66-F75) found real bugs in it: keys of a suspended owner
kept working, a store outage was answered 401, a key reached a route it
shouldn't, `last_used` was written on every request, the one-time page
could lose the key. Security-sensitive code belongs in the package that owns
authentication.

## Decision

A nested module, `auth/apikey`, in the file auth already uses.

- **The key.** `<prefix>_<id>_<secret>`: a public 8-character id, a 43-character
  base64url secret of 256 random bits, and an app prefix so a leaked key says
  whose it is. Shown once by `Create`.
- **Storage.** Only the SHA-256 of the secret, in a protobuf record in the
  top-level bucket `auth_apikey`, with an index by owner. A fast hash is
  right for a secret nobody can guess; a slow one would only make every API
  request pay for it.
- **Verify** says `ErrInvalid` for every kind of wrong key alike and compares
  in constant time, with the same comparison for an unknown id. A store
  that can't answer is an error that is not `ErrInvalid`, so the app answers
  503: a client that retries is better served than one told its key is bad.
  It writes nothing; `Used` writes the last-use hint at most once a minute.
- **Strength.** `Key.Can(ctx, ac, p)` needs the key's scopes to name `p` and
  its owner to hold `p` now. The least of the two, checked on every request,
  so a key never outlives its owner's rights. `RevokeOwner` ends them all
  when a user goes.
- **No HTTP.** The module knows no header, route or status. The guard that
  admits a key on an API's routes and on no other is handlers' `authguard`
  (a later release): that keeps "a key never reaches a session route" in
  the one place that sees routes.

- **Scoped permissions.** `Key.Can` refuses a permission scoped to a resource
  (it can't judge one); `Key.CanOn` asks that the owner also owns the
  resource, so a key never reaches a talk its owner couldn't.
- **Cross-owner.** `Revoke(id)` is the administrator's; `RevokeOwned(owner,
  id)` ends only the owner's; `List` and `RevokeOwner` refuse an empty owner
  (`ListAll` for an admin page).
- **Last use.** `Used` also keeps an in-memory note of when it last went to
  the database for a key, so a hot key or a caller holding an old `Key` costs
  one write a minute, and a clock stepped back doesn't freeze the hint.

## Rejected

- JWT keys: they can't be revoked without a list, which is a store again.
- A slow hash (argon2): wasted on 256 random bits, and a denial of service
  lever on the API.
- Rate limiting inside the module: it belongs with the guard, which sees the
  client address (Confab's 429 after ten wrong keys is the pattern).

## Consequences

A scope the owner doesn't hold when the key is made is inert, and becomes live
if the owner is later granted it: the key is the least of the two *at each
request*, not at creation. A session's verification level is not asked of a
key (a key is not a session). 
An app deletes its own key code. Expiry and rotation are not in v0.1; a
partner gets a second key and the old one is revoked.
