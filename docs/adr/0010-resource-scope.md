# ADR 0010: permissions scoped to a resource

- Status: accepted 2026-12-02 (neozp D13, decided by epistemer; amendment A31)
- Source: Confab's speaker portal, finding F47

## Context

auth's permissions are on kinds of things: a group is granted `talks.edit`
and its members may edit talks. A speaker portal needs "edit talk 3 and not
talk 4". Confab's only guard was its own `Store.SpeakerTalk`, which every
route that takes a talk had to remember: forget one and a speaker reads
everyone's talks.

## Decision

auth keeps no ownership data. The app says who owns a thing, in one func given
to `access.New` (`WithOwner`), and a permission declared as scoped
(`ScopedPermission(key, text, kind)`) is checked against it by `CanOn` and
`CheckOn`: the user holds the permission **and** the func names the user.

- Declaration carries the kind, so a route that forgot the resource can't ask
  for the wrong sort of thing: `CanOn` with another kind panics when the
  route is built, as does a scoped permission without an `Owner` func.
- `Can` and `Check` are unchanged: they ask "may this user open the talks
  page at all". The two checks answer different questions and both are
  needed on a portal.
- A scoped check is exact. `root` holds the permission and owns nothing, so
  it is refused: an organiser edits through the admin routes, which use an
  unscoped permission, and nothing lets an unscoped grant stand in for
  ownership.
- An `Owner` error is returned as it is. Reading it as "not the owner"
  would turn a database outage into a refusal that hides it, and a refusal
  that is retried forever.
- `Require(ac.CanOn(...))` at route level can't know the id, which is in the
  request. A handler asks with `a.Check(ctx, ac.CanOn(p, res))`. A helper
  that reads the id from the path is handlers' to design.

## Rejected

- Storing ownership in auth's bbolt: a second copy of what the app's
  database already knows, to keep in step, and an ownership model auth
  can't predict (one owner? a team? a delegate?).
- A function-valued permission (`CanIf(p, func)`): it hides the check in a
  closure and can't be listed or tested like a declaration.

## Consequences

Confab's portal asks `ac.CanOn(portal.talks, Resource{"talk", id})` in each
handler instead of a store method it must remember. Resources' owners are the
app's data: moving a talk to another speaker takes effect on the next request.
