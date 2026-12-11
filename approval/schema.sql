-- auth/approval's table (interface §4.15, §5.17). Copy it into one of the
-- app's migrations: the migrations stay the app's (neozp D17).

create table approval_proposals (
    id           bigint generated always as identity primary key,
    action       text not null check (action <> '' and octet_length(action) <= 200),
    subject_type text not null check (subject_type <> '' and octet_length(subject_type) <= 200),
    subject_id   text not null check (octet_length(subject_id) <= 200),
    data         bytea,
    by_kind      text not null check (by_kind <> '' and octet_length(by_kind) <= 200),
    by_id        text not null check (octet_length(by_id) <= 200),
    at           timestamptz not null,
    closed_at    timestamptz,
    approved     boolean,
    closed_kind  text,
    closed_id    text,
    reason       text not null default '',
    -- A proposal is open, or closed with all of its decision.
    check ((closed_at is null) = (approved is null)
       and (closed_at is null) = (closed_kind is null)
       and (closed_at is null) = (closed_id is null)),
    -- Whoever approves is never whoever proposed.
    check (approved is not true or (closed_kind, closed_id) is distinct from (by_kind, by_id))
);

create index approval_proposals_waiting on approval_proposals (subject_type, subject_id) where closed_at is null;
create index approval_proposals_open on approval_proposals (at, id) where closed_at is null;

-- What was proposed never changes, and a decision is final: an update may
-- only close an open proposal. A delete is the app's (to keep the table
-- short); the audit trail is where history is kept.
create function approval_proposals_final() returns trigger language plpgsql as $$
begin
    if old.closed_at is not null then
        raise exception 'approval: proposal % is closed and never changes', old.id;
    end if;
    if (new.id, new.action, new.subject_type, new.subject_id, new.data, new.by_kind, new.by_id, new.at)
        is distinct from (old.id, old.action, old.subject_type, old.subject_id, old.data, old.by_kind, old.by_id, old.at) then
        raise exception 'approval: what proposal % proposes never changes', old.id;
    end if;
    return new;
end
$$;

create trigger approval_proposals_final before update on approval_proposals
    for each row execute function approval_proposals_final();
