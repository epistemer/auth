-- auth/accesspg (A39): auth/access's groups, grants and memberships in the
-- app's PostgreSQL. Apply it with the app's own migrations (neozp D17).
create table auth_access_groups (
    id      text primary key,
    name    text not null,
    created timestamptz not null default now()
);

create table auth_access_grants (
    group_id text not null references auth_access_groups (id) on delete cascade,
    perm     text not null,
    primary key (group_id, perm)
);

create table auth_access_members (
    group_id text not null references auth_access_groups (id) on delete cascade,
    user_id  text not null check (user_id <> ''),
    primary key (group_id, user_id)
);

create index auth_access_members_user on auth_access_members (user_id, group_id);

insert into auth_access_groups (id, name) values ('root', 'Root') on conflict do nothing;
