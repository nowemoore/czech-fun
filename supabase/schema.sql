-- Word Spies: shared games with teams, spymasters and turns.
-- Run in the Supabase SQL editor. Safe to re-run: it never deletes ws_* data.
-- Requires: Authentication -> Sign In / Providers -> "Allow anonymous sign-ins" ON.
--
-- Rules enforced here (the browser can't bypass them):
-- * Players join a game by code; each is put on the smaller active team and stays there.
-- * Per team, the first player to call ws_become_spymaster gets the role until the round resets.
-- * Only spymasters can read the key (ws_key); everyone else sees only revealed cards.
-- * Only the guessing team's non-spymasters can reveal cards or end the turn, and only once
--   both teams have a spymaster. A miss passes the turn; a team that has finished is skipped.
-- * The assassin ends the round. So does both teams finishing. Then anyone can start the next
--   round (same or shuffled teams).
-- * A mid-round reset needs every other active player (seen in the last 60 s) to agree;
--   any "disagree" cancels it.

-- ---------------------------------------------------------------- v1 cleanup (test data only)
drop function if exists public.spy_toggle(text, int);
drop table if exists public.spy_games;

-- ---------------------------------------------------------------- tables
create table if not exists public.ws_games (
  code          text primary key check (code ~ '^[A-Z0-9]{1,6}$'),
  word_count    int  not null check (word_count between 25 and 5000),
  round         int  not null default 0,
  words         smallint[] not null default '{}',          -- 25 indexes into the client's WORDS list
  first         text not null default 'r' check (first in ('r', 'b')),   -- team with 9 cards
  turn          text not null default 'r' check (turn in ('r', 'b')),
  revealed      smallint[] not null default '{}',          -- cards tapped, in order
  shown         text not null default repeat('.', 25),     -- public colours: '.' hidden, r/b/n/a
  status        text not null default 'play' check (status in ('play', 'over')),
  assassin_by   text check (assassin_by in ('r', 'b')),
  red_spy       uuid,
  blue_spy      uuid,
  reset_by      uuid,                                      -- pending reset vote, if any
  reset_shuffle boolean not null default false,
  reset_votes   uuid[]  not null default '{}',
  updated_at    timestamptz not null default now()
);

create table if not exists public.ws_players (
  code      text not null references public.ws_games (code) on delete cascade,
  user_id   uuid not null references auth.users (id) on delete cascade,
  name      text not null check (char_length(name) between 1 and 20),
  team      text not null check (team in ('r', 'b')),
  joined_at timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  primary key (code, user_id)
);

create table if not exists public.ws_keys (
  code text primary key references public.ws_games (code) on delete cascade,
  key  text not null check (key ~ '^[rbna]{25}$')
);

-- Which WORDS indexes are verbs, as sent by the newest client; lets each board be ~half verbs.
alter table public.ws_games add column if not exists verbs smallint[] not null default '{}';

alter table public.ws_games   enable row level security;
alter table public.ws_players enable row level security;
alter table public.ws_keys    enable row level security;

-- Signed-in (incl. anonymous) players may read games and players. Nobody may write directly,
-- and nobody may read ws_keys directly: everything goes through the functions below.
revoke all on public.ws_games, public.ws_players, public.ws_keys from anon, authenticated;
grant select on public.ws_games, public.ws_players to authenticated;

drop policy if exists "players read games" on public.ws_games;
create policy "players read games" on public.ws_games for select to authenticated using (true);
drop policy if exists "players read players" on public.ws_players;
create policy "players read players" on public.ws_players for select to authenticated using (true);

-- ---------------------------------------------------------------- internal helpers (not exposed)
create schema if not exists ws_private;
revoke all on schema ws_private from public, anon, authenticated;

create or replace function ws_private.other(t text) returns text
language sql immutable set search_path = '' as $$
  select case t when 'r' then 'b' else 'r' end
$$;

-- Cards of a team still hidden, given the key and the public colours.
create or replace function ws_private.cards_left(p_key text, p_shown text, p_team text) returns int
language sql immutable set search_path = '' as $$
  select (length(p_key) - length(replace(p_key, p_team, '')))
       - (length(p_shown) - length(replace(p_shown, p_team, '')))
$$;

-- The caller's player row in this game, or an error.
create or replace function ws_private.me(p_code text) returns public.ws_players
language plpgsql stable set search_path = '' as $$
declare
  r public.ws_players;
begin
  if auth.uid() is null then raise exception 'Not signed in'; end if;
  select * into r from public.ws_players where code = p_code and user_id = auth.uid();
  if not found then raise exception 'You are not in this game'; end if;
  return r;
end $$;

-- New board and key; clears spymasters, turn state and any reset vote.
create or replace function ws_private.new_round(p_code text, p_shuffle boolean) returns void
language plpgsql set search_path = '' as $$
declare
  n int; f text; w smallint[]; k text; flip int := floor(random() * 2)::int;
  v smallint[]; hv int;
begin
  select word_count, verbs into n, v from public.ws_games where code = p_code;
  v := array(select distinct x from unnest(v) as x where x between 0 and n - 1);
  f := case when random() < 0.5 then 'r' else 'b' end;
  if cardinality(v) >= 13 and n - cardinality(v) >= 13 then   -- about half verbs, half nouns
    hv := 12 + floor(random() * 2)::int;                       -- 12 or 13 verbs
    select array_agg(i order by random()) into w from (
      (select i from unnest(v) as i order by random() limit hv)
      union all
      (select i::smallint from generate_series(0, n - 1) as i
        where not (i::smallint = any (v)) order by random() limit 25 - hv)
    ) s;
  else                                                         -- not enough of one kind: any 25
    select array_agg(i::smallint) into w
      from (select i from generate_series(0, n - 1) as i order by random() limit 25) s;
  end if;
  select string_agg(x, '' order by random()) into k
    from unnest(array_fill(f, array[9]) || array_fill(ws_private.other(f), array[8])
                || array_fill('n'::text, array[7]) || array['a'::text]) as x;

  update public.ws_games set
    round = round + 1, words = w, first = f, turn = f, revealed = '{}', shown = repeat('.', 25),
    status = 'play', assassin_by = null, red_spy = null, blue_spy = null,
    reset_by = null, reset_shuffle = false, reset_votes = '{}', updated_at = now()
  where code = p_code;

  insert into public.ws_keys (code, key) values (p_code, k)
  on conflict (code) do update set key = excluded.key;

  if p_shuffle then   -- alternate teams over a random order, active players first, so both stay balanced
    update public.ws_players p
       set team = case when (s.rn + flip) % 2 = 0 then 'r' else 'b' end
      from (select user_id,
                   row_number() over (order by (last_seen > now() - interval '60 seconds') desc, random()) as rn
              from public.ws_players where code = p_code) s
     where p.code = p_code and p.user_id = s.user_id;
  end if;
end $$;

-- Complete a pending reset once every active player has agreed.
create or replace function ws_private.check_reset(p_code text) returns void
language plpgsql set search_path = '' as $$
declare
  g public.ws_games;
begin
  select * into g from public.ws_games where code = p_code for update;
  if g.reset_by is null then return; end if;
  if not exists (select 1 from public.ws_players p
                  where p.code = p_code
                    and p.last_seen > now() - interval '60 seconds'
                    and not (p.user_id = any (g.reset_votes))) then
    perform ws_private.new_round(p_code, g.reset_shuffle);
  end if;
end $$;

revoke all on all functions in schema ws_private from public, anon, authenticated;

-- ---------------------------------------------------------------- player actions
-- Join (creating the game if needed) or rename yourself. New players go on the smaller active team.
-- p_verbs: WORDS indexes that are verbs. The newest client (largest word list) wins, and an
-- existing game grows to the larger list, so words added to the doc reach old games next round.
drop function if exists public.ws_join(text, text, int);
create or replace function public.ws_join(p_code text, p_name text, p_word_count int, p_verbs smallint[] default null)
returns void
language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid(); nm text := btrim(p_name); created text; nr int; nb int; t text;
begin
  if uid is null then raise exception 'Not signed in'; end if;
  if p_code is null or p_code !~ '^[A-Z0-9]{1,6}$' then raise exception 'Invalid game code'; end if;
  if nm is null or char_length(nm) not between 1 and 20 then raise exception 'Name must be 1-20 characters'; end if;
  if p_word_count is null or p_word_count not between 25 and 5000 then raise exception 'Invalid word count'; end if;

  if cardinality(p_verbs) > 5000 then raise exception 'Invalid verb list'; end if;

  insert into public.ws_games (code, word_count, verbs) values (p_code, p_word_count, coalesce(p_verbs, '{}'))
  on conflict (code) do nothing returning code into created;
  if created is null then
    update public.ws_games set
      verbs = case when p_verbs is not null and p_word_count >= word_count then p_verbs else verbs end,
      word_count = greatest(word_count, p_word_count)
    where code = p_code;
  end if;
  if created is not null then perform ws_private.new_round(p_code, false); end if;

  perform 1 from public.ws_games where code = p_code for update;   -- serialise joins so teams stay balanced
  if exists (select 1 from public.ws_players where code = p_code and user_id = uid) then
    update public.ws_players set name = nm, last_seen = now() where code = p_code and user_id = uid;
  else
    select count(*) filter (where team = 'r'), count(*) filter (where team = 'b') into nr, nb
      from public.ws_players where code = p_code and last_seen > now() - interval '60 seconds';
    t := case when nr < nb then 'r' when nb < nr then 'b' when random() < 0.5 then 'r' else 'b' end;
    insert into public.ws_players (code, user_id, name, team) values (p_code, uid, nm, t);
  end if;
  update public.ws_games set updated_at = now() where code = p_code;   -- tells everyone to refetch players
end $$;

-- Mark yourself active, settle any reset vote that is now complete, and return who is active.
create or replace function public.ws_heartbeat(p_code text) returns uuid[]
language plpgsql security definer set search_path = '' as $$
declare
  active uuid[];
begin
  perform ws_private.me(p_code);
  update public.ws_players set last_seen = now() where code = p_code and user_id = auth.uid();
  perform ws_private.check_reset(p_code);
  select coalesce(array_agg(user_id), '{}') into active
    from public.ws_players where code = p_code and last_seen > now() - interval '60 seconds';
  return active;
end $$;

create or replace function public.ws_become_spymaster(p_code text) returns void
language plpgsql security definer set search_path = '' as $$
declare
  me public.ws_players := ws_private.me(p_code); g public.ws_games;
begin
  select * into g from public.ws_games where code = p_code for update;
  if g.status <> 'play' then raise exception 'The round is over'; end if;
  if me.team = 'r' then
    if g.red_spy is not null then raise exception 'Red already has a spymaster'; end if;
    update public.ws_games set red_spy = me.user_id, updated_at = now() where code = p_code;
  else
    if g.blue_spy is not null then raise exception 'Blue already has a spymaster'; end if;
    update public.ws_games set blue_spy = me.user_id, updated_at = now() where code = p_code;
  end if;
end $$;

-- The key, for this round's spymasters only (everyone sees it in `shown` once the round is over).
create or replace function public.ws_key(p_code text) returns json
language plpgsql security definer set search_path = '' as $$
declare
  me public.ws_players := ws_private.me(p_code); g public.ws_games; k text;
begin
  select * into g from public.ws_games where code = p_code for share;
  if me.user_id is distinct from g.red_spy and me.user_id is distinct from g.blue_spy then
    raise exception 'Only spymasters can see the key';
  end if;
  select key into k from public.ws_keys where code = p_code;
  return json_build_object('round', g.round, 'key', k);
end $$;

create or replace function public.ws_reveal(p_code text, p_idx int) returns void
language plpgsql security definer set search_path = '' as $$
declare
  me public.ws_players := ws_private.me(p_code); g public.ws_games; k text; c text; t text; o text;
begin
  select * into g from public.ws_games where code = p_code for update;
  if g.status <> 'play' then raise exception 'The round is over'; end if;
  if g.red_spy is null or g.blue_spy is null then raise exception 'Both teams need a spymaster first'; end if;
  if me.user_id in (g.red_spy, g.blue_spy) then raise exception 'Spymasters can''t guess'; end if;
  if me.team <> g.turn then raise exception 'It''s not your team''s turn'; end if;
  if p_idx is null or p_idx < 0 or p_idx > 24 or p_idx = any (g.revealed) then raise exception 'Invalid card'; end if;

  select key into k from public.ws_keys where code = p_code;
  c := substr(k, p_idx + 1, 1);
  t := g.turn;
  o := ws_private.other(t);
  g.revealed := g.revealed || p_idx::smallint;
  g.shown := overlay(g.shown placing c from p_idx + 1 for 1);

  if c = 'a' then                                    -- assassin: the guessing team found it
    g.status := 'over'; g.assassin_by := t; g.shown := k;
  elsif ws_private.cards_left(k, g.shown, 'r') = 0 and ws_private.cards_left(k, g.shown, 'b') = 0 then
    g.status := 'over'; g.shown := k;                -- both teams finished
  elsif (c <> t or ws_private.cards_left(k, g.shown, t) = 0)
        and ws_private.cards_left(k, g.shown, o) > 0 then
    g.turn := o;                                     -- a miss, or this team just finished
  end if;

  update public.ws_games set
    revealed = g.revealed, shown = g.shown, status = g.status, assassin_by = g.assassin_by, turn = g.turn,
    reset_by    = case when g.status = 'over' then null else reset_by end,
    reset_votes = case when g.status = 'over' then '{}' else reset_votes end,
    updated_at = now()
  where code = p_code;
end $$;

create or replace function public.ws_end_turn(p_code text) returns void
language plpgsql security definer set search_path = '' as $$
declare
  me public.ws_players := ws_private.me(p_code); g public.ws_games; k text;
begin
  select * into g from public.ws_games where code = p_code for update;
  if g.status <> 'play' then raise exception 'The round is over'; end if;
  if me.user_id is not distinct from g.red_spy or me.user_id is not distinct from g.blue_spy then
    raise exception 'Only guessers can end the turn';
  end if;
  if me.team <> g.turn then raise exception 'It''s not your team''s turn'; end if;
  select key into k from public.ws_keys where code = p_code;
  if ws_private.cards_left(k, g.shown, ws_private.other(g.turn)) = 0 then
    raise exception 'The other team has finished, so you keep going';
  end if;
  update public.ws_games set turn = ws_private.other(turn), updated_at = now() where code = p_code;
end $$;

-- After the round is over (assassin, or both teams finished): anyone may start the next one.
create or replace function public.ws_next_round(p_code text, p_shuffle boolean) returns void
language plpgsql security definer set search_path = '' as $$
declare
  g public.ws_games;
begin
  perform ws_private.me(p_code);
  select * into g from public.ws_games where code = p_code for update;
  if g.status <> 'over' then raise exception 'A new round has already started'; end if;
  perform ws_private.new_round(p_code, coalesce(p_shuffle, false));
end $$;

create or replace function public.ws_propose_reset(p_code text, p_shuffle boolean) returns void
language plpgsql security definer set search_path = '' as $$
declare
  me public.ws_players := ws_private.me(p_code); g public.ws_games;
begin
  select * into g from public.ws_games where code = p_code for update;
  if g.status <> 'play' then raise exception 'The round is already over'; end if;
  if g.reset_by is not null then raise exception 'A reset vote is already in progress'; end if;
  update public.ws_games
     set reset_by = me.user_id, reset_shuffle = coalesce(p_shuffle, false),
         reset_votes = array[me.user_id], updated_at = now()
   where code = p_code;
  perform ws_private.check_reset(p_code);   -- resets at once if nobody else is active
end $$;

create or replace function public.ws_vote_reset(p_code text, p_agree boolean) returns void
language plpgsql security definer set search_path = '' as $$
declare
  me public.ws_players := ws_private.me(p_code); g public.ws_games;
begin
  select * into g from public.ws_games where code = p_code for update;
  if g.reset_by is null then return; end if;
  if p_agree then
    if not (me.user_id = any (g.reset_votes)) then
      update public.ws_games set reset_votes = array_append(reset_votes, me.user_id), updated_at = now()
       where code = p_code;
    end if;
    perform ws_private.check_reset(p_code);
  else                                        -- any disagreement (or the proposer withdrawing) cancels
    update public.ws_games set reset_by = null, reset_shuffle = false, reset_votes = '{}', updated_at = now()
     where code = p_code;
  end if;
end $$;

revoke all on function
  public.ws_join(text, text, int, smallint[]), public.ws_heartbeat(text), public.ws_become_spymaster(text),
  public.ws_key(text), public.ws_reveal(text, int), public.ws_end_turn(text),
  public.ws_next_round(text, boolean), public.ws_propose_reset(text, boolean), public.ws_vote_reset(text, boolean)
from public, anon;
grant execute on function
  public.ws_join(text, text, int, smallint[]), public.ws_heartbeat(text), public.ws_become_spymaster(text),
  public.ws_key(text), public.ws_reveal(text, int), public.ws_end_turn(text),
  public.ws_next_round(text, boolean), public.ws_propose_reset(text, boolean), public.ws_vote_reset(text, boolean)
to authenticated;

-- ---------------------------------------------------------------- live updates
-- Only ws_games is broadcast; clients refetch players whenever it changes.
do $$
begin
  if not exists (select 1 from pg_publication_tables
                  where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'ws_games') then
    alter publication supabase_realtime add table public.ws_games;
  end if;
end $$;
