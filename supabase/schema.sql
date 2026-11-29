-- Word Spies: shared game state. Run once in the Supabase SQL editor.
-- The board and key are derived from the game code in the browser; only the
-- set of revealed card indexes (0-24) lives here.

create table if not exists public.spy_games (
  code       text primary key check (code ~ '^[A-Z0-9]{1,6}$'),
  revealed   smallint[] not null default '{}',
  updated_at timestamptz not null default now()
);

alter table public.spy_games enable row level security;

-- Newer Supabase projects don't grant table access to the API roles by default.
-- Read-only: writes are only possible through spy_toggle (security definer).
revoke all on public.spy_games from anon, authenticated;
grant select on public.spy_games to anon, authenticated;

-- Anyone may read any game (needed for live updates). There are no
-- insert/update/delete policies: all writes go through spy_toggle below.
drop policy if exists "anyone can read games" on public.spy_games;
create policy "anyone can read games" on public.spy_games
  for select to anon, authenticated using (true);

-- Atomically reveal a card, or un-reveal it if it is already revealed (undo a mis-tap).
-- Creates the game row on first tap. Returns the new revealed list.
create or replace function public.spy_toggle(p_code text, p_idx int)
returns smallint[]
language plpgsql
security definer
set search_path = ''
as $$
declare
  r smallint[];
begin
  if p_code is null or p_code !~ '^[A-Z0-9]{1,6}$' or p_idx is null or p_idx < 0 or p_idx > 24 then
    raise exception 'invalid game code or card index';
  end if;

  insert into public.spy_games as g (code, revealed)
  values (p_code, array[p_idx]::smallint[])
  on conflict (code) do update set
    revealed = case
      when p_idx = any (g.revealed) then array_remove(g.revealed, p_idx::smallint)
      else g.revealed || p_idx::smallint
    end,
    updated_at = now()
  returning g.revealed into r;

  return r;
end;
$$;

revoke all on function public.spy_toggle(text, int) from public;
grant execute on function public.spy_toggle(text, int) to anon, authenticated;

-- Broadcast row changes to subscribed browsers.
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'spy_games'
  ) then
    alter publication supabase_realtime add table public.spy_games;
  end if;
end $$;
