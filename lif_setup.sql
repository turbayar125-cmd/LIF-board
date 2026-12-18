-- =====================================================================
--  LIF Board (otpclif.mn) — Supabase хүснэгт ба эрх
--  otpclicenses.mn-тэй ИЖИЛ Supabase төсөл дээр:
--  SQL Editor → New query → энэ файлыг бүтнээр нь буулгаад Run.
--  Дахин ажиллуулахад аюулгүй.
-- =====================================================================
create table if not exists public.lif_docs (
  key         text primary key,
  data        jsonb not null default '{}'::jsonb,
  client_t    bigint not null default 0,
  updated_by  text,
  updated_at  timestamptz not null default now()
);

-- Эрхийн жагсаалт (жагсаалтад байхгүй хүн LIF Board-д орохгүй). Засах эрхийг lif_role() доторх данснууд л авна.
create table if not exists public.lif_roles (
  email text primary key,
  role  text not null check (role in ('admin','maxhub','viewer'))
);
-- lif_only = true: зөвхөн LIF Board-д орно, otpclicenses.mn-ийн мэдээллийг харахгүй
alter table public.lif_roles add column if not exists lif_only boolean not null default true;
alter table public.lif_roles enable row level security;
drop policy if exists "lif_roles_read" on public.lif_roles;
create policy "lif_roles_read" on public.lif_roles for select to authenticated using (true);

-- Засах эрх: ЗӨВХӨН доорх данснууд. Бусад хүн (otpclicenses.mn-ийн админ, хувийн имэйлтэй ажилтан)
-- lif_roles-д эсвэл ээлж солилтын (rc_members) идэвхтэй хэрэглэгч бол зөвхөн ХАРНА (viewer), бусад нь орохгүй.
create or replace function public.lif_role() returns text
language plpgsql stable security definer set search_path = public as $$
declare e text := lower(coalesce(auth.jwt()->>'email', '')); ok boolean := false;
begin
  if e = any (array['turbayar.o@premiumconcrete.mn', 'turbayar125@gmail.com']) then return 'admin'; end if;
  if e = 'maxhub@premiumconcrete.mn' then return 'maxhub'; end if;
  if public.is_admin() or exists (select 1 from public.lif_roles r where lower(r.email) = e) then return 'viewer'; end if;
  -- Ээлж солилтын (otpclicenses.mn) идэвхтэй хэрэглэгч бүр — зөвхөн харах
  if to_regclass('public.rc_members') is not null then
    execute 'select exists (select 1 from public.rc_members m where lower(m.email) = $1 and m.active)' into ok using e;
    if ok then return 'viewer'; end if;
  end if;
  return 'none';
end $$;
grant execute on function public.lif_role() to authenticated;

-- LIF-д нэр, албан тушаал, зураг харуулах ажилтны жагсаалт. Ээлж солилтын хэрэглэгч сургалтын
-- employees хүснэгтээс зөвхөн өөрийн албаа хардаг тул энэ функц бүх идэвхтэй ажилтныг (зөвхөн эдгээр талбарыг) өгнө.
create or replace function public.lif_people() returns table(id bigint, full_name text, "position" text, photo_url text, dept text)
language plpgsql stable security definer set search_path = public as $$
begin
  if public.lif_role() = 'none' then return; end if;
  return query select e.id, e.full_name::text, e.position::text, e.photo_url::text, d.name::text
    from public.employees e left join public.departments d on d.id = e.department_id
    where coalesce(e.active, true) order by e.full_name;
end $$;
revoke all on function public.lif_people() from public, anon;
grant execute on function public.lif_people() to authenticated;

create or replace function public.lif_only() returns boolean
language sql stable security definer set search_path = public as $$
  select not public.is_admin() and exists (select 1 from public.lif_roles
    where lower(email) = lower(auth.jwt()->>'email') and lif_only);
$$;
grant execute on function public.lif_only() to authenticated;

-- otpclicenses.mn-ийн хүснэгтүүдийг LIF-only хэрэглэгчээс хаах
-- (employees, departments нь LIF-д ажилтны нэр, зураг харуулахад хэрэгтэй тул нээлттэй үлдэнэ)
do $$ declare t text; begin
  for t in select tablename from pg_tables where schemaname = 'public'
           and tablename not in ('lif_docs','lif_roles','employees','departments') loop
    execute format('drop policy if exists "no_lif_only" on public.%I', t);
    execute format('create policy "no_lif_only" on public.%I as restrictive for all to authenticated using (not public.lif_only()) with check (not public.lif_only())', t);
  end loop;
end $$;

alter table public.lif_docs enable row level security;
drop policy if exists "lif_read"   on public.lif_docs;
drop policy if exists "lif_insert" on public.lif_docs;
drop policy if exists "lif_update" on public.lif_docs;
drop policy if exists "lif_delete" on public.lif_docs;
-- Харах: зөвхөн нэвтэрсэн хүн
create policy "lif_read" on public.lif_docs for select to authenticated using (true);
-- Бичих: admin бүгдийг; maxhub — тохиргоо, ажилтны жагсаалтаас бусдыг (хугацааны түгжээг доорх trigger шалгана)
create or replace function public.lif_maxhub_key(k text) returns boolean language sql immutable as $$
  select k ~ '^(n:)?(week:|month:|day:|stars$|risks$|actions:|safeday:)' or k in ('schedule','riskimg','ticker');
$$;
create policy "lif_insert" on public.lif_docs for insert to authenticated with check (
  public.lif_role() = 'admin' or (public.lif_role() = 'maxhub' and public.lif_maxhub_key(key)));
create policy "lif_update" on public.lif_docs for update to authenticated
  using      (public.lif_role() = 'admin' or (public.lif_role() = 'maxhub' and public.lif_maxhub_key(key)))
  with check (public.lif_role() = 'admin' or (public.lif_role() = 'maxhub' and public.lif_maxhub_key(key)));
create policy "lif_delete" on public.lif_docs for delete to authenticated using (public.lif_role() = 'admin');

-- 🔒 MAXHUB: өчигдрөөс (Улаанбаатарын цагаар) өмнөх 7 хоног / сар / өдөр / одыг өөрчлөхгүй
create or replace function public.lif_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare cut date := (now() at time zone 'Asia/Ulaanbaatar')::date - 1; k text := regexp_replace(new.key, '^n:', ''); m text[]; d date;
begin
  if public.lif_role() <> 'maxhub' then return new; end if;
  m := regexp_match(k, '^(week|actions|safeday):(\d{4})-W(\d{2})$');
  if m is not null then
    d := to_date(m[2] || m[3], 'IYYYIW') + 5 + 6;           -- 7 хоногийн сүүлийн өдөр (Баасан)
    if d < cut then raise exception 'LIF: % түгжээтэй (өчигдрөөс өмнөх)', new.key; end if;
  end if;
  m := regexp_match(k, '^month:(\d{4}-\d{2})$');
  if m is not null and (to_date(m[1] || '-01', 'YYYY-MM-DD') + interval '1 month' - interval '1 day')::date < cut then
    raise exception 'LIF: % түгжээтэй', new.key; end if;
  m := regexp_match(k, '^day:(\d{4}-\d{2}-\d{2})$');
  if m is not null and m[1]::date < cut then raise exception 'LIF: % түгжээтэй', new.key; end if;
  if k = 'stars' and tg_op = 'UPDATE' then
    if coalesce((select jsonb_agg(e order by e->>'id') from jsonb_array_elements(old.data->'log') e where (e->>'date') < cut::text), '[]')
       is distinct from
       coalesce((select jsonb_agg(e order by e->>'id') from jsonb_array_elements(new.data->'log') e where (e->>'date') < cut::text), '[]')
    then raise exception 'LIF: өмнөх өдрийн од түгжээтэй'; end if;
  end if;
  return new;
end $$;
drop trigger if exists lif_guard on public.lif_docs;
create trigger lif_guard before insert or update on public.lif_docs for each row execute function public.lif_guard();

do $$ begin
  alter publication supabase_realtime add table public.lif_docs;
exception when duplicate_object then null; end $$;

-- ---------------------------------------------------------------------
-- Хэрэглэгч нэмэх: Authentication → Users → Add user (имэйл, нууц үг, Auto Confirm)
-- дараа нь эрхийг нь энд бүртгэнэ:
--   MAXHUB:     insert into public.lif_roles(email, role) values ('maxhub@premiumconcrete.mn','maxhub') on conflict (email) do update set role = excluded.role;
--   Хэрэглэгч:  insert into public.lif_roles(email, role) values ('lif.view@premiumconcrete.mn','viewer') on conflict (email) do update set role = excluded.role;
--   LIF admin:  insert into public.lif_roles(email, role) values ('нэр@premiumconcrete.mn','admin') on conflict (email) do update set role = excluded.role;
-- otpclicenses.mn-д ч ордог хүнийг LIF-д нэмэх бол: ... , lif_only) values ('...','viewer', false) ...
-- ---------------------------------------------------------------------

-- MAXHUB бүртгэлд эрх олгох (дахин ажиллуулахад аюулгүй)
insert into public.lif_roles(email, role, lif_only) values ('maxhub@premiumconcrete.mn','maxhub', true)
  on conflict (email) do update set role = excluded.role, lif_only = true;
