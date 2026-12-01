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

-- Эрхийн жагсаалт: admin / maxhub / viewer  (бүртгэлгүй нэвтэрсэн хэрэглэгч = viewer)
create table if not exists public.lif_roles (
  email text primary key,
  role  text not null check (role in ('admin','maxhub','viewer'))
);
alter table public.lif_roles enable row level security;
drop policy if exists "lif_roles_read" on public.lif_roles;
create policy "lif_roles_read" on public.lif_roles for select to authenticated using (true);

create or replace function public.lif_role() returns text
language sql stable security definer set search_path = public as $$
  select case
    when public.is_admin() then 'admin'
    else coalesce((select role from public.lif_roles where lower(email) = lower(auth.jwt()->>'email')), 'viewer')
  end;
$$;
grant execute on function public.lif_role() to authenticated;

alter table public.lif_docs enable row level security;
drop policy if exists "lif_read"   on public.lif_docs;
drop policy if exists "lif_insert" on public.lif_docs;
drop policy if exists "lif_update" on public.lif_docs;
drop policy if exists "lif_delete" on public.lif_docs;
-- Харах: зөвхөн нэвтэрсэн хүн
create policy "lif_read" on public.lif_docs for select to authenticated using (true);
-- Бичих: admin бүгдийг; maxhub зөвхөн 7 хоног / сар / одны бичлэг (тэмдэглэгээ)
create policy "lif_insert" on public.lif_docs for insert to authenticated with check (
  public.lif_role() = 'admin' or (public.lif_role() = 'maxhub' and key ~ '^(n:)?(week:|month:|stars$)'));
create policy "lif_update" on public.lif_docs for update to authenticated
  using      (public.lif_role() = 'admin' or (public.lif_role() = 'maxhub' and key ~ '^(n:)?(week:|month:|stars$)'))
  with check (public.lif_role() = 'admin' or (public.lif_role() = 'maxhub' and key ~ '^(n:)?(week:|month:|stars$)'));
create policy "lif_delete" on public.lif_docs for delete to authenticated using (public.lif_role() = 'admin');

do $$ begin
  alter publication supabase_realtime add table public.lif_docs;
exception when duplicate_object then null; end $$;

-- ---------------------------------------------------------------------
-- MAXHUB бүртгэл: Authentication → Users → Add user-ээр имэйл/нууц үг үүсгээд
-- доорх мөрийн имэйлийг солиод ажиллуулна:
-- insert into public.lif_roles(email, role) values ('maxhub@premiumconcrete.mn','maxhub')
--   on conflict (email) do update set role = excluded.role;
-- Нэмэлт admin:  ... values ('нэр@premiumconcrete.mn','admin') ...
-- ---------------------------------------------------------------------
