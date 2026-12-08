create table if not exists public.app_super_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.app_super_admins enable row level security;
revoke all on public.app_super_admins from anon, authenticated;
insert into public.app_super_admins(user_id)
select id from auth.users where lower(email)='chanon.prommai@gmail.com'
on conflict (user_id) do nothing;

create or replace function public.is_app_super_admin()
returns boolean language sql stable security definer set search_path=public
as $$ select exists(select 1 from public.app_super_admins where user_id=auth.uid()); $$;

create or replace function public.list_authorization_users(p_project_id uuid)
returns table(user_id uuid,email text,role text)
language plpgsql security definer set search_path=public
as $$
begin
  if not public.is_app_super_admin() then
    raise exception 'Only the system super admin can manage authorization';
  end if;
  return query
  select u.id, u.email::text, coalesce(pm.role,'member')::text
  from auth.users u
  left join public.project_members pm on pm.user_id=u.id and pm.project_id=p_project_id
  order by lower(u.email);
end; $$;

create or replace function public.set_project_member_role(p_project_id uuid,p_user_id uuid,p_role text)
returns void
language plpgsql security definer set search_path=public
as $$
begin
  if not public.is_app_super_admin() then
    raise exception 'Only the system super admin can manage authorization';
  end if;
  if p_role not in ('admin','member') then
    raise exception 'Role must be admin or member';
  end if;
  if not exists(select 1 from public.projects where id=p_project_id) then
    raise exception 'Project not found';
  end if;
  insert into public.project_members(project_id,user_id,role)
  values(p_project_id,p_user_id,p_role)
  on conflict(project_id,user_id) do update set role=excluded.role;
end; $$;

drop policy if exists "Only project admins can view transactions" on public.transactions;
create policy "Project members can view transactions" on public.transactions
for select to authenticated using (public.is_project_member(project_id));

grant execute on function public.is_app_super_admin() to authenticated;
grant execute on function public.list_authorization_users(uuid) to authenticated;
grant execute on function public.set_project_member_role(uuid,uuid,text) to authenticated;

insert into public.project_members(project_id,user_id,role)
select p.id,u.id,'admin'
from public.projects p cross join auth.users u
where lower(u.email)='chanon.prommai@gmail.com'
on conflict(project_id,user_id) do update set role='admin';
