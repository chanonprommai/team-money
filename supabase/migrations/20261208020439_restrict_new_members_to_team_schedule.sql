create or replace function public.is_any_project_admin()
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.project_members pm where pm.user_id=(select auth.uid()) and pm.role='admin'); $$;

create or replace function public.create_project_for_admin(p_name text,p_budget numeric default 0)
returns public.projects language plpgsql security definer set search_path = ''
as $$
declare v_project public.projects;
begin
 if auth.uid() is null or not public.is_any_project_admin() then raise exception 'เฉพาะ Admin เท่านั้นที่สร้าง Project ได้'; end if;
 if nullif(trim(p_name),'') is null then raise exception 'กรุณาระบุชื่อ Project'; end if;
 insert into public.projects(name,budget,created_by) values(trim(p_name),greatest(coalesce(p_budget,0),0),auth.uid()) returning * into v_project;
 insert into public.project_members(project_id,user_id,role) values(v_project.id,auth.uid(),'admin');
 return v_project;
end; $$;

create or replace function public.add_project_member(p_project_id uuid,p_email text,p_role text default 'member')
returns table(user_id uuid,email text,role text) language plpgsql security definer set search_path = ''
as $$
declare v_user_id uuid; v_email text;
begin
 if auth.uid() is null or not public.is_project_admin(p_project_id) then raise exception 'เฉพาะ Admin ของ Project นี้เท่านั้นที่เพิ่มสมาชิกได้'; end if;
 if lower(coalesce(p_role,'')) not in ('admin','member') then raise exception 'Role ต้องเป็น admin หรือ member'; end if;
 select u.id,u.email::text into v_user_id,v_email from auth.users u where lower(u.email)=lower(trim(p_email)) limit 1;
 if v_user_id is null then raise exception 'ไม่พบ Email นี้ กรุณาให้สมาชิกสมัครบัญชีก่อน'; end if;
 insert into public.project_members(project_id,user_id,role) values(p_project_id,v_user_id,lower(p_role))
 on conflict(project_id,user_id) do update set role=excluded.role;
 return query select v_user_id,v_email,lower(p_role);
end; $$;

revoke all on function public.create_project_for_admin(text,numeric) from public,anon;
grant execute on function public.create_project_for_admin(text,numeric) to authenticated;
revoke all on function public.add_project_member(uuid,text,text) from public,anon;
grant execute on function public.add_project_member(uuid,text,text) to authenticated;

drop policy if exists "Authenticated users can view all projects" on public.projects;
drop policy if exists "Authenticated users can update all projects" on public.projects;
drop policy if exists "Authenticated users can create projects" on public.projects;
drop policy if exists "Users can create projects" on public.projects;
drop policy if exists "Admins can delete projects" on public.projects;
drop policy if exists "Admins can update projects" on public.projects;
drop policy if exists "Project admins can update" on public.projects;
drop policy if exists "Members can view projects" on public.projects;
create policy "Project members can view assigned projects" on public.projects for select to authenticated using(public.is_project_member(id));
create policy "Project admins can update assigned projects" on public.projects for update to authenticated using(public.is_project_admin(id)) with check(public.is_project_admin(id));
create policy "Project admins can delete assigned projects" on public.projects for delete to authenticated using(public.is_project_admin(id));

drop policy if exists "Project members can create projects" on public.projects;
drop policy if exists "Admins can add members" on public.project_members;
drop policy if exists "Admins can update members" on public.project_members;
drop policy if exists "Admins can delete members" on public.project_members;
create policy "Project admins can view assigned members" on public.project_members for select to authenticated using(public.is_project_member(project_id));
create policy "Project admins can manage memberships" on public.project_members for all to authenticated using(public.is_project_admin(project_id)) with check(public.is_project_admin(project_id));

drop policy if exists "Authenticated users can view all transactions" on public.transactions;
drop policy if exists "Authenticated users can create transactions in any project" on public.transactions;
drop policy if exists "Authenticated users can update all project transactions" on public.transactions;
drop policy if exists "Users can delete own transactions" on public.transactions;
drop policy if exists "Admins can delete project transactions" on public.transactions;
drop policy if exists "Project members can view transactions" on public.transactions;
drop policy if exists "Project members can create transactions" on public.transactions;
drop policy if exists "Project members can update transactions" on public.transactions;
drop policy if exists "Project members can delete transactions" on public.transactions;
create policy "Only project admins can view transactions" on public.transactions for select to authenticated using(public.is_project_admin(project_id));
create policy "Only project admins can insert transactions" on public.transactions for insert to authenticated with check(public.is_project_admin(project_id) and user_id=(select auth.uid()));
create policy "Only project admins can update transactions" on public.transactions for update to authenticated using(public.is_project_admin(project_id)) with check(public.is_project_admin(project_id));
create policy "Only project admins can delete transactions" on public.transactions for delete to authenticated using(public.is_project_admin(project_id));

drop policy if exists "Project members can view work schedules" on public.work_schedules;
drop policy if exists "Project members can create work schedules" on public.work_schedules;
drop policy if exists "Project members can update work schedules" on public.work_schedules;
drop policy if exists "Project members can delete work schedules" on public.work_schedules;
create policy "Assigned members can view work schedules" on public.work_schedules for select to authenticated using(public.is_project_member(project_id));
create policy "Assigned members can create work schedules" on public.work_schedules for insert to authenticated with check(created_by=(select auth.uid()) and public.is_project_member(project_id));
create policy "Creators or admins can update work schedules" on public.work_schedules for update to authenticated using(created_by=(select auth.uid()) or public.is_project_admin(project_id)) with check(public.is_project_member(project_id) and (created_by=(select auth.uid()) or public.is_project_admin(project_id)));
create policy "Creators or admins can delete work schedules" on public.work_schedules for delete to authenticated using(created_by=(select auth.uid()) or public.is_project_admin(project_id));