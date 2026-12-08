create or replace function public.create_project_for_admin(p_name text,p_budget numeric default 0)
returns public.projects language plpgsql security definer set search_path = ''
as $$
declare v_project public.projects;
begin
 if auth.uid() is null or not public.is_any_project_admin() then raise exception 'เฉพาะ Admin เท่านั้นที่สร้าง Project ได้'; end if;
 if nullif(trim(p_name),'') is null then raise exception 'กรุณาระบุชื่อ Project'; end if;
 insert into public.projects(name,budget,created_by) values(trim(p_name),greatest(coalesce(p_budget,0),0),auth.uid()) returning * into v_project;
 insert into public.project_members(project_id,user_id,role) values(v_project.id,auth.uid(),'admin')
 on conflict on constraint project_members_pkey do update set role='admin';
 return v_project;
end; $$;
revoke all on function public.create_project_for_admin(text,numeric) from public,anon;
grant execute on function public.create_project_for_admin(text,numeric) to authenticated;