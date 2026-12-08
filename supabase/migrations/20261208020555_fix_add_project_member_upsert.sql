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
 on conflict on constraint project_members_pkey do update set role=excluded.role;
 return query select v_user_id,v_email,lower(p_role);
end; $$;
revoke all on function public.add_project_member(uuid,text,text) from public,anon;
grant execute on function public.add_project_member(uuid,text,text) to authenticated;