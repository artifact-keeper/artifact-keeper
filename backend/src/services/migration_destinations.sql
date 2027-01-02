-- A change detector, not proof of equivalent audiences. Return only the
-- fingerprint, never principal names, condition values or membership lists.
SELECT src.key AS source_key, r.id, r.repo_type::text AS kind, r.format::text AS format,
       r.visibility::text AS visibility,
       encode(sha256(convert_to(jsonb_build_array(
           src.key, r.id, r.key, r.repo_type, r.format, r.visibility, r.project_id,
           (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.id) FROM permissions p
              WHERE (p.target_type = 'repository' AND p.target_id = r.id)
                 OR (p.target_type = 'project' AND p.target_id = r.project_id)),
           (SELECT jsonb_agg(jsonb_build_array(g.group_id, g.user_id) ORDER BY g.group_id, g.user_id)
              FROM user_group_members g WHERE EXISTS (
                  SELECT FROM permissions p WHERE p.principal_type = 'group' AND p.principal_id = g.group_id
                    AND ((p.target_type = 'repository' AND p.target_id = r.id)
                      OR (p.target_type = 'project' AND p.target_id = r.project_id)))),
           (SELECT jsonb_agg(jsonb_build_array(a.id, a.user_id, a.role_id, roles.permissions) ORDER BY a.id)
              FROM role_assignments a JOIN roles ON roles.id = a.role_id
             WHERE a.repository_id = r.id OR a.repository_id IS NULL)
       )::text, 'UTF8')), 'hex') AS fingerprint
  FROM unnest($1::text[], $2::text[]) AS src(key, target)
  JOIN repositories r ON r.key = src.target
