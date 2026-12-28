-- 0007_jakeai_permissions.down.sql: Revert JakeAI permissions, default role mappings, and composite index.

DROP INDEX `idx_refresh_tokens_revoked_expires` ON `refresh_tokens`;

DELETE rp FROM `role_permissions` rp
JOIN `roles` r ON r.`id` = rp.`role_id`
WHERE r.`tenant_id` = 'default' AND r.`name` IN ('user', 'admin');

DELETE FROM `roles`
WHERE `tenant_id` = 'default' AND `name` IN ('user', 'admin');

DELETE FROM `permissions`
WHERE `name` IN (
    'chat:read',
    'chat:write',
    'rag:read',
    'rag:write',
    'byok:read',
    'byok:write',
    'finops:read',
    'finops:write',
    'agent:read',
    'agent:write',
    'agent:execute',
    'agent:approve',
    'ops:read'
);
