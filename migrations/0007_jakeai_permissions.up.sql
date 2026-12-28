-- 0007_jakeai_permissions: Seed the 13 canonical JakeAI permissions,
-- default tenant 'user' and 'admin' roles with role_permissions mappings,
-- and composite index for refresh token cleanup preserving reuse detection.

-- 1. Seed the 13 canonical JakeAI permissions
INSERT IGNORE INTO `permissions` (`name`, `description`, `created_at`) VALUES
('chat:read', 'List available LLM models in JakeAI', NOW(3)),
('chat:write', 'Stream chat and completions in JakeAI', NOW(3)),
('rag:read', 'Query, generate, and list RAG documents in JakeAI', NOW(3)),
('rag:write', 'Upload and delete RAG documents in JakeAI', NOW(3)),
('byok:read', 'List masked BYOK provider keys in JakeAI', NOW(3)),
('byok:write', 'Store, validate, rotate, revoke, and delete BYOK keys in JakeAI', NOW(3)),
('finops:read', 'Read FinOps usage summary, ledger, quotas, and budgets in JakeAI', NOW(3)),
('finops:write', 'Modify tenant FinOps budgets and quotas in JakeAI', NOW(3)),
('agent:read', 'Read agent tasks, runs, steps, and SSE events in JakeAI', NOW(3)),
('agent:write', 'Create agent tasks and cancel runs in JakeAI', NOW(3)),
('agent:execute', 'Start agent runs in JakeAI', NOW(3)),
('agent:approve', 'Approve or deny gated agent tool calls in JakeAI', NOW(3)),
('ops:read', 'Read operational dashboard metrics in JakeAI', NOW(3));

-- 2. Seed default tenant 'user' and 'admin' roles
INSERT IGNORE INTO `roles` (`tenant_id`, `name`, `description`, `created_at`, `updated_at`) VALUES
('default', 'user', 'Default standard user role with JakeAI workspace access', NOW(3), NOW(3)),
('default', 'admin', 'Default administrator role with full IAM and JakeAI access', NOW(3), NOW(3));

-- 3. Map default 'user' role to the 9 standard JakeAI permissions
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`)
SELECT r.`id`, p.`id`
FROM `roles` r
JOIN `permissions` p ON p.`name` IN (
    'chat:read',
    'chat:write',
    'rag:read',
    'rag:write',
    'byok:read',
    'finops:read',
    'agent:read',
    'agent:write',
    'agent:execute'
)
WHERE r.`tenant_id` = 'default' AND r.`name` = 'user';

-- 4. Map default 'admin' role to all 13 JakeAI permissions + 8 baseline IAM permissions
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`)
SELECT r.`id`, p.`id`
FROM `roles` r
JOIN `permissions` p ON p.`name` IN (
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
    'ops:read',
    'users:read',
    'users:write',
    'sessions:read',
    'sessions:revoke',
    'audit:read',
    'audit:export',
    'roles:write',
    'webhooks:write'
)
WHERE r.`tenant_id` = 'default' AND r.`name` = 'admin';

-- 5. Composite index supporting revoked-until-expiry purge predicate
CREATE INDEX `idx_refresh_tokens_revoked_expires` ON `refresh_tokens` (`revoked`, `expires_at`);
