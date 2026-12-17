BEGIN;

DELETE FROM enrichments
WHERE id NOT IN (SELECT MAX(id) FROM enrichments GROUP BY response_id);

DELETE FROM opnsense_actions
WHERE id NOT IN (SELECT MAX(id) FROM opnsense_actions GROUP BY response_id);

CREATE UNIQUE INDEX IF NOT EXISTS ux_enrichments_response_id
    ON enrichments(response_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_opnsense_actions_response_id
    ON opnsense_actions(response_id);

COMMIT;