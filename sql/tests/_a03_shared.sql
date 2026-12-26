-- Each pgTAP file runs inside its own rollback transaction.
SELECT mk_account('a03delegate') AS d, mk_shared_mailbox('a03shared') AS s,
       mk_account('a03recipient') AS r \gset
SELECT user_id AS actor,email AS personal FROM mailboxes WHERE id=:d \gset
SELECT email AS shared,domain_id AS domain FROM mailboxes WHERE id=:s \gset
SELECT user_id AS reviewer,email AS recipient FROM mailboxes WHERE id=:r \gset
INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by)
VALUES (:s,:actor,'send_as',:reviewer),(:s,:actor,'send_on_behalf',:reviewer);
INSERT INTO admin_role_groups(name,permissions,domain_scope)
VALUES ('A03 scoped manager',ARRAY['sharing.manage'],:domain) RETURNING id AS manager \gset
INSERT INTO admin_role_assignments(user_id,role_group_id) VALUES (:reviewer,:manager);
SELECT jsonb_build_object('delegateMode','send_as','inlineEmail',jsonb_build_object(
  'from',jsonb_build_array(jsonb_build_object('email',:'shared')),
  'to',jsonb_build_array(jsonb_build_object('email',:'recipient')),
  'bcc','[{"email":"private@outside.example"}]'::jsonb,
  'subject','A03 test','bodyValues','{"text":{"value":"safe body"}}'::jsonb)) AS item \gset
SET LOCAL ROLE setjoin_worker;
SELECT set_config('app.current_user_id',:actor::text,true);
