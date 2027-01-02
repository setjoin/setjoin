"""A rebind may move only the field generations its operator reviewed."""

from backup_support import sql


def _preview(worker, subject, expected):
    sql(
        worker,
        f"""
        DO $preview$
        DECLARE receipt jsonb; person bigint; target bigint; review jsonb;
        BEGIN
            SELECT public.identity_source_scim_apply(id,generation,gen_random_uuid(),'{subject}',
                jsonb_build_object('operation','upsert','email','{subject}@v036.invalid',
                                   'displayName','Same name'))
            INTO STRICT receipt FROM public.identity_sources WHERE source_key='legacy:scim';
            person := (receipt->>'userId')::bigint;
            IF receipt->>'state' IS DISTINCT FROM 'applied' OR
               (SELECT array_agg(field ORDER BY field) FROM public.identity_attribute_authority
                 WHERE user_id=person AND link_id=(receipt->>'linkId')::bigint AND generation=1)
                 IS DISTINCT FROM ARRAY['display_name','email'] THEN
                RAISE EXCEPTION 'missing governed fields for {subject}';
            END IF;
            INSERT INTO public.user_identity_links
                (user_id,source_id,external_subject,purposes,state,link_method)
            VALUES (person,75432,'{subject}',ARRAY['authenticate','provision'],'active','hard_anchor')
            RETURNING id INTO target;
            review := public.identity_source_rebind_preview(75431,person,target,'{subject}',gen_random_uuid());
            IF review->>'state' IS DISTINCT FROM 'previewed' OR
               review->'preview'->'attributeChanges' IS DISTINCT FROM '{expected}'::jsonb THEN
                RAISE EXCEPTION 'unexpected reviewed fields for {subject}';
            END IF;
        END $preview$;
        """,
    )


def seed_identity_transition(worker):
    sql(
        worker,
        """
        INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
        VALUES (75431,'rebind',73600,'rebind@v036.invalid','Rebind operator',true);
        INSERT INTO public.admin_role_assignments(user_id,role_group_id,granted_by,domain_override)
        VALUES (75431,1,75431,73600);
        INSERT INTO public.identity_sources(id,source_key,display_name,kind,capabilities,state)
        SELECT 75432,'v036:rebind','Rebind destination',kind,capabilities,'active'
          FROM public.identity_sources WHERE source_key='legacy:ad';
        """,
    )
    _preview(worker, "rebind-legacy", "[]")


def exercise_identity_transition(worker, worker_race):
    # The predecessor recorded [] for every rebind. Obtain both fresh proofs
    # after upgrade so an expired elevation cannot explain the refusal.
    for resolution in ("legacy", "COMMIT", "ROLLBACK"):
        subject = f"rebind-{resolution.lower()}"
        if resolution != "legacy":
            _preview(
                worker,
                subject,
                """[{"field":"display_name","generation":"1","localOverride":"none"},
                    {"field":"email","generation":"1","localOverride":"none"}]""",
            )
        transition = f"""
            SELECT * INTO STRICT t FROM public.identity_transitions
             WHERE actor_user_id=75431 AND target_source_id=75432 AND reason='{subject}';
        """
        sql(
            worker,
            f"""
            DO $authorize$
            DECLARE t public.identity_transitions; d text; challenge jsonb; proof uuid;
            BEGIN
                {transition}
                d := encode(t.preview_digest,'hex');
                FOR step IN 1..2 LOOP
                    challenge := public.identity_transition_challenge_issue(75431,t.id,d,gen_random_uuid());
                    proof := (public.identity_transition_challenge_complete(
                        75431,t.id,(challenge->>'challengeId')::uuid,d,
                        digest('rebind-session','sha256'),digest('rebind-factor','sha256'),
                        ARRAY['pwd','otp','mfa'],'aal2',gen_random_uuid())->>'elevationId')::uuid;
                    IF step=1 THEN
                        IF public.identity_transition_request(75431,t.id,d,proof,t.reason,gen_random_uuid())
                           ->>'state' IS DISTINCT FROM 'authorized'
                        THEN RAISE EXCEPTION 'rebind authorization failed'; END IF;
                    END IF;
                END LOOP;
            END $authorize$;
            """,
        )
        moved = resolution == "ROLLBACK"
        execute = f"""
            DO $execute$
            DECLARE t public.identity_transitions; proof uuid; result jsonb;
            BEGIN
                {transition}
                SELECT id INTO STRICT proof FROM public.identity_transition_elevations
                 WHERE actor_user_id=75431 AND transition_id=t.id AND transition_generation=t.authorized_generation
                   AND consumed_at IS NULL AND invalidated_at IS NULL AND expires_at>statement_timestamp();
                BEGIN
                    result := public.identity_transition_execute(
                        75431,t.id,encode(t.preview_digest,'hex'),proof,NULL,t.reason,gen_random_uuid());
                    IF NOT {moved} OR result->>'state' IS DISTINCT FROM 'effects_pending' THEN
                        RAISE EXCEPTION 'unexpected rebind success for {subject}';
                    END IF;
                EXCEPTION WHEN SQLSTATE 'BZ235' THEN
                    IF {moved} OR SQLERRM<>'identity attributes changed after preview' THEN RAISE; END IF;
                END;
            END $execute$
        """
        if resolution == "legacy":
            sql(worker, execute)
        else:
            # Keep email untouched. The writer must advance only display_name
            # and hold the person lock until pg_blocking_pids sees execute.
            writer = f"""
                DO $writer$
                DECLARE t public.identity_transitions; receipt jsonb;
                BEGIN
                    {transition}
                    receipt := public.identity_source_scim_apply(t.source_id,t.source_generation,
                        gen_random_uuid(),'{subject}',jsonb_build_object('operation','upsert',
                        'expectedUserId',t.user_id,'displayName','Same name'));
                    IF receipt->>'state' IS DISTINCT FROM 'applied' OR NOT EXISTS (
                        SELECT FROM public.identity_attribute_authority WHERE user_id=t.user_id
                          AND link_id=t.link_id AND field='display_name' AND generation=2
                          AND value_digest=digest('Same name','sha256')
                    ) THEN RAISE EXCEPTION 'same-value SCIM update failed'; END IF;
                END $writer$;
                SELECT 1
            """
            worker_race(worker, writer, execute, "", resolution)

        # Read committed effects on a fresh connection after both actors exit.
        sql(
            worker,
            f"""
            DO $verify$
            DECLARE t public.identity_transitions; owner_link bigint;
            BEGIN
                {transition}
                owner_link := CASE WHEN {moved} THEN t.target_link_id ELSE t.link_id END;
                IF t.state IS DISTINCT FROM '{"effects_pending" if moved else "authorized"}'
                   OR NOT EXISTS (SELECT FROM public.users WHERE id=t.user_id AND domain_id=73600
                                  AND display_name='Same name' AND email='{subject}@v036.invalid')
                   OR NOT EXISTS (SELECT FROM public.user_lifecycle_authorities
                                   WHERE user_id=t.user_id AND link_id=owner_link)
                   OR NOT EXISTS (SELECT FROM public.identity_transition_elevations
                                   WHERE actor_user_id=75431 AND transition_id=t.id
                                     AND transition_generation=t.authorized_generation
                                     AND invalidated_at IS NULL AND (consumed_at IS NOT NULL)={moved}
                                     AND t.execution_elevation_id IS NOT DISTINCT FROM
                                         CASE WHEN {moved} THEN id END)
                   OR (SELECT jsonb_object_agg(field,generation) FROM public.identity_attribute_authority
                        WHERE user_id=t.user_id AND link_id=owner_link) IS DISTINCT FROM
                       jsonb_build_object('display_name',{1 if resolution == "legacy" else 2},
                                          'email',{2 if moved else 1})
                   OR (SELECT count(*) FROM public.identity_link_events WHERE user_id=t.user_id
                        AND transition_id=t.id AND action='transition_committed')<>{int(moved)}
                   OR (SELECT count(*) FROM public.identity_transition_effects
                        WHERE transition_id=t.id)<>{3 if moved else 0}
                THEN RAISE EXCEPTION 'incorrect durable rebind outcome for {subject}'; END IF;
            END $verify$;
            """,
        )
