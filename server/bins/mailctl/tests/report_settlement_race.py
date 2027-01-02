"""A report can retire only the precise rows its worker rendered."""

from backup_support import sql


def exercise_report_race(worker, worker_race):
    for case in ("commit", "rollback", "rewrite"):
        domain = f"settle-{case}.v036.invalid"
        target = "mailto:rua@reports.invalid"
        message = f"<{case}@{domain}>"
        insert = f"""
            INSERT INTO public.dmarc_reports
                (domain,report_uri,begin_time,end_time,total_count)
            SELECT '{domain}','{target}',now()-n*interval '1 day',now()-(n-1)*interval '1 day',n
              FROM generate_series
        """
        sql(worker, insert + "(1,2) AS n")
        versions = sql(
            worker,
            f"""SELECT quote_literal(array_agg(id::text||':'||xmin::text||':'||ctid::text ORDER BY id))
                  FROM public.dmarc_reports WHERE domain='{domain}' AND report_uri='{target}'""",
        )
        # The late arrival commits separately so neither publisher can roll it back.
        sql(worker, insert + "(3,3) AS n")
        settle = f"""
            public.dmarc_report_settle('{domain}','{target}',{versions}::text[],
                '{message}','sender@v036.invalid',ARRAY['rua@reports.invalid'],'report')
        """
        publish = f"SELECT 1 WHERE {settle} IS NOT NULL"
        refuse = f"""
            DO $stale$
            BEGIN
                PERFORM {settle};
                RAISE EXCEPTION 'replayed a changed snapshot';
            EXCEPTION WHEN serialization_failure THEN
                IF SQLERRM <> 'DMARC report snapshot changed' THEN RAISE; END IF;
            END $stale$
        """
        rewrite = f"""
            UPDATE public.dmarc_reports SET total_count=4
             WHERE domain='{domain}' AND total_count=2 RETURNING 1
        """
        rollback = case == "rollback"
        result = worker_race(
            worker,
            rewrite if case == "rewrite" else publish,
            publish if rollback else refuse,
            "",
            "ROLLBACK" if rollback else "COMMIT",
        )
        state = sql(
            worker,
            f"""
            SELECT (SELECT array_agg(total_count ORDER BY total_count)
                      FROM public.dmarc_reports WHERE domain='{domain}'),
                   count(*),count(*) FILTER (WHERE status='pending' AND raw_ref='report'
                     AND rcpt_addrs=ARRAY['rua@reports.invalid'])
              FROM public.outbound_queue WHERE message_id='{message}'
            """,
        )
        if result != ("1" if rollback else "") or state != (
            "{1,3,4}|0|0" if case == "rewrite" else "{3}|1|1"
        ):
            raise AssertionError(("DMARC settlement", case, result, state))
        sql(
            worker,
            f"""
            DELETE FROM public.outbound_queue WHERE message_id='{message}';
            DELETE FROM public.dmarc_reports WHERE domain='{domain}' AND report_uri='{target}';
            """,
        )
