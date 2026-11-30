//! Active-schema template fixture seeder/restorer for F09 oracle (#267: V304 adds
//! `rule_templates` and `rule_template_visibility` to the active schema).
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;

pub struct Stash {
    pub templates: Vec<String>,
    pub visibility: Vec<String>,
}

pub async fn seed(c: &tokio_postgres::Client, a: &Account) -> Result<Stash, BoxError> {
    let templates: Vec<String> = c
        .query(
            "SELECT to_jsonb(t)::text FROM rule_templates t ORDER BY id",
            &[],
        )
        .await?
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    let visibility: Vec<String> = c
        .query(
            "SELECT to_jsonb(v)::text FROM rule_template_visibility v ORDER BY template_id, user_id NULLS FIRST",
            &[],
        )
        .await?
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    c.batch_execute("DELETE FROM rule_template_visibility; DELETE FROM rule_templates;")
        .await?;
    c.batch_execute("INSERT INTO rule_templates(id,name,description,category,conditions,actions,parameters,is_system,enabled,sort_order,created_at,updated_at) VALUES(961011,'Template one','Description one','general','[{\"field\":\"subject\",\"op\":\"contains\",\"value\":\"{{word}}\"}]','[{\"type\":\"mark_read\"}]','[{\"key\":\"word\",\"label\":\"Subject\",\"type\":\"text\"}]',false,true,1,'2026-10-01','2026-10-01'),(961012,'System template','Description system','security','[]','[]','[]',true,true,2,'2026-10-01','2026-10-01'),(961013,'Disabled template','Description disabled','general','[]','[]','[]',false,false,3,'2026-10-01','2026-10-01');SELECT setval('rule_templates_id_seq',962010);").await?;
    c.execute("INSERT INTO rule_template_visibility(template_id,user_id,hidden) VALUES(961011,$1,true),(961012,NULL,true)",&[&a.user]).await?;
    Ok(Stash {
        templates,
        visibility,
    })
}
pub async fn snapshot(c: &tokio_postgres::Client, out: &mut Value) -> Result<(), BoxError> {
    let present: bool = c
        .query_one(
            "SELECT to_regclass('public.rule_templates') IS NOT NULL",
            &[],
        )
        .await?
        .get(0);
    out["template_tables_present"] = json!(present);
    if present {
        for (key,sql) in [("templates","SELECT to_jsonb(t)::text FROM rule_templates t ORDER BY id"),("visibility","SELECT to_jsonb(v)::text FROM rule_template_visibility v ORDER BY template_id,user_id NULLS FIRST")] {
            let rows:Vec<Value>=c.query(sql,&[]).await?.iter().map(|r|serde_json::from_str(&r.get::<_,String>(0))).collect::<Result<_,_>>()?;
            out[key]=json!(rows);
        }
    }
    Ok(())
}
pub async fn restore(c: &tokio_postgres::Client, stash: &Stash) -> Result<(), BoxError> {
    c.batch_execute("DELETE FROM rule_template_visibility; DELETE FROM rule_templates;")
        .await?;
    for row in &stash.templates {
        c.execute(
            "INSERT INTO rule_templates SELECT * FROM jsonb_populate_record(NULL::rule_templates, $1::text::jsonb)",
            &[row],
        )
        .await?;
    }
    for row in &stash.visibility {
        c.execute(
            "INSERT INTO rule_template_visibility SELECT * FROM jsonb_populate_record(NULL::rule_template_visibility, $1::text::jsonb)",
            &[row],
        )
        .await?;
    }
    c.batch_execute(
        "SELECT setval('rule_templates_id_seq', COALESCE((SELECT max(id) FROM rule_templates), 1))",
    )
    .await?;
    Ok(())
}
