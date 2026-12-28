// Match the V029 recoverable-item trigger. In a normal MVCC read only our
// own uncommitted writes are visible. A released savepoint can leave its
// child xid on a tuple, including across the 32-bit xid wrap. age(xid)
// measures signed distance from the top-level writer. Keep the full xid8
// unsigned range by doing the subtraction in exact decimal arithmetic.
macro_rules! current_writer {
    ($xmin:literal) => {
        concat!(
            "(CASE WHEN ", $xmin, " = pg_catalog.pg_current_xact_id()::xid THEN true
                   WHEN pg_catalog.age(", $xmin, ") < 0 THEN pg_catalog.pg_xact_status(",
            current_writer!(@full "pg_catalog.pg_current_xact_id()", concat!("pg_catalog.age(", $xmin, ")")),
            ") = 'in progress' ELSE false END)"
        )
    };
    (@full $top:literal, $age:expr) => {
        concat!("((", $top, ")::text::numeric - (", $age, "))::text::xid8")
    };
}

pub(crate) use current_writer;
