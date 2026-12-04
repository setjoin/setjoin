#!/usr/bin/env bash
# Self-test for scripts/guards/check-rust-unwrap-ratchet.sh (#711).
# Operates strictly on temp fixtures and proves:
#   1. Comments, strings, raw strings, lifetimes, unwrap_or*, #[cfg(test)] items/mods,
#      tests/, benches/, examples/, *_test.rs, *_tests.rs, and tests.rs are excluded.
#   2. Matching baseline passes cleanly.
#   3. Adding .unwrap(), .expect(), or panic!() in production code fails red.
#   4. Stale baseline (lowered actual count or deleted/excluded file) fails red.
#   5. Swapping .unwrap() for .expect() (same total, different multiset) fails red.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-rust-unwrap-ratchet.sh"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/rust-unwrap-ratchet-selftest.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

make_clean_fixture() {
  local dir="$1"
  rm -rf "$dir"
  mkdir -p "$dir/server/crates/demo/src" \
    "$dir/server/crates/demo/tests" \
    "$dir/server/crates/demo/benches" \
    "$dir/server/crates/demo/examples" \
    "$dir/server/bins/demo/src"

  cat >"$dir/server/crates/demo/src/lib.rs" <<'RS'
pub struct S<'a> {
    pub r: &'a str,
    #[cfg(test)]
    pub inject: Option<String>,
    #[cfg(all(unix, test))]
    pub unix_inject: Option<String>,
}

pub fn clean_prod(opt: Option<i32>) -> i32 {
    // comment: x.unwrap() y.expect("no") panic!("no")
    /* nested /* z.unwrap() */ panic!("nested") */
    let _s = "literal.unwrap() .expect(\"x\") panic!(\"y\")";
    let _r = r#"raw.unwrap() .expect("x") panic!("y")"#;
    let _ch = '"';
    #[cfg(test)]
    let _t = opt.unwrap();
    #[cfg(test)]
    if true {
        let _u = opt.expect("test-only");
    } else if false {
        let _v = opt.unwrap();
    } else {
        panic!("test-only");
    }
    #[cfg(all(unix, test))]
    let _ut = opt.unwrap();
    opt.unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn ok() {
        let x: Option<i32> = Some(1);
        assert_eq!(x.unwrap(), 1);
        assert_eq!(x.expect("one"), 1);
        if false {
            panic!("unreachable");
        }
    }
}
RS

  cat >"$dir/server/crates/demo/src/foo_test.rs" <<'RS'
pub fn helper() { Some(1).unwrap(); panic!("test file"); }
RS
  cat >"$dir/server/crates/demo/src/foo_tests.rs" <<'RS'
pub fn helper_tests() { Some(1).unwrap(); Some(2).expect("tests file"); panic!("tests file"); }
RS
  cat >"$dir/server/crates/demo/src/tests.rs" <<'RS'
pub fn helper() { Some(1).expect("test file"); }
RS
  cat >"$dir/server/crates/demo/tests/it.rs" <<'RS'
#[test]
fn it() { Some(1).unwrap(); }
RS
  cat >"$dir/server/crates/demo/benches/b.rs" <<'RS'
pub fn bench() { Some(1).unwrap(); }
RS
  cat >"$dir/server/crates/demo/examples/ex.rs" <<'RS'
pub fn main() { Some(1).unwrap(); }
RS
  cat >"$dir/server/bins/demo/src/main.rs" <<'RS'
pub fn run() -> Option<i32> { Some(42) }
RS

  cat >"$dir/baseline.json" <<'JSON'
{
  "schemaVersion": 1,
  "files": {}
}
JSON
}

# 1. Clean fixture with empty baseline must PASS
make_clean_fixture "$tmp/clean"
if ! bash "$GUARD" --root "$tmp/clean" --baseline "$tmp/clean/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: clean fixture with excluded tests/comments/strings failed" >&2
  exit 1
fi

# 2. Seeded fixture with exact baseline must PASS
make_clean_fixture "$tmp/seeded"
cat >>"$tmp/seeded/server/crates/demo/src/lib.rs" <<'RS'
pub fn legacy(a: Option<i32>, b: Option<i32>) -> i32 {
    a.unwrap() + b.expect("b")
}
RS
cat >"$tmp/seeded/baseline.json" <<'JSON'
{
  "schemaVersion": 1,
  "files": {
    "server/crates/demo/src/lib.rs": {
      "unwrap": 1,
      "expect": 1,
      "panic": 0
    }
  }
}
JSON
if ! bash "$GUARD" --root "$tmp/seeded" --baseline "$tmp/seeded/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: matching non-zero baseline failed" >&2
  exit 1
fi

# 3. Added .unwrap() in baseline-listed file must FAIL
cp -r "$tmp/seeded" "$tmp/add_unwrap"
printf "\npub fn extra(x: Option<i32>) -> i32 { x.unwrap() }\n" >>"$tmp/add_unwrap/server/crates/demo/src/lib.rs"
if bash "$GUARD" --root "$tmp/add_unwrap" --baseline "$tmp/add_unwrap/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: added .unwrap() was NOT caught" >&2
  exit 1
fi

# 4. Added .expect() in unlisted file must FAIL
cp -r "$tmp/seeded" "$tmp/add_expect_newfile"
printf "\npub fn extra(x: Option<i32>) -> i32 { x.expect(\"boom\") }\n" >>"$tmp/add_expect_newfile/server/bins/demo/src/main.rs"
if bash "$GUARD" --root "$tmp/add_expect_newfile" --baseline "$tmp/add_expect_newfile/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: added .expect() in unlisted file was NOT caught" >&2
  exit 1
fi

# 5. Added panic!() in production file must FAIL
cp -r "$tmp/seeded" "$tmp/add_panic"
printf "\npub fn boom() { panic!(\"boom\"); }\n" >>"$tmp/add_panic/server/bins/demo/src/main.rs"
if bash "$GUARD" --root "$tmp/add_panic" --baseline "$tmp/add_panic/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: added panic!() was NOT caught" >&2
  exit 1
fi

# 6. Stale baseline (production code burned down without updating baseline) must FAIL
cp -r "$tmp/clean" "$tmp/stale_count"
cp "$tmp/seeded/baseline.json" "$tmp/stale_count/baseline.json"
if bash "$GUARD" --root "$tmp/stale_count" --baseline "$tmp/stale_count/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: stale baseline count was NOT caught" >&2
  exit 1
fi

# 7. Stale baseline (listed file deleted) must FAIL
cp -r "$tmp/clean" "$tmp/stale_deleted"
cat >"$tmp/stale_deleted/baseline.json" <<'JSON'
{
  "schemaVersion": 1,
  "files": {
    "server/crates/demo/src/deleted.rs": {
      "unwrap": 1,
      "expect": 0,
      "panic": 0
    }
  }
}
JSON
if bash "$GUARD" --root "$tmp/stale_deleted" --baseline "$tmp/stale_deleted/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: stale baseline for deleted file was NOT caught" >&2
  exit 1
fi

# 8. Exact-occurrence multiset swap (1 unwrap + 1 expect -> 0 unwrap + 2 expect) must FAIL
cp -r "$tmp/clean" "$tmp/swap"
cat >>"$tmp/swap/server/crates/demo/src/lib.rs" <<'RS'
pub fn legacy(a: Option<i32>, b: Option<i32>) -> i32 {
    a.expect("a") + b.expect("b")
}
RS
cp "$tmp/seeded/baseline.json" "$tmp/swap/baseline.json"
if bash "$GUARD" --root "$tmp/swap" --baseline "$tmp/swap/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: multiset swap (unwrap -> expect) was NOT caught" >&2
  exit 1
fi

# 9. Stale baseline entry for excluded *_tests.rs file must FAIL
cp -r "$tmp/clean" "$tmp/stale_tests_suffix"
cat >"$tmp/stale_tests_suffix/baseline.json" <<'JSON'
{
  "schemaVersion": 1,
  "files": {
    "server/crates/demo/src/foo_tests.rs": {
      "unwrap": 1,
      "expect": 1,
      "panic": 1
    }
  }
}
JSON
if bash "$GUARD" --root "$tmp/stale_tests_suffix" --baseline "$tmp/stale_tests_suffix/baseline.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: stale baseline for *_tests.rs file was NOT caught" >&2
  exit 1
fi

echo "check-rust-unwrap-ratchet self-test: PASS"
