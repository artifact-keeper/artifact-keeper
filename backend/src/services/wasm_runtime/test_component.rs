//! Test support: a hand-written `format-plugin` component in WAT text, whose
//! `validate` does one chosen thing.
#![allow(dead_code)]

/// `validate` that counts forever, so only fuel or a deadline stops it.
const SPIN: &str = "(loop $l (br $l)) unreachable";

/// `validate` accepting the artifact: its last instructions.
const ACCEPT: &str = "(i32.store8 (i32.const 16) (i32.const 0)) (i32.const 16)";

/// Imports of the WASI p2 clock and poll interfaces: component level, core
/// module level, and the instantiation argument that connects them.
const CLOCK: [&str; 3] = [
    r#"(import "wasi:io/poll@0.2.0" (instance $poll
    (export "pollable" (type $pollable (sub resource)))
    (export "[method]pollable.block" (func (param "self" (borrow $pollable))))))
  (alias export $poll "pollable" (type $pollable))
  (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clock
    (alias outer $C $pollable (type $p))
    (export "subscribe-duration" (func (param "when" u64) (result (own $p))))))
  (alias export $clock "subscribe-duration" (func $subscribe-f))
  (alias export $poll "[method]pollable.block" (func $block-f))
  (core func $subscribe-core (canon lower (func $subscribe-f)))
  (core func $block-core (canon lower (func $block-f)))
  (core instance $wasi-imports
    (export "subscribe-duration" (func $subscribe-core))
    (export "block" (func $block-core)))"#,
    r#"(import "wasi" "subscribe-duration" (func $subscribe (param i64) (result i32)))
    (import "wasi" "block" (func $block (param i32)))"#,
    r#"(with "wasi" (instance $wasi-imports))"#,
];

/// The same for the WASI p2 random interface. It is lowered with the memory
/// and the allocator of a module of its own, because the plugin's module does
/// not exist yet when its imports are made. That allocator always returns
/// address 0, so any number of calls fits in the memory.
const RANDOM: [&str; 3] = [
    r#"(import "wasi:random/random@0.2.0" (instance $random
    (export "get-random-bytes" (func (param "len" u64) (result (list u8))))))
  (alias export $random "get-random-bytes" (func $draw-f))
  (core module $buffer
    (memory (export "memory") 3)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 0)))
  (core instance $buf (instantiate $buffer))
  (alias core export $buf "memory" (core memory $buf-mem))
  (alias core export $buf "realloc" (core func $buf-realloc))
  (core func $draw-core
    (canon lower (func $draw-f) (memory $buf-mem) (realloc $buf-realloc)))
  (core instance $random-imports (export "draw" (func $draw-core)))"#,
    r#"(import "random" "draw" (func $draw (param i64 i32)))"#,
    r#"(with "random" (instance $random-imports))"#,
];

/// A plugin whose `validate` never returns.
pub(crate) fn spinning() -> String {
    component(SPIN, ["", "", ""])
}

/// A plugin whose `validate` waits `nanos` on a WASI clock and then accepts
/// the artifact. The wait is a host call and uses no fuel.
pub(crate) fn waiting(nanos: u64) -> String {
    component(
        &format!("(call $block (call $subscribe (i64.const {nanos}))) {ACCEPT}"),
        CLOCK,
    )
}

/// A plugin whose `validate` draws `bytes` random bytes `rounds` times and
/// then accepts the artifact. Drawing them is synchronous host work.
pub(crate) fn drawing_random(rounds: u32, bytes: u32) -> String {
    component(
        &format!(
            "(local $n i32) (local.set $n (i32.const {rounds})) \
             (loop $l \
               (call $draw (i64.const {bytes}) (i32.const 131072)) \
               (local.set $n (i32.sub (local.get $n) (i32.const 1))) \
               (br_if $l (local.get $n))) \
             {ACCEPT}"
        ),
        RANDOM,
    )
}

/// A component exporting `artifact-keeper:format/handler@1.0.0`. Every export
/// writes its result at address 16; memory from 16384 up is handed out by
/// `realloc`, which never frees.
fn component(validate: &str, [imports, core_imports, core_with]: [&str; 3]) -> String {
    format!(
        r#"(component $C
  {imports}
  (core module $m
    {core_imports}
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 16384))
    (data (i32.const 256) "test")
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $at i32)
      (local.set $at (i32.and
        (i32.add (global.get $bump) (i32.sub (local.get 2) (i32.const 1)))
        (i32.sub (i32.const 0) (local.get 2))))
      (global.set $bump (i32.add (local.get $at) (local.get 3)))
      (local.get $at))
    (func (export "format-key") (result i32)
      (i32.store (i32.const 16) (i32.const 256))
      (i32.store (i32.const 20) (i32.const 4))
      (i32.const 16))
    (func (export "parse-metadata") (param i32 i32 i32 i32) (result i32)
      (i32.store8 (i32.const 16) (i32.const 1))
      (i32.store (i32.const 24) (i32.const 256))
      (i32.store (i32.const 28) (i32.const 4))
      (i32.const 16))
    (func (export "validate") (param i32 i32 i32 i32) (result i32)
      {validate})
    (func (export "generate-index") (param i32 i32) (result i32)
      (i32.store (i32.const 16) (i32.const 0))
      (i32.store (i32.const 20) (i32.const 0))
      (i32.const 16)))
  (core instance $i (instantiate $m {core_with}))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (alias core export $i "format-key" (core func $fk-core))
  (alias core export $i "parse-metadata" (core func $pm-core))
  (alias core export $i "validate" (core func $val-core))
  (alias core export $i "generate-index" (core func $gi-core))
  (type $metadata (record (field "path" string) (field "version" (option string))
      (field "content-type" string) (field "size-bytes" u64) (field "checksum-sha256" (option string))))
  (func $format-key (result string)
      (canon lift (core func $fk-core) (memory $mem) (realloc $realloc)))
  (func $parse-metadata (param "path" string) (param "data" (list u8))
      (result (result $metadata (error string)))
      (canon lift (core func $pm-core) (memory $mem) (realloc $realloc)))
  (func $validate (param "path" string) (param "data" (list u8))
      (result (result (error string)))
      (canon lift (core func $val-core) (memory $mem) (realloc $realloc)))
  (func $generate-index (param "artifacts" (list $metadata))
      (result (result (option (list (tuple string (list u8)))) (error string)))
      (canon lift (core func $gi-core) (memory $mem) (realloc $realloc)))
  (instance $handler
    (export "metadata" (type $metadata))
    (export "format-key" (func $format-key))
    (export "parse-metadata" (func $parse-metadata))
    (export "validate" (func $validate))
    (export "generate-index" (func $generate-index)))
  (export "artifact-keeper:format/handler@1.0.0" (instance $handler))
)"#
    )
}
