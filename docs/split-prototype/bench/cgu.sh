#!/bin/bash
# today's layout, backend crate only at 1, 4 and 16 codegen units; same dependencies, 4 cpus
cd $WORK; [ -f a/Cargo.toml.cgu-orig ] || cp -p a/Cargo.toml a/Cargo.toml.cgu-orig
for u in 4 16 1 16 4; do cp a/Cargo.toml.cgu-orig a/Cargo.toml
  printf '\n[profile.release.package.artifact-keeper-backend]\ncodegen-units = %s\n' $u >> a/Cargo.toml
  bash bench.sh cgu$u a 4 60g; [ -f target/a/release/artifact-keeper ] && cp target/a/release/artifact-keeper bin/a-cgu$u; done
mv a/Cargo.toml.cgu-orig a/Cargo.toml; echo CGU-DONE
