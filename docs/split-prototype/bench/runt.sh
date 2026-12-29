#!/bin/bash
# run.sh <variant dir> <cpus> <mem> <command...>  : run in the toolchain container
v=$1; cpus=$2; mem=$3; shift 3
R=$WORK; mkdir -p $R/cargo-registry $R/target/$v
exec docker run --rm --name ak-split-$v --cpus $cpus --memory $mem --memory-swap $mem -v $R/$v:/app:z -v $R/target/$v:/app/target:z -v $R/cargo-registry:/root/.cargo/registry:z -w /app -e SQLX_OFFLINE=true -e SQLX_OFFLINE_DIR=/app/.sqlx -e CARGO_INCREMENTAL=${INC:-0} -e CARGO_TERM_COLOR=never -e CARGO_BUILD_JOBS=$cpus ak-cgu-deps:local "$@"
