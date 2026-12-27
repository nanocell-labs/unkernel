#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
#
# Resilient CI test runner for unkernel (used by both PR CI and Release CI).
# Every testcase runs even if earlier testcases fail: each individual failure
# emits a GitHub Actions ::error:: annotation and is recorded, and the script
# exits non-zero only at the very end after summarizing all testcase results.
#
# Set CI_TEST_JOBS (default: 2) to run independent testcases concurrently while
# still printing clean, deterministic per-testcase logs and summary tables.
set -uo pipefail

CI_TEST_JOBS="${CI_TEST_JOBS:-2}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/unkernel-ci-test.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

CASE_NAMES=()
CASE_STATUSES=()
CASE_ELAPSED=()
CASE_DETAILS=()
FAILED_CASES=()
PASS_COUNT=0
FAIL_COUNT=0

# Queued async testcase metadata (flushed in registration order).
Q_NAMES=()
Q_PIDS=()
Q_IDX=0

record_result() {
  local name="$1"
  local status="$2"
  local elapsed="$3"
  local detail="$4"
  CASE_NAMES+=("$name")
  CASE_STATUSES+=("$status")
  CASE_ELAPSED+=("$elapsed")
  CASE_DETAILS+=("$detail")
  if [ "$status" = "PASS" ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILED_CASES+=("$name")
    echo "::error title=${name}::Testcase '${name}' failed (${detail})"
  fi
}

wait_for_slot() {
  while [ "$(jobs -rp | wc -l)" -ge "$CI_TEST_JOBS" ]; do
    wait -n 2>/dev/null || true
  done
}

# Launch a testcase in the background (bounded by CI_TEST_JOBS), capturing its
# output, elapsed seconds, and exit status into $WORK_DIR/$idx.*.
queue_case() {
  local name="$1"
  shift
  local idx="$Q_IDX"
  Q_IDX=$((Q_IDX + 1))
  Q_NAMES+=("$name")

  wait_for_slot
  (
    local start_s="$SECONDS"
    local rc=0
    (
      set -euo pipefail
      "$@"
    ) >"$WORK_DIR/${idx}.log" 2>&1 || rc=$?
    local elapsed=$((SECONDS - start_s))
    printf '%s\n%s\n' "$rc" "$elapsed" >"$WORK_DIR/${idx}.meta"
  ) &
  Q_PIDS+=("$!")
}

# Wait for all queued testcases and replay logs/results in registration order.
flush_cases() {
  local i pid name rc elapsed
  for i in "${!Q_PIDS[@]}"; do
    pid="${Q_PIDS[$i]}"
    name="${Q_NAMES[$i]}"
    wait "$pid" || true
    rc="$(sed -n '1p' "$WORK_DIR/${i}.meta" 2>/dev/null || echo 1)"
    elapsed="$(sed -n '2p' "$WORK_DIR/${i}.meta" 2>/dev/null || echo 0)"
    echo "::group::[TEST] ${name}"
    cat "$WORK_DIR/${i}.log" 2>/dev/null || true
    if [ "$rc" -eq 0 ]; then
      echo "PASS: ${name} (${elapsed}s)"
      echo "::endgroup::"
      record_result "$name" "PASS" "${elapsed}s" "ok"
    else
      echo "FAIL: ${name} (exit ${rc}, ${elapsed}s)"
      echo "::endgroup::"
      record_result "$name" "FAIL" "${elapsed}s" "exit ${rc}"
    fi
  done
  Q_NAMES=()
  Q_PIDS=()
}

check_verify_headless_smp_patch() {
  node -e '
    const fs = require("node:fs");
    const b = fs.readFileSync("vendor/build/bundle/unkernel-headless.wasm");
    if (!b.includes(Buffer.from("unkernel.kernel.smp.kwpatch"))) {
      console.error("unkernel-headless.wasm is missing unkernel.kernel.smp.kwpatch");
      process.exit(1);
    }
    console.log("ok: unkernel-headless.wasm carries unkernel.kernel.smp.kwpatch");
  '
}

check_verify_headless_cont() {
  node --input-type=module -e '
    import { readFileSync } from "node:fs";
    import {
      KW_VCPU_CONT_RUN_EXPORT,
      KW_CONT_DROP_TASK_EXPORT,
      KW_CONT_ACTIVE_COUNT_EXPORT,
      KW_CONT_POOL_COUNT_EXPORT,
      KW_STACK_SWITCH_CUSTOM_SECTION,
      KW_STACK_SWITCH_MAGIC,
      KW_STACK_SWITCH_FORMAT_VERSION,
      FLAG_HAS_STACK_DROP,
      FLAG_HAS_SECONDARY_ENTRY,
      FLAG_HAS_SYMMETRIC_SWITCH,
      FLAG_HAS_LIFO_RECYCLE_POOL,
      inspectModule,
    } from "./kernel/tools/stack-switch-wrap.mjs";

    const bytes = readFileSync("vendor/build/bundle/unkernel-headless-cont.wasm");
    const info = inspectModule(bytes);
    const fail = (m) => { console.error(`unkernel-headless-cont.wasm: ${m}`); process.exit(1); };

    for (const exp of [
      KW_VCPU_CONT_RUN_EXPORT,
      KW_CONT_DROP_TASK_EXPORT,
      KW_CONT_ACTIVE_COUNT_EXPORT,
      KW_CONT_POOL_COUNT_EXPORT,
      "_start",
      "ret_from_fork",
      "kw_resume",
      "kw_secondary_entry",
      "kw_secondary_resume",
    ]) {
      if (!info.exports.some((e) => e.name === exp)) fail(`missing export ${exp}`);
    }
    for (const elim of ["wasm_switch_to", "wasm_stack_drop"]) {
      if (info.imports.some((i) => i.mod === "unkernel" && i.name === elim)) {
        fail(`import unkernel.${elim} was not eliminated`);
      }
    }
    if (!info.imports.some((i) => i.mod === "env" && i.name === "memory" && i.kind === 2)) {
      fail("missing env.memory import");
    }
    const customNames = new Set(info.customSecs.map((c) => c.customName));
    for (const reqSec of [
      KW_STACK_SWITCH_CUSTOM_SECTION,
      "unkernel.initrd",
      "unkernel.cmdline",
      "unkernel.datadisk",
    ]) {
      if (!customNames.has(reqSec)) fail(`missing custom section ${reqSec}`);
    }
    if (customNames.has("unkernel.kernel.smp.kwpatch")) {
      fail("unexpected unkernel.kernel.smp.kwpatch section on natively SMP wrapped bundle");
    }
    const markerSec = info.customSecs.find((c) => c.customName === KW_STACK_SWITCH_CUSTOM_SECTION);
    const nameLen = Buffer.byteLength(KW_STACK_SWITCH_CUSTOM_SECTION, "utf8");
    const p = Buffer.from(bytes.subarray(markerSec.payloadStart + 1 + nameLen, markerSec.end));
    if (p.length !== 16 || p.subarray(0, 4).toString("ascii") !== KW_STACK_SWITCH_MAGIC || p[4] !== KW_STACK_SWITCH_FORMAT_VERSION) {
      fail("invalid kw.stack_switch marker payload");
    }
    const wantFlags = FLAG_HAS_STACK_DROP | FLAG_HAS_SECONDARY_ENTRY | FLAG_HAS_SYMMETRIC_SWITCH | FLAG_HAS_LIFO_RECYCLE_POOL;
    if ((p[5] & wantFlags) !== wantFlags) {
      fail(`unexpected kw.stack_switch flags 0x${p[5].toString(16)}, want bits 0x${wantFlags.toString(16)}`);
    }
    console.log(`ok: unkernel-headless-cont.wasm (${bytes.length} bytes, ${info.indirectTableEntries.length} indirect slots, flags=0x${p[5].toString(16)})`);
  '
}

check_verify_distros_json() {
  cat vendor/build/distro/distros.json
  # shellcheck disable=SC2016 # JavaScript, not shell
  node -e '
    const fs = require("node:fs"), crypto = require("node:crypto");
    const j = JSON.parse(fs.readFileSync("vendor/build/distro/distros.json", "utf8"));
    const want = Number(/^#define KW_ABI_VERSION (\d+)$/m.exec(fs.readFileSync("include/kw_emu.h", "utf8"))[1]);
    const fail = (m) => { console.error(`distros.json: ${m}`); process.exit(1); };
    if (j.abi !== want) fail(`abi ${j.abi}, include/kw_emu.h has ${want}`);
    if (!j.base) fail("no base id");
    const names = j.distros.map((d) => d.name).sort().join(",");
    if (names !== "alpine,debian") fail(`distros ${names}, expected alpine,debian`);
    for (const d of j.distros) {
      if (!/^[a-z0-9]+\.erofs$/.test(d.file)) fail(`${d.name}: ${d.file} is not an erofs image`);
      const b = fs.readFileSync(`vendor/build/distro/${d.file}`);
      const sum = crypto.createHash("sha256").update(b).digest("hex");
      if (b.length !== d.size || sum !== d.sha256) fail(`${d.file}: ${b.length} bytes, ${sum}`);
      if (!d.image) fail(`${d.name}: no image id`);
    }
    console.log(`ok: abi ${j.abi}, ${j.base}, ${j.distros.map((d) => `${d.file} ${d.image}`).join(", ")}`);
  '
}

check_kwtest() {
  local log="$WORK_DIR/$1"
  shift
  node js/cli.ts "$@" --initrd base-test \
    --append "console=hvc0 rdinit=/usr/bin/kwtest" </dev/null | tee "$log"
  grep -q 'kwtest: 0 failure(s)' "$log"
}

check_abitest() {
  local log="$WORK_DIR/$1"
  shift
  node js/cli.ts "$@" --initrd base-test \
    --append "console=hvc0 rdinit=/usr/bin/abitest" </dev/null | tee "$log"
  grep -q 'abitest: 0 failure(s)' "$log"
}

check_kpatch() {
  KPATCH_UP=vendor/build/kernel/vmlinux32.wasm \
  KPATCH_SMP=vendor/build/kernel-smp/vmlinux32.wasm \
  pnpm test:kpatch
}

check_test_distro() {
  local missing=0
  for img in alpine.erofs debian.erofs; do
    if [ ! -f "vendor/build/distro/${img}" ]; then
      echo "missing distro image: vendor/build/distro/${img}" >&2
      missing=1
    fi
  done
  pnpm test:distro
  return "$missing"
}

# Record distro build step outcomes if passed in by the workflow.
if [ -n "${DISTRO_ALPINE_STATUS:-}" ]; then
  if [ "$DISTRO_ALPINE_STATUS" = "ok" ]; then
    record_result "distro-build-alpine" "PASS" "${DISTRO_ALPINE_ELAPSED:-0s}" "ok"
  else
    record_result "distro-build-alpine" "FAIL" "${DISTRO_ALPINE_ELAPSED:-0s}" "build failed (exit ${DISTRO_ALPINE_RC:-1})"
  fi
fi

if [ -n "${DISTRO_DEBIAN_STATUS:-}" ]; then
  if [ "$DISTRO_DEBIAN_STATUS" = "ok" ]; then
    record_result "distro-build-debian" "PASS" "${DISTRO_DEBIAN_ELAPSED:-0s}" "ok"
  else
    record_result "distro-build-debian" "FAIL" "${DISTRO_DEBIAN_ELAPSED:-0s}" "build failed (exit ${DISTRO_DEBIAN_RC:-1})"
  fi
fi

if [ -n "${DISTRO_DEBIAN_APT_CACHE:-}" ]; then
  if [ "$DISTRO_DEBIAN_APT_CACHE" = "ok" ]; then
    record_result "distro-debian-apt-cache" "PASS" "0s" "ok"
  else
    record_result "distro-debian-apt-cache" "FAIL" "0s" "Debian image was built without apt cache"
  fi
fi

echo "Running testcases with CI_TEST_JOBS=${CI_TEST_JOBS}..."

# Bundle & distro structural verification.
queue_case "verify-headless-smp-patch" check_verify_headless_smp_patch
queue_case "verify-headless-cont" check_verify_headless_cont
queue_case "verify-distros-json" check_verify_distros_json

# Heavy tests queued early so they overlap with fast suites.
queue_case "test-kpatch" check_kpatch
queue_case "test-distro" check_test_distro
queue_case "kwtest-jit" check_kwtest kwtest-jit.log --timeout 600 --kernel vendor/build/bundle/unkernel.wasm
queue_case "kwtest-nojit" check_kwtest kwtest-nojit.log --timeout 900 --no-jit --kernel vendor/build/bundle/unkernel.wasm
queue_case "kwtest-smp2" check_kwtest kwtest-smp2.log --timeout 900 --smp 2 --kernel vendor/build/bundle/unkernel.wasm

# ABI tests across UP, SMP, headless, micro, and headless-smp.
queue_case "abitest-up" check_abitest abitest-up.log --timeout 300 --smp 1 --kernel vendor/build/bundle/unkernel.wasm
queue_case "abitest-smp2" check_abitest abitest-smp2.log --timeout 300 --smp 2 --kernel vendor/build/bundle/unkernel.wasm
queue_case "abitest-headless" check_abitest abitest-headless.log --timeout 300 --kernel vendor/build/bundle/unkernel-headless.wasm
queue_case "abitest-micro" check_abitest abitest-micro.log --timeout 300 --kernel vendor/build/bundle/unkernel-micro.wasm
queue_case "abitest-headless-smp2" check_abitest abitest-headless-smp2.log --timeout 300 --smp 2 --kernel vendor/build/kernel-headless-smp/vmlinux32.wasm

# Host / SDK suites.
queue_case "typecheck" pnpm typecheck
queue_case "test-jit" pnpm test:jit
queue_case "test-tty" pnpm test:tty
queue_case "test-http" pnpm test:http
queue_case "test-9p" pnpm test:9p

flush_cases

TOTAL=$((PASS_COUNT + FAIL_COUNT))

echo ""
echo "========================================"
echo "Unkernel CI Test Summary: ${PASS_COUNT}/${TOTAL} passed, ${FAIL_COUNT} failed"
echo "========================================"
for i in "${!CASE_NAMES[@]}"; do
  printf "  %-28s %-6s %-8s %s\n" "${CASE_NAMES[$i]}" "${CASE_STATUSES[$i]}" "${CASE_ELAPSED[$i]}" "${CASE_DETAILS[$i]}"
done
echo "========================================"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## Unkernel CI Test Summary (${PASS_COUNT}/${TOTAL} passed, ${FAIL_COUNT} failed)"
    echo ""
    echo "| Testcase | Status | Duration | Detail |"
    echo "| --- | --- | --- | --- |"
    for i in "${!CASE_NAMES[@]}"; do
      icon="PASS"
      if [ "${CASE_STATUSES[$i]}" != "PASS" ]; then
        icon="FAIL"
      fi
      echo "| \`${CASE_NAMES[$i]}\` | **${icon}** | ${CASE_ELAPSED[$i]} | ${CASE_DETAILS[$i]} |"
    done
    echo ""
  } >> "$GITHUB_STEP_SUMMARY"
fi

if [ "$FAIL_COUNT" -gt 0 ]; then
  echo "::error::Unkernel CI failed: ${FAIL_COUNT}/${TOTAL} testcase(s) failed: ${FAILED_CASES[*]}"
  exit 1
fi

echo "All ${PASS_COUNT}/${TOTAL} testcases passed."
