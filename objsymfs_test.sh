#!/bin/bash
set -euo pipefail

main() {
    objsymfs=${objsymfs:-./objsymfs}
    objsymfs_pid=
    objsymfs_test=${objsymfs_test:-./objsymfs_test}
    objsymfs_test_pid=
    pass_count=0
    fail_count=0
    tmp_files=()

    trap cleanup EXIT

    run_target
    mount_fs

    run_test test_reads_main
    run_test test_writes_main
    run_test test_write_seen_by_program
    run_test test_raw_mem_write
    run_test test_reads_lib
    run_test test_writes_lib
    run_test test_non_scalar_types
    run_test test_struct_type
    run_test test_mem_str0
    run_test test_module_symlinks
    run_test test_filter_sym_name
    run_test test_filter_lib_exclude
    run_test test_filter_lib_include
    run_test test_filter_no_exclude
    run_test test_filter_functions

    printf '%d passed, %d failed\n' "$pass_count" "$fail_count"
    exit $((fail_count > 0))
}

run_target() {
    test_out=$(mktemp)
    test_err=$(mktemp)
    tmp_files+=("$test_out")
    tmp_files+=("$test_err")
    "$objsymfs_test" >"$test_out" 2>"$test_err" &
    objsymfs_test_pid=$!
    wait_for_lines 1
}

wait_for_lines() {
    local num_lines=$1 i=0
    while (( i < 100 )); do
        if (( $(wc -l <"$test_out" 2>/dev/null || echo 0) >= num_lines )); then
            return 0
        fi
        sleep 0.1
        (( ++i ))
    done
    echo "wait_for_lines: timed out waiting for $num_lines" >&2
    return 1
}

mount_fs() {
    test_dir=$(mktemp -d)
    tmp_files+=("$test_dir")
    "$objsymfs" "$objsymfs_test_pid" "$test_dir" "$@" 2>/dev/null &
    objsymfs_pid=$!
    wait "$objsymfs_pid" 2>/dev/null || true
    local i=0
    while (( i < 100 )); do
        mountpoint -q "$test_dir" 2>/dev/null && return 0
        sleep 0.1
        (( ++i ))
    done
    echo "mount_fs: timed out" >&2
    return 1
}

umount_fs() {
    fusermount3 -u "$test_dir" 2>/dev/null || true
    wait "$objsymfs_pid" 2>/dev/null || true
    objsymfs_pid=
    local i=0
    while (( i < 100 )); do
        mountpoint -q "$test_dir" 2>/dev/null || return 0
        sleep 0.1
        (( ++i ))
    done
    return 1
}

run_test() {
    local test_fn=$1
    printf '\x1b[1m%s\x1b[0m\n' "$test_fn"
    "$test_fn"
    echo
}

pass() {
    printf '  \x1b[32mOK  \x1b[0m %s\n' "$1"
    (( ++pass_count ))
}

fail() {
    printf '  \x1b[31mFAIL\x1b[0m %s\n' "$1"
    (( ++fail_count ))
}

assert_eq() {
    local exp=$1 got=$2 label=$3
    test "$exp" = "$got" && pass "$label" || fail "$label: expected=$exp got=$got"
}

assert_present() {
    local sym=$1 label=$2
    if ( set +o pipefail; ls "$test_dir" 2>/dev/null | grep -Fqx "$sym" ); then
        pass "$label"
    else
        fail "$label: expected $sym in mount"
    fi
}

assert_absent() {
    local sym=$1 label=$2
    if ! ( set +o pipefail; ls "$test_dir" 2>/dev/null | grep -Fqx "$sym" ); then
        pass "$label"
    else
        fail "$label: expected $sym not in mount"
    fi
}

num_read()  {
    cat "$test_dir/$1/mem_num"
}

num_write() {
    printf '%s' "$2" >"$test_dir/$1/mem_num"
}

str0_write() {
    printf '%s' "$2" >"$test_dir/$1/mem_str0"
}

test_reads_main() {
    assert_eq 10  "$(num_read g_s8)"  'g_s8  read'
    assert_eq 20  "$(num_read g_s16)" 'g_s16 read'
    assert_eq 30  "$(num_read g_s32)" 'g_s32 read'
    assert_eq 40  "$(num_read g_s64)" 'g_s64 read'
    assert_eq 50  "$(num_read g_u8)"  'g_u8  read'
    assert_eq 60  "$(num_read g_u16)" 'g_u16 read'
    assert_eq 70  "$(num_read g_u32)" 'g_u32 read'
    assert_eq 80  "$(num_read g_u64)" 'g_u64 read'
    assert_eq 1.5 "$(num_read g_f)"   'g_f   read'
    assert_eq 2.5 "$(num_read g_d)"   'g_d   read'
}

test_writes_main() {
    num_write g_s8   -1;   assert_eq -1   "$(num_read g_s8)"  'g_s8  write'
    num_write g_s16  -2;   assert_eq -2   "$(num_read g_s16)" 'g_s16 write'
    num_write g_s32  -3;   assert_eq -3   "$(num_read g_s32)" 'g_s32 write'
    num_write g_s64  -4;   assert_eq -4   "$(num_read g_s64)" 'g_s64 write'
    num_write g_u8   200;  assert_eq 200  "$(num_read g_u8)"  'g_u8  write'
    num_write g_u16  600;  assert_eq 600  "$(num_read g_u16)" 'g_u16 write'
    num_write g_u32  700;  assert_eq 700  "$(num_read g_u32)" 'g_u32 write'
    num_write g_u64  800;  assert_eq 800  "$(num_read g_u64)" 'g_u64 write'
    num_write g_f    3.75; assert_eq 3.75 "$(num_read g_f)"   'g_f   write'
    num_write g_d    6.25; assert_eq 6.25 "$(num_read g_d)"   'g_d   write'
}

test_write_seen_by_program() {
    local before
    before=$(wc -l <"$test_out")
    num_write g_s32 9999
    wait_for_lines $(( before + 1 ))
    local val
    val=$(tail -n +"$((before + 1))" "$test_out" | grep -m1 -E '^g_s32=' | cut -d= -f2)
    assert_eq 9999 "$val" 'g_s32 write num'
}

test_raw_mem_write() {
    printf '\x2a\x00\x00\x00' >"$test_dir/g_s32/mem" # little-endian 42
    assert_eq 42 "$(num_read g_s32)" 'g_s32 write raw'
}

test_reads_lib() {
    assert_eq 1   "$(num_read l_s8)"  'l_s8  read'
    assert_eq 2   "$(num_read l_s16)" 'l_s16 read'
    assert_eq 3   "$(num_read l_s32)" 'l_s32 read'
    assert_eq 4   "$(num_read l_s64)" 'l_s64 read'
    assert_eq 5   "$(num_read l_u8)"  'l_u8  read'
    assert_eq 6   "$(num_read l_u16)" 'l_u16 read'
    assert_eq 7   "$(num_read l_u32)" 'l_u32 read'
    assert_eq 8   "$(num_read l_u64)" 'l_u64 read'
    assert_eq 1.5 "$(num_read l_f)"   'l_f   read'
    assert_eq 2.5 "$(num_read l_d)"   'l_d   read'
}

test_writes_lib() {
    num_write l_s32 99;   assert_eq 99   "$(num_read l_s32)" 'l_s32 write'
    num_write l_u64 1000; assert_eq 1000 "$(num_read l_u64)" 'l_u64 write'
    num_write l_f   3.25; assert_eq 3.25 "$(num_read l_f)"   'l_f   write'
    num_write l_d   6.25; assert_eq 6.25 "$(num_read l_d)"   'l_d   write'
}

test_non_scalar_types() {
    local ptr
    ptr=$(cat "$test_dir/l_ptr/type")
    [[ "$ptr" == *"*"* ]] \
        && pass "l_ptr/type looks like a pointer" \
        || fail "l_ptr/type does not look like a pointer: $ptr"

    local arr
    arr=$(cat "$test_dir/l_arr/type")
    [[ "$arr" == *"["* ]] \
        && pass "l_arr/type looks like an array" \
        || fail "l_arr/type does not look like an array: $arr"

    local union
    union=$(cat "$test_dir/l_union/type")
    [[ "$union" == union* ]] \
        && pass "l_union/type looks like a union" \
        || fail "l_union/type does not look like a union: $union"

    local fptr
    fptr=$(cat "$test_dir/l_fn/type")
    [[ "$fptr" == *"func"* || "$fptr" == *"*"* ]] \
        && pass "l_fn/type looks like a function pointer" \
        || fail "l_fn/type does not look like a function pointer: $fptr"
}

test_struct_type() {
    local t
    t=$(cat "$test_dir/l_obj/type")

    [[ "$t" == *"struct l_outer"* ]] \
        && pass "l_obj/type has struct name" \
        || fail "l_obj/type has no struct name: $t"

    [[ "$t" == *"l_inner"* ]] \
        && pass "l_obj/type has nested struct" \
        || fail "l_obj/type has no nested struct: $t"
}

test_mem_str0() {
    local val
    val=$(cat "$test_dir/l_str/mem_str0")
    assert_eq "hello objsymfs" "$val" "l_str read mem_str0"
}

test_module_symlinks() {
    local module

    module=$(readlink "$test_dir/g_s32/module")
    grep -Eq '^/proc/[^/]+/exe$' <<<"$module" \
        && pass "g_s32/module is /proc/<pid>/exe" \
        || fail "g_s32/module is not /proc/<pid>/exe: $module"

    module=$(readlink "$test_dir/l_s32/module")
    [[ "$module" == *.so* ]] \
        && pass "l_s32/module looks like a shared library" \
        || fail "l_s32/module does not look like a shared library: $module"
}

test_filter_sym_name() {
    umount_fs
    mount_fs -f '^g_s'
    assert_present g_s32 'g_s32 present with -f ^g_s'
    assert_absent  g_d   'g_d   absent  with -f ^g_s'
    assert_absent  l_s32 'l_s32 absent  with -f ^g_s'
}

test_filter_lib_exclude() {
    umount_fs
    mount_fs -E 'test_lib'
    assert_present g_s32 'g_s32 present with -E test_lib'
    assert_absent  l_s32 'l_s32 absent  with -E test_lib'
}

test_filter_lib_include() {
    umount_fs
    mount_fs -I 'test_lib'
    assert_present l_s32 'l_s32 present with -I test_lib'
    assert_absent  g_s32 'g_s32 absent  with -I test_lib'
}

test_filter_no_exclude() {
    umount_fs
    mount_fs -E '^$'
    assert_present g_s32 'g_s32 present with -E ^$'
    assert_present l_s32 'l_s32 present with -E ^$'
}

test_filter_functions() {
    umount_fs
    mount_fs -F
    assert_present l_print 'l_print present with -F'
    umount_fs
    mount_fs
    assert_absent  l_print 'l_print absent without -F'
}

cleanup() {
    test -n "${objsymfs_pid:-}" && { umount_fs || true; }
    kill "${objsymfs_test_pid:-}" 2>/dev/null || true
    wait "${objsymfs_test_pid:-}" 2>/dev/null || true
    rm -rf "${tmp_files[@]}"
}

main "$@"
