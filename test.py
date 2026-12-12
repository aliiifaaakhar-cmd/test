#!/usr/bin/env bash
set -Eeuo pipefail

# PFCP/Vasel Test Orchestrator
# Run this script from the project root on machine C.
# Timed scenario support is available in both two-machine and single-machine modes.
#
# Two execution modes (chosen from the main menu):
#   1) Two machines  - machine C (this one) + machine U over SSH/SCP.
#                      Assumes SSH key-based access to machine U (no interactive
#                      SSH password prompt). The same sudo password is used locally
#                      and remotely.
#   2) Single machine - C and U roles both run on this machine. No SSH/SCP: every
#                      file already lives in the local build directory, and the
#                      processes that used to run on U are started in a separate
#                      session (setsid) on this machine. Tools read/write their
#                      canonical files in build/ (shm_state/current_status_shm.json,
#                      vasel_log_c, vasel_log_u, captured_file.pcap, vasel_analysis.json,
#                      output/merged_with_cause*.json). After every batch the useful
#                      files are copied into the run directory
#                      (build/test_runs/<RUN_ID>/batches/<batch>/) and the temporary
#                      copies are removed from build/.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$SCRIPT_DIR"
BUILD_DIR="$PROJECT_ROOT/build"
OUTPUT_DIR="$BUILD_DIR/output"

# Root directory for all test-run artifacts.
# Change this one line to move test_runs somewhere else, or override it per run with:
#   PFCP_TEST_RUNS_DIR=/some/other/path ./test_orchestrator.sh
TEST_RUNS_DIR="${PFCP_TEST_RUNS_DIR:-/home/user/extra_disk/test_runs}"

RUN_ID="$(date +%Y%m%d_%H%M%S)"
RUN_DIR="$TEST_RUNS_DIR/$RUN_ID"
WORK_DIR="$RUN_DIR/work"
BATCH_DIR="$RUN_DIR/batches"
REPORT_DIR="$RUN_DIR"
LOG_DIR="$RUN_DIR/logs"
# Persistent connection defaults. Sudo is intentionally never persisted.
CONFIG_FILE="${PFCP_ORCHESTRATOR_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/pfcp-test-orchestrator/config}"
DEFAULT_U_IP="${U_IP:-172.30.104.163}"
DEFAULT_REMOTE_USER="${REMOTE_USER:-$USER}"
DEFAULT_REMOTE_PROJECT_ROOT="${REMOTE_PROJECT_ROOT:-}"
DEFAULT_DELAY_SEC="1"
DEFAULT_MAX_BATCH="1000"
DEFAULT_MIN_BATCH="100"
DEFAULT_SEED=""
DEFAULT_HORMOZ_OPTION3_DELAY="30"
DEFAULT_CAPTURE_STOP_DELAY="30"

REMOTE_USER="$DEFAULT_REMOTE_USER"
REMOTE_PROJECT_ROOT="$DEFAULT_REMOTE_PROJECT_ROOT"
REMOTE_ROOT_BUILD=""
U_IP="$DEFAULT_U_IP"
SUDO_PASS=""
SCENARIO=""
EST_TOTAL=0
MOD_TOTAL=0
DEL_TOTAL=0
MAX_BATCH="$DEFAULT_MAX_BATCH"
MIN_BATCH="$DEFAULT_MIN_BATCH"
SEED="$DEFAULT_SEED"
DELAY_SEC="$DEFAULT_DELAY_SEC"
HORMOZ_OPTION3_DELAY="$DEFAULT_HORMOZ_OPTION3_DELAY"
CAPTURE_STOP_DELAY="$DEFAULT_CAPTURE_STOP_DELAY"
KEEP_ARTIFACTS=1
AUTO_CONFIRM=0

# Isolated paired performance comparison (main-menu option 4).
PERFORMANCE_MODE=0
PERF_ROOT=""
PERF_SESSION_ID=""
PERF_ROUNDS=0
PERF_PLAN_SOURCE=""
PERF_MANUAL_SOURCE=""
PERF_CONFIG_DIR=""
PERF_LAST_RUN_DIR=""
NREP_ROOT=""
NREP_SESSION_ID=""
NREP_ROUNDS=0

# External License Server mode: the server is started manually by the operator.
# Only the two client_loader instances are managed by this orchestrator.
EXT_ACTIVE=0
# Option 6: run product .so via vasel_loader (no License Server / client_loader).
SO_ACTIVE=0
VASEL_SO_PATH="${PFCP_VASEL_SO_PATH:-/home/user/licensing/licensing_git/licensing/assets/product/libvaselso.so}"
REMOTE_VASEL_SO_PATH="${PFCP_REMOTE_VASEL_SO_PATH:-}"
VASEL_SO_LOADER="${PFCP_VASEL_LOADER:-}"
REMOTE_VASEL_SO_LOADER="${PFCP_REMOTE_VASEL_LOADER:-}"
LICENSE_SERVER_IP="${LICENSE_SERVER_IP:-172.30.104.170}"
LICENSE_SERVER_PORT="${LICENSE_SERVER_PORT:-4444}"
LICENSE_ACTIVATION_CODE="${LICENSE_ACTIVATION_CODE:-ACT-2026-9981}"
# Licensing project directory (default on both machines: ~/licensing/licensing_git/licensing).
# On machines C and U the loader lives inside the project dir:
#   <project dir>/build/src/client_loader
# i.e. /home/<user>/licensing/licensing_git/licensing/build/src/client_loader
# (the License Server machine has its own tree: licensing_git/build/src/license_server)
# Override the full path of the loader with PFCP_CLIENT_LOADER / PFCP_REMOTE_CLIENT_LOADER.
CLIENT_DIR="${PFCP_CLIENT_DIR:-$HOME/licensing/licensing_git/licensing}"
REMOTE_CLIENT_DIR="${PFCP_REMOTE_CLIENT_DIR:-/home/${DEFAULT_REMOTE_USER}/licensing/licensing_git/licensing}"
CLIENT_LOADER_REL="build/src/client_loader"
CLIENT_LOADER="${PFCP_CLIENT_LOADER:-}"
REMOTE_CLIENT_LOADER="${PFCP_REMOTE_CLIENT_LOADER:-}"
LOCAL_LOADER_PID=""
LOCAL_U_LOADER_PID=""
REMOTE_LOADER_PID=""
REMOTE_LOADER_LOG=""
REMOTE_HORMOZU_LOG=""

# Execution mode: "two" (C + U over SSH) or "single" (everything on this machine).
RUN_MODE="two"

# BPF filter used by tcpdump in each mode.
TCPDUMP_FILTER='udp port 8805'
SINGLE_TCPDUMP_FILTER='udp and (src port 8804 or dst port 8804 or src port 8805 or dst port 8805)'

# up-pfcp-verify network settings. In single-machine mode both PFCP ports are
# reachable locally; in two-machine mode verification uses the 8805 path.
UP_PFCP_VERIFY_RESPONSE_TIMEOUT='1.0'
UP_PFCP_VERIFY_FLAGS_TWO="--response-timeout ${UP_PFCP_VERIFY_RESPONSE_TIMEOUT} --pfcp-ports 8805"
UP_PFCP_VERIFY_FLAGS_SINGLE="--response-timeout ${UP_PFCP_VERIFY_RESPONSE_TIMEOUT} --pfcp-ports 8804,8805"

# Single-machine mode only.
# Config file used by the U-role vasel_runner (the C-role one uses its default config).
SINGLE_U_VASEL_CONFIG="/etc/vasel/vasel-u.json"
# Licensed External single-machine mode uses two client_loader instances with
# distinct VASEL configurations and LIC_INSTANCE_ID values.
SINGLE_C_CLIENT_CONFIG="/etc/vasel/vasel.json"
SINGLE_U_CLIENT_CONFIG="/etc/vasel/vasel-u.json"
# Both VASEL instances log to the same /var/log/syslog on a single machine. These
# grep patterns split the syslog lines into vasel_log_c / vasel_log_u
# (grep -E syntax, no double quotes).
SINGLE_LOG_PATTERN_C="vaselc"
SINGLE_LOG_PATTERN_U="vaselu"

# Single machine: pause (seconds) between starting C-role VASEL, U-role VASEL and
# hormozu-mock-v2, so they never initialise the shared /dev/shm at the same moment.
SINGLE_STARTUP_DELAY=5
SINGLE_U_VASEL_PATTERN="vasel_runner --config_path $SINGLE_U_VASEL_CONFIG"
SINGLE_HORMOZU_PATTERN="hormozu-mock-v2 0"

# Canonical working files used by the tools in single-machine mode. They are temporary:
# after each batch they are copied into the batch directory and removed from here.
SINGLE_SHM_DIR="$BUILD_DIR/shm_state"
SINGLE_SHM_JSON="$SINGLE_SHM_DIR/current_status_shm.json"
SINGLE_LOG_C="$BUILD_DIR/vasel_log_c"
SINGLE_LOG_U="$BUILD_DIR/vasel_log_u"
SINGLE_PCAP="$BUILD_DIR/captured_file.pcap"
SINGLE_ANALYSIS="$BUILD_DIR/vasel_analysis.json"

LOCAL_VASEL_PID=""
REMOTE_VASEL_PID=""
REMOTE_HORMOZU_PID=""
# Standard two-machine mode: pause (seconds) after each process start on C / U, and one
# extra settle time once everything is up (VASEL C <-> VASEL U <-> hormozu-mock-v2 need a
# moment to see each other before the first request is sent). Remote process logs are
# kept on U and copied into $LOG_DIR when the run ends.
TWO_STARTUP_DELAY="${PFCP_TWO_STARTUP_DELAY:-5}"
STARTUP_SETTLE_SEC="${PFCP_STARTUP_SETTLE_SEC:-10}"
REMOTE_STD_LOG_VASEL=""
REMOTE_STD_LOG_HORMOZU=""
REMOTE_TAIL_PID=""
LOCAL_TAIL_PID=""
LOCAL_TCPDUMP_PID=""
LOCAL_TIMED_HORMOZC_PID=""
LOCAL_BATCH_HORMOZC_PID=""
TIMED_HORMOZC_FD=""

SHM_SNAPSHOT_JSON=""
SHM_SNAPSHOT_MERGED_JSON=""

EST_OFFSET=0
MOD_OFFSET=0
DEL_OFFSET=0
BATCH_NO=0

# Menu navigation: set to 1 by a "b) Back" choice inside a dialog that is not a menu loop of
# its own (scenario menu, timing menu, ...), so that the caller can return to the menu above.
NAV_BACK=0

# Licensing mode (see the "Licensing mode" section near the end of the file).
LIC_ACTIVE=0
LIC_CONFIG_PATH=""
LIC_FLAGS=()
LIC_VARIANT_FLAGS=()
LIC_REPEATS=3
# 1 = the requests (session_agent batch inputs) are generated once, in the first run of the
# sweep (baseline, repetition 1), and replayed unchanged in every later run.
# 0 = new requests are generated in every run (original behaviour).
LIC_FIXED_REQUESTS=0
LIC_FIXED_DIR=""
LIC_ID=""
LIC_DIR=""
LIC_RESULTS=""
LIC_STARTED=""
LIC_RUN_STATE=""
LIC_CMAKE_FILE="$PROJECT_ROOT/CMakeLists.txt"
LIC_CMAKE_BACKUP=""
LIC_REMOTE_CMAKE_BACKUP=""
LIC_LAST_BUILD_SECONDS="NA"
LIC_LAST_BINSIZES="NA"
# One TSV line of metrics (12 fields, see lic_run_metrics): all NA.
LIC_NA_METRICS=$'NA\tNA\tNA\tNA\tNA\tNA\tNA\tNA\tNA\tNA\tNA\tNA'
# pps window (seconds). Only PFCP messages of type 50..55 that were exchanged in the first
# LIC_PPS_WINDOW seconds after the first such message of a capture are used. The first
# retransmission happens after ~10 s, so nothing inside the window can be a retry.
LIC_PPS_WINDOW="${LIC_PPS_WINDOW:-8}"
# 1 = flags such as -static / -Wl,... / -flto are also added with target_link_options.
LIC_ALSO_LINK="${LIC_ALSO_LINK:-1}"
# Pause (seconds) between two test runs of the licensing sweep.
LIC_COOLDOWN="${LIC_COOLDOWN:-5}"
LIC_BUILD_JOBS="${LIC_BUILD_JOBS:-$(nproc 2>/dev/null || echo 4)}"
# Extra arguments for "cmake -S -B" (e.g. -DCMAKE_BUILD_TYPE=Release). Normally empty: the
# existing CMakeCache.txt of build/ keeps the options the project was configured with.
LIC_CMAKE_EXTRA_ARGS="${LIC_CMAKE_EXTRA_ARGS:-}"

log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }
warn() { printf '\033[1;33mWARNING:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# Resolve the client_loader binary on C and U from the project directories (unless they
# were given explicitly through PFCP_CLIENT_LOADER / PFCP_REMOTE_CLIENT_LOADER).
resolve_client_loaders() {
    CLIENT_LOADER="${PFCP_CLIENT_LOADER:-$CLIENT_DIR/$CLIENT_LOADER_REL}"
    REMOTE_CLIENT_LOADER="${PFCP_REMOTE_CLIENT_LOADER:-$REMOTE_CLIENT_DIR/$CLIENT_LOADER_REL}"
}

resolve_vasel_so_paths() {
    VASEL_SO_PATH="${PFCP_VASEL_SO_PATH:-$VASEL_SO_PATH}"
    if [[ -z "${REMOTE_VASEL_SO_PATH:-}" ]]; then
        REMOTE_VASEL_SO_PATH="${PFCP_REMOTE_VASEL_SO_PATH:-$REMOTE_CLIENT_DIR/assets/product/libvaselso.so}"
    fi
    if [[ -z "${VASEL_SO_LOADER:-}" || ! -x "${VASEL_SO_LOADER:-}" ]]; then
        if [[ -n "${PFCP_VASEL_LOADER:-}" && -x "${PFCP_VASEL_LOADER}" ]]; then
            VASEL_SO_LOADER="$PFCP_VASEL_LOADER"
        elif [[ -x "$BUILD_DIR/vasel_loader" ]]; then
            VASEL_SO_LOADER="$BUILD_DIR/vasel_loader"
        elif [[ -x "$CLIENT_DIR/build/utils/vasel_loader" ]]; then
            VASEL_SO_LOADER="$CLIENT_DIR/build/utils/vasel_loader"
        elif command -v vasel_loader >/dev/null 2>&1; then
            VASEL_SO_LOADER="$(command -v vasel_loader)"
        else
            VASEL_SO_LOADER="$BUILD_DIR/vasel_loader"
        fi
    fi
    if [[ -z "${REMOTE_VASEL_SO_LOADER:-}" ]]; then
        if [[ -n "${PFCP_REMOTE_VASEL_LOADER:-}" ]]; then
            REMOTE_VASEL_SO_LOADER="$PFCP_REMOTE_VASEL_LOADER"
        else
            REMOTE_VASEL_SO_LOADER="$REMOTE_ROOT_BUILD/vasel_loader"
        fi
    fi
}

# Reference only: the License Server is started manually by the operator, from the
# licensing_git directory on the License Server machine.
print_license_server_hint() {
    cat >&2 <<HINT
Start the License Server manually, for example:
  cd $(dirname "$CLIENT_DIR") && ./build/src/license_server \\
    --product ./assets/product/libvaselso.so \\
    --lib ./assets/product/libvasel.so.0 \\
    --lib ./assets/product/libfmt.so.7 \\
    --lib ./assets/product/libprotobuf.so.23 \\
    --lib ./assets/product/libperiodic-logger.so.0.1.0~rc.1 \\
    --lib ./assets/product/libpfcp_utils.so.0 \\
    --lib ./assets/product/libspdlog.so.1 \\
    --activation-code $LICENSE_ACTIVATION_CODE \\
    --bind 0.0.0.0 --port $LICENSE_SERVER_PORT \\
    --master-priv ./keys/server_master_priv.pem \\
    --max-clients 2 --max-sessions 2
HINT
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

# Wait until no vasel_runner / hormozu-mock-v2 / client_loader is left on THIS machine.
# Returns 0 when all are gone, 1 on timeout. Used so that the next round never starts
# while the previous round's processes are still shutting down.
wait_local_procs_gone() {
    local timeout="${1:-90}" i
    for (( i=0; i<timeout; i++ )); do
        if ! { pgrep -x vasel_runner; pgrep -x vasel_loader; pgrep -f '[h]ormozu-mock-v2'; pgrep -f '[c]lient_loader'; } >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

cleanup() {
    set +e
    log "Cleaning up running processes..."
    if [[ -n "${LOCAL_TAIL_PID:-}" ]]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -TERM -- "-$LOCAL_TAIL_PID" >/dev/null 2>&1 || \
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -TERM "$LOCAL_TAIL_PID" >/dev/null 2>&1 || true
        LOCAL_TAIL_PID=""
    fi
    if [[ -n "${LOCAL_TCPDUMP_PID:-}" ]]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -INT "$LOCAL_TCPDUMP_PID" >/dev/null 2>&1 || true
        LOCAL_TCPDUMP_PID=""
    fi
    if [[ -n "${LOCAL_BATCH_HORMOZC_PID:-}" ]]; then
        if (( ${EXT_ACTIVE:-0} )); then
            local_sudo "kill -TERM '$LOCAL_BATCH_HORMOZC_PID' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
        else
            kill -TERM "$LOCAL_BATCH_HORMOZC_PID" >/dev/null 2>&1 || true
            wait "$LOCAL_BATCH_HORMOZC_PID" >/dev/null 2>&1 || true
        fi
        LOCAL_BATCH_HORMOZC_PID=""
    fi
    if [[ -n "${LOCAL_TIMED_HORMOZC_PID:-}" ]]; then
        if (( ${EXT_ACTIVE:-0} )); then
            local_sudo "kill -TERM '$LOCAL_TIMED_HORMOZC_PID' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
        else
            kill -TERM "$LOCAL_TIMED_HORMOZC_PID" >/dev/null 2>&1 || true
            wait "$LOCAL_TIMED_HORMOZC_PID" >/dev/null 2>&1 || true
        fi
        LOCAL_TIMED_HORMOZC_PID=""
    fi
    if [[ -n "${TIMED_HORMOZC_FD:-}" ]]; then
        exec {TIMED_HORMOZC_FD}>&- 2>/dev/null || true
        TIMED_HORMOZC_FD=""
    fi
    stop_u_tail
    if [[ -n "${LOCAL_VASEL_PID:-}" ]]; then
        kill -INT "$LOCAL_VASEL_PID" >/dev/null 2>&1 || kill -TERM "$LOCAL_VASEL_PID" >/dev/null 2>&1 || true
        wait "$LOCAL_VASEL_PID" >/dev/null 2>&1 || true
        LOCAL_VASEL_PID=""
    fi
    local std_h_pid="${REMOTE_HORMOZU_PID:-}" std_v_pid="${REMOTE_VASEL_PID:-}"
    if (( ! ${EXT_ACTIVE:-0} )) && [[ "$RUN_MODE" == "two" && -n "${LOG_DIR:-}" && -d "${LOG_DIR:-}" ]]; then
        if [[ -n "${REMOTE_STD_LOG_VASEL:-}" ]]; then
            remote_cmd "cat '$REMOTE_STD_LOG_VASEL' 2>/dev/null || true" > "$LOG_DIR/vasel_runner_u.log" 2>/dev/null || true
        fi
        if [[ -n "${REMOTE_STD_LOG_HORMOZU:-}" ]]; then
            remote_cmd "cat '$REMOTE_STD_LOG_HORMOZU' 2>/dev/null || true" > "$LOG_DIR/hormozu_mock_u.log" 2>/dev/null || true
        fi
        REMOTE_STD_LOG_VASEL=""
        REMOTE_STD_LOG_HORMOZU=""
    fi
    if [[ -n "${REMOTE_HORMOZU_PID:-}" ]]; then
        if (( ${EXT_ACTIVE:-0} )); then
            # Licensed External: hormozu-mock-v2 was started as root.
            remote_sudo "kill -TERM '$REMOTE_HORMOZU_PID' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
        else
            # Standard mode: preserve the original unprivileged behavior.
            remote_cmd "kill -TERM '$REMOTE_HORMOZU_PID' >/dev/null 2>&1 || true"
        fi
        REMOTE_HORMOZU_PID=""
    fi
    # In single-machine Licensed External mode REMOTE_HORMOZU_LOG is actually a
    # local file already written directly by the root-started mock. Do not run
    # `cat > same-file` through remote_cmd: its output redirection happens as the
    # unprivileged caller and fails when the file is root-owned (or truncates it).
    # In two-machine mode, retain the original remote log collection behavior.
    if (( ${EXT_ACTIVE:-0} )) && [[ "${RUN_MODE:-}" == "two" ]] \
        && [[ -n "${REMOTE_HORMOZU_LOG:-}" && -n "${LOG_DIR:-}" && -d "$LOG_DIR" ]]; then
        remote_cmd "cat '$REMOTE_HORMOZU_LOG' 2>/dev/null || true" > "$LOG_DIR/hormozu_mock_u.log" 2>/dev/null || true
    fi
    if [[ -n "${REMOTE_VASEL_PID:-}" ]]; then
        remote_cmd "kill -INT '$REMOTE_VASEL_PID' >/dev/null 2>&1 || kill -TERM '$REMOTE_VASEL_PID' >/dev/null 2>&1 || true"
        REMOTE_VASEL_PID=""
    fi
    # Standard two-machine mode: wait until the U-side processes are really gone (KILL after
    # 15 s), so the next run never starts while the old ones are still shutting down.
    if (( ! ${EXT_ACTIVE:-0} )) && [[ "$RUN_MODE" == "two" ]]; then
        local wp
        for wp in "$std_h_pid" "$std_v_pid"; do
            [[ "$wp" =~ ^[0-9]+$ ]] || continue
            remote_cmd "for i in \$(seq 1 15); do kill -0 $wp 2>/dev/null || exit 0; sleep 1; done; kill -KILL $wp 2>/dev/null; exit 0" >/dev/null 2>&1 || true
        done
    fi
    # In Licensed External mode, client_loader owns the licensed product process.
    # Stop only the exact PIDs started by this run; never pkill a loader globally.
    if [[ -n "${LOCAL_LOADER_PID:-}" ]]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -TERM "$LOCAL_LOADER_PID" >/dev/null 2>&1 || true
        LOCAL_LOADER_PID=""
    fi
    if [[ -n "${LOCAL_U_LOADER_PID:-}" ]]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -TERM "$LOCAL_U_LOADER_PID" >/dev/null 2>&1 || true
        LOCAL_U_LOADER_PID=""
    fi
    # client_loader exits quickly on SIGTERM, but the vasel_runner it started keeps shutting
    # down for a while (longer with many active sessions). Wait for it here, otherwise the
    # next round finds "leftover" processes. Single mode: every vasel_runner on this machine
    # belongs to this test, so a name based wait/KILL fallback is safe.
    if (( ${EXT_ACTIVE:-0} )) && [[ "${RUN_MODE:-}" == "single" ]]; then
        log "Waiting for licensed VASEL processes to exit (up to 90s)..."
        if wait_local_procs_gone 90; then
            log "All licensed VASEL processes have exited."
        else
            warn "Processes still alive after 90s, sending SIGKILL."
            printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -KILL -x vasel_runner >/dev/null 2>&1 || true
            printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -KILL -f '[h]ormozu-mock-v2' >/dev/null 2>&1 || true
            printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -KILL -f '[c]lient_loader' >/dev/null 2>&1 || true
            sleep 1
        fi
    fi
    if [[ -n "${REMOTE_LOADER_PID:-}" ]]; then
        if [[ -n "${REMOTE_LOADER_LOG:-}" && -d "$LOG_DIR" ]]; then
            remote_sudo "cat '$REMOTE_LOADER_LOG' 2>/dev/null || true" > "$LOG_DIR/client_loader_u.log" 2>/dev/null || true
        fi
        remote_sudo "kill -TERM '$REMOTE_LOADER_PID' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
        # Wait (max 90s, then KILL) until the U-side loader and its vasel_runner are gone.
        remote_sudo "for i in \$(seq 1 90); do pgrep -x vasel_runner >/dev/null 2>&1 || pgrep -f '[c]lient_loader' >/dev/null 2>&1 || exit 0; sleep 1; done; pkill -KILL -x vasel_runner; pkill -KILL -f '[c]lient_loader'; exit 0" >/dev/null 2>&1 || true
        REMOTE_LOADER_PID=""
    fi
}


# on_exit: stop everything, restore CMakeLists.txt if licensing mode patched it, and mark an
# unfinished licensing run as aborted. INT/TERM turn into a normal exit so that a
# Ctrl-C really stops the script (and therefore the whole licensing sweep).
on_exit() {
    cleanup
    set +e
    lic_abort_finalize
    lic_restore_cmake
}
on_signal() {
    trap - INT TERM
    exit "$1"
}
trap on_exit EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

# cleanup() is also used to stop everything at the end of a test run. It disables
# errexit (set +e), so this wrapper restores the previous errexit state.
finish_processes() {
    local errexit_was_set=0
    [[ $- == *e* ]] && errexit_was_set=1
    cleanup
    if (( errexit_was_set )); then set -e; fi
    return 0
}

# Stop the "U" syslog tail. The tail is started under sudo (root-owned) in its own
# session, so it must be killed with sudo, as a whole process group.
stop_u_tail() {
    [[ -n "${REMOTE_TAIL_PID:-}" ]] || return 0
    if [[ "$RUN_MODE" == "single" ]]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -TERM -- "-$REMOTE_TAIL_PID" >/dev/null 2>&1 || \
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -TERM "$REMOTE_TAIL_PID" >/dev/null 2>&1 || true
    else
        remote_sudo "kill -TERM -- -$REMOTE_TAIL_PID >/dev/null 2>&1 || kill -TERM $REMOTE_TAIL_PID >/dev/null 2>&1 || true"
    fi
    REMOTE_TAIL_PID=""
}

# Run a command on U. Licensed External executes remote operational commands as root.
# Other modes preserve their original user-level behavior.
remote_cmd() {
    local cmd="$1"
    # Licensed External: run every remote operational command as root.
    # Standard mode retains the original unprivileged SSH behavior.
    if (( ${EXT_ACTIVE:-0} )); then
        remote_sudo "$cmd"
        return $?
    fi
    if [[ "$RUN_MODE" == "single" ]]; then
        bash -lc "$cmd" </dev/null
    else
        ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE_USER@$U_IP" "bash -lc $(printf '%q' "$cmd")"
    fi
}

remote_sudo() {
    local cmd="$1"
    if [[ "$RUN_MODE" == "single" ]]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' bash -lc "$cmd"
    else
        local qcmd
        printf -v qcmd '%q' "$cmd"
        printf '%s\n' "$SUDO_PASS" | ssh -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE_USER@$U_IP" \
            "sudo -S -p '' bash -lc $qcmd"
    fi
}

local_sudo() {
    local cmd="$1"
    local qcmd
    printf -v qcmd '%q' "$cmd"
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' bash -lc "$cmd"
}

# Run local operational commands as root only in Licensed External mode.
# The orchestrator's own file-copy/log bookkeeping remains under the user account.
local_exec() {
    local cmd="$1"
    if (( ${EXT_ACTIVE:-0} )); then
        local_sudo "$cmd"
    else
        bash -lc "$cmd"
    fi
}

# The licensed client_loader creates vaselcp_queue_* as root (mode 0644).
# Run the CP mock as root only in Licensed External mode.
local_hormoz_alive() {
    local pid="$1"
    if (( ${EXT_ACTIVE:-0} )); then
        local_sudo "kill -0 '$pid' >/dev/null 2>&1" >/dev/null 2>&1
    else
        kill -0 "$pid" >/dev/null 2>&1
    fi
}

local_hormoz_stop() {
    local pid="$1"
    if (( ${EXT_ACTIVE:-0} )); then
        local_sudo "kill -TERM '$pid' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    else
        kill -TERM "$pid" >/dev/null 2>&1 || true
    fi
}

# Launch detached so sudo's password pipe is separate from the mock's FIFO.
# The PID printed here is the actual mock PID (nohup execs the target process).
start_root_hormozc_mock() {
    local fifo="$1" mock_log="$2" launch_cmd pid_output pid
    printf -v launch_cmd 'cd %q || exit 1; nohup ./hormozc-mock-v3 < %q > %q 2>&1 & echo $!' \
        "$BUILD_DIR" "$fifo" "$mock_log"
    pid_output="$(local_sudo "$launch_cmd")" || return 1
    pid="$(printf '%s\n' "$pid_output" | tail -n 1)"
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    printf '%s\n' "$pid"
}

# ---- Single-machine helpers (never used in two-machine mode) -------------------------

# Copy SRC to DST. Falls back to sudo (e.g. root-owned pcap) and fixes ownership.
# Returns 0 on success, 1 if the source does not exist or could not be copied.
single_collect() {
    local src="$1" dst="$2"
    [[ -f "$src" ]] || return 1
    if cp -f -- "$src" "$dst" 2>/dev/null; then
        return 0
    fi
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' cp -f -- "$src" "$dst" >/dev/null 2>&1 || return 1
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' chown "$(id -u):$(id -g)" "$dst" >/dev/null 2>&1 || true
    return 0
}

single_remove() {
    local f
    for f in "$@"; do
        [[ -e "$f" ]] || continue
        rm -f -- "$f" 2>/dev/null \
            || printf '%s\n' "$SUDO_PASS" | sudo -S -p '' rm -f -- "$f" >/dev/null 2>&1 \
            || true
    done
}

# Remove the temporary working files of a batch from build/ (all of them are
# regenerated by the next batch, the script already deleted them before generating).
single_cleanup_build() {
    single_remove \
        "$OUTPUT_DIR/merged_output.json" \
        "$OUTPUT_DIR/merged_output_establishment_snapshot.json" \
        "$OUTPUT_DIR/merged_output_2.json" \
        "$OUTPUT_DIR/merged_output_deletion.json" \
        "$OUTPUT_DIR/merged_with_cause.json" \
        "$OUTPUT_DIR/merged_with_cause_modification.json" \
        "$OUTPUT_DIR/merged_with_cause_deletion.json" \
        "$OUTPUT_DIR/timed_requests_sent_requests.json" \
        "$OUTPUT_DIR/timed_requests.json" \
        "$OUTPUT_DIR/timed_requests_final_state.json" \
        "$BUILD_DIR/current_status_shm.json" \
        "$BUILD_DIR/current_status_shm_merge_with_pgwc_teid.json" \
        "$SINGLE_SHM_DIR/current_status_shm_merge_with_pgwc_teid.json" \
        "$SINGLE_SHM_JSON" \
        "$SINGLE_ANALYSIS" \
        "$SINGLE_LOG_C" \
        "$SINGLE_LOG_U" \
        "$SINGLE_PCAP"
}

validate_positive_int() {
    [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 > 0 ))
}

validate_nonnegative_int() {
    [[ "$1" =~ ^[0-9]+$ ]]
}

batch_total_feasible() {
    local total="$1" min_batch="$2" max_batch="$3"
    (( total == 0 )) && return 0
    (( total >= min_batch )) || return 1
    local min_batches=$(( (total + max_batch - 1) / max_batch ))
    local max_batches=$(( total / min_batch ))
    (( min_batches <= max_batches ))
}

# Fresh state for every test run, so several runs in one session never share a run
# directory, batch counter or establishment offsets.
init_run_state() {
    # Optional arguments (used by licensing mode): run id and run directory.
    RUN_ID="${1:-$(date +%Y%m%d_%H%M%S)}"
    RUN_DIR="${2:-$TEST_RUNS_DIR/$RUN_ID}"
    WORK_DIR="$RUN_DIR/work"
    BATCH_DIR="$RUN_DIR/batches"
    REPORT_DIR="$RUN_DIR"
    LOG_DIR="$RUN_DIR/logs"

    EST_OFFSET=0
    MOD_OFFSET=0
    DEL_OFFSET=0
    BATCH_NO=0
    SHM_SNAPSHOT_JSON=""
    SHM_SNAPSHOT_MERGED_JSON=""

    if [[ "$RUN_MODE" == "single" ]]; then
        TCPDUMP_FILTER="$SINGLE_TCPDUMP_FILTER"
    else
        TCPDUMP_FILTER='udp port 8805'
    fi
}

make_run_dirs() {
    mkdir -p "$WORK_DIR" "$BATCH_DIR" "$REPORT_DIR" "$LOG_DIR"
    mkdir -p "$RUN_DIR/remote"
}

setup_remote_root() {
    if [[ "$RUN_MODE" == "single" ]]; then
        # Single machine: the "U" project and build directories are the local ones.
        REMOTE_PROJECT_ROOT="$PROJECT_ROOT"
        REMOTE_ROOT_BUILD="$BUILD_DIR"
        return 0
    fi
    if [[ -z "$REMOTE_PROJECT_ROOT" ]]; then
        local base="$(basename "$PROJECT_ROOT")"
        local parent="$(dirname "$PROJECT_ROOT")"
        if [[ "$parent" == /home/* ]]; then
            local rel="${parent#/home/}"
            rel="${rel#*/}"
            REMOTE_PROJECT_ROOT="/home/$REMOTE_USER/$rel/$base"
        else
            REMOTE_PROJECT_ROOT="$PROJECT_ROOT"
        fi
    fi
    REMOTE_ROOT_BUILD="$REMOTE_PROJECT_ROOT/build"
}

preflight() {
    if [[ "$RUN_MODE" == "two" ]]; then
        require_cmd ssh
        require_cmd scp
    fi
    require_cmd tcpdump
    require_cmd cmake
    require_cmd awk
    require_cmd sed
    require_cmd grep
    require_cmd wc
    require_cmd timeout
    require_cmd python3

    [[ -x "$BUILD_DIR/session_agent" ]] || die "Missing $BUILD_DIR/session_agent. Build the project first or run the script where the project root is correct."
    [[ -x "$BUILD_DIR/hormozc-mock-v3" ]] || die "Missing $BUILD_DIR/hormozc-mock-v3."
    if (( EXT_ACTIVE )); then
        resolve_client_loaders
        [[ -d "$CLIENT_DIR" ]] || die "Missing local licensing directory: $CLIENT_DIR"
        [[ -x "$CLIENT_LOADER" ]] || die "Missing executable client loader: $CLIENT_LOADER"
        if [[ "$RUN_MODE" == "two" ]]; then
            ssh -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE_USER@$U_IP" 'true' \
                || die "SSH key-based access to $REMOTE_USER@$U_IP is not working (the remote checks below need it). Fix it with: ssh-copy-id $REMOTE_USER@$U_IP   (run on this machine, then test: ssh $REMOTE_USER@$U_IP true)"
            [[ -n "$REMOTE_CLIENT_DIR" ]] || die "Remote client directory is not configured."
            remote_cmd "test -d '$REMOTE_CLIENT_DIR'" || die "Missing remote licensing directory: $REMOTE_CLIENT_DIR"
            remote_cmd "test -x '$REMOTE_CLIENT_LOADER'" || die "Missing executable remote client loader: $REMOTE_CLIENT_LOADER"
        else
            [[ -e "$SINGLE_C_CLIENT_CONFIG" ]] || warn "C-role client config not found: $SINGLE_C_CLIENT_CONFIG"
            [[ -e "$SINGLE_U_CLIENT_CONFIG" ]] || warn "U-role client config not found: $SINGLE_U_CLIENT_CONFIG"
            LICENSE_SERVER_IP="127.0.0.1"
        fi
        timeout 3 bash -c "</dev/tcp/$LICENSE_SERVER_IP/$LICENSE_SERVER_PORT" 2>/dev/null \
            || { print_license_server_hint; die "License Server is not reachable at $LICENSE_SERVER_IP:$LICENSE_SERVER_PORT. Start it manually before running this mode."; }
    else
        [[ -x "$BUILD_DIR/vasel_runner" ]] || die "Missing $BUILD_DIR/vasel_runner."
    fi
    if [[ "$RUN_MODE" == "single" ]]; then
        # Everything that used to live in U's build directory must exist locally.
        local bin
        for bin in hormozu-mock-v2 vasel_log_analyzer up-pfcp-verify dump_shm_to_json current_status_shm_merge; do
            [[ -x "$BUILD_DIR/$bin" ]] || die "Missing $BUILD_DIR/$bin (required in single-machine mode)."
        done
        [[ -e "$SINGLE_U_VASEL_CONFIG" ]] || warn "U-role VASEL config not found: $SINGLE_U_VASEL_CONFIG"
        return 0
    fi

    [[ -x "$BUILD_DIR/up-pfcp-verify" ]] || warn "up-pfcp-verify not found yet; the build step must create it."

    ssh -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE_USER@$U_IP" 'true' \
        || die "SSH key-based access to $REMOTE_USER@$U_IP is not working. Configure SSH keys first."
}

load_connection_defaults() {
    if [[ -f "$CONFIG_FILE" ]]; then
        local key value
        while IFS='=' read -r key value; do
            case "$key" in
                U_IP) DEFAULT_U_IP="$value" ;;
                REMOTE_USER) DEFAULT_REMOTE_USER="$value" ;;
                REMOTE_PROJECT_ROOT) DEFAULT_REMOTE_PROJECT_ROOT="$value" ;;
                DELAY_SEC) DEFAULT_DELAY_SEC="$value" ;;
                MAX_BATCH) DEFAULT_MAX_BATCH="$value" ;;
                MIN_BATCH) DEFAULT_MIN_BATCH="$value" ;;
                SEED) DEFAULT_SEED="$value" ;;
                HORMOZ_OPTION3_DELAY) DEFAULT_HORMOZ_OPTION3_DELAY="$value" ;;
                CAPTURE_STOP_DELAY) DEFAULT_CAPTURE_STOP_DELAY="$value" ;;
            esac
        done < "$CONFIG_FILE"
    fi
    U_IP="$DEFAULT_U_IP"
    REMOTE_USER="$DEFAULT_REMOTE_USER"
    REMOTE_PROJECT_ROOT="$DEFAULT_REMOTE_PROJECT_ROOT"
}

save_connection_defaults() {
    mkdir -p "$(dirname "$CONFIG_FILE")"
    umask 077
    cat > "$CONFIG_FILE" <<CFG
# PFCP/VASEL Test Orchestrator connection defaults
# sudo password is deliberately NOT stored here.
U_IP=$DEFAULT_U_IP
REMOTE_USER=$DEFAULT_REMOTE_USER
REMOTE_PROJECT_ROOT=$DEFAULT_REMOTE_PROJECT_ROOT
DELAY_SEC=$DEFAULT_DELAY_SEC
MAX_BATCH=$DEFAULT_MAX_BATCH
MIN_BATCH=$DEFAULT_MIN_BATCH
SEED=$DEFAULT_SEED
HORMOZ_OPTION3_DELAY=$DEFAULT_HORMOZ_OPTION3_DELAY
CAPTURE_STOP_DELAY=$DEFAULT_CAPTURE_STOP_DELAY
CFG
    chmod 600 "$CONFIG_FILE"
}

settings_menu() {
    load_connection_defaults
    while true; do
        echo
        echo "========================================"
        echo "Settings"
        echo "========================================"
        echo "  1) Connection defaults"
        echo "  2) Test defaults"
        echo "  3) Timing defaults"
        echo "  b) Back"
        echo "  0) Exit"
        echo "========================================"
        read -rp "Select [1-3, b, 0]: " choice
        case "$choice" in
            1)
                echo
                echo "Connection defaults (Enter keeps current value)"
                read -rp "Machine U IP [${DEFAULT_U_IP:-not set}]: " value
                [[ -n "$value" ]] && DEFAULT_U_IP="$value"
                read -rp "Remote SSH user [${DEFAULT_REMOTE_USER:-$USER}]: " value
                [[ -n "$value" ]] && DEFAULT_REMOTE_USER="$value"
                read -rp "Remote project path [${DEFAULT_REMOTE_PROJECT_ROOT:-auto}]: " value
                [[ -n "$value" ]] && DEFAULT_REMOTE_PROJECT_ROOT="$value"
                save_connection_defaults
                echo "Connection defaults saved."
                ;;
            2)
                echo
                echo "Test defaults (Enter keeps current value)"
                read -rp "Delay after each batch in seconds [$DEFAULT_DELAY_SEC]: " value
                if [[ -n "$value" ]]; then validate_nonnegative_int "$value" || { warn "Invalid delay."; continue; }; DEFAULT_DELAY_SEC="$value"; fi
                read -rp "Maximum random batch size [$DEFAULT_MAX_BATCH]: " value
                if [[ -n "$value" ]]; then validate_positive_int "$value" || { warn "Invalid max batch size."; continue; }; DEFAULT_MAX_BATCH="$value"; fi
                read -rp "Minimum random batch size [$DEFAULT_MIN_BATCH]: " value
                if [[ -n "$value" ]]; then validate_positive_int "$value" || { warn "Invalid min batch size."; continue; }; DEFAULT_MIN_BATCH="$value"; fi
                (( DEFAULT_MIN_BATCH <= DEFAULT_MAX_BATCH )) || { warn "Minimum batch size cannot exceed maximum batch size."; continue; }
                read -rp "Random seed default [${DEFAULT_SEED:-auto}] (auto = new seed each run): " value
                if [[ -n "$value" ]]; then
                    if [[ "${value,,}" == "auto" ]]; then DEFAULT_SEED=""; else validate_nonnegative_int "$value" || { warn "Invalid random seed."; continue; }; DEFAULT_SEED="$value"; fi
                fi
                save_connection_defaults
                echo "Test defaults saved."
                ;;
            3)
                echo
                echo "Timing defaults (Enter keeps current value)"
                read -rp "Delay after Hormoz option 3 before option 0 [$DEFAULT_HORMOZ_OPTION3_DELAY] sec: " value
                if [[ -n "$value" ]]; then validate_nonnegative_int "$value" || { warn "Invalid delay."; continue; }; DEFAULT_HORMOZ_OPTION3_DELAY="$value"; fi
                read -rp "Delay after batch before stopping tcpdump/log capture [$DEFAULT_CAPTURE_STOP_DELAY] sec: " value
                if [[ -n "$value" ]]; then validate_nonnegative_int "$value" || { warn "Invalid delay."; continue; }; DEFAULT_CAPTURE_STOP_DELAY="$value"; fi
                save_connection_defaults
                echo "Timing defaults saved."
                ;;
            b|B) return 0 ;;
            0) exit_program ;;
            *) warn "Invalid selection." ;;
        esac
    done
}

prompt_config() {
    load_connection_defaults
    if (( EXT_ACTIVE )) && [[ "$RUN_MODE" == "two" ]]; then
        read -rp "Machine U IP [${U_IP:-172.30.104.163}]: " input_ip
        [[ -n "$input_ip" ]] && U_IP="$input_ip"
        [[ -n "$U_IP" ]] || die "Machine U IP is required."
        read -rp "Remote SSH user [$REMOTE_USER]: " input_user
        [[ -n "$input_user" ]] && REMOTE_USER="$input_user"
        REMOTE_CLIENT_DIR="${PFCP_REMOTE_CLIENT_DIR:-/home/$REMOTE_USER/licensing/licensing_git/licensing}"
        read -rp "Local Licensing directory [$CLIENT_DIR]: " input_dir
        [[ -n "$input_dir" ]] && CLIENT_DIR="$input_dir"
        read -rp "Remote Licensing directory [$REMOTE_CLIENT_DIR]: " input_dir
        [[ -n "$input_dir" ]] && REMOTE_CLIENT_DIR="$input_dir"
        read -rsp "sudo password (local C + remote U): " SUDO_PASS
        echo
    elif (( EXT_ACTIVE )) && [[ "$RUN_MODE" == "single" ]]; then
        U_IP=""
        LICENSE_SERVER_IP="127.0.0.1"
        read -rp "Local Licensing directory [$CLIENT_DIR]: " input_dir
        [[ -n "$input_dir" ]] && CLIENT_DIR="$input_dir"
        REMOTE_CLIENT_DIR="$CLIENT_DIR"
        read -rsp "sudo password (this machine): " SUDO_PASS
        echo
    elif [[ "$RUN_MODE" == "single" ]]; then
        # No machine U: no IP, SSH user or remote project path.
        U_IP=""
        # Security-sensitive by design: requested for every test and never persisted.
        read -rsp "sudo password (this machine): " SUDO_PASS
        echo
    else
        read -rp "Machine U IP [${U_IP:-not set}]: " input_ip
        [[ -n "$input_ip" ]] && U_IP="$input_ip"
        [[ -n "$U_IP" ]] || die "Machine U IP is required."

        read -rp "Remote SSH user [$REMOTE_USER]: " input_user
        [[ -n "$input_user" ]] && REMOTE_USER="$input_user"

        # Security-sensitive by design: requested for every test and never persisted.
        read -rsp "sudo password (local C + remote U): " SUDO_PASS
        echo

        read -rp "Remote project path [${REMOTE_PROJECT_ROOT:-auto}]: " input_root
        [[ -n "$input_root" ]] && REMOTE_PROJECT_ROOT="$input_root"
    fi

    echo
    echo "Scenario:"
    echo "  1) NORMAL          EST -> MOD -> DEL"
    echo "  2) EST_DEL_MOD     EST -> DEL -> MOD"
    echo "  3) RANDOM_BATCH    Random but rule-based batch interleaving"
    echo "  4) MANUAL          User-defined batch sequence"
    if (( ! PERFORMANCE_MODE )); then
        echo "  5) TIMED           Time-controlled scenario streaming"
    else
        echo "  (TIMED is not available in the paired PPS comparison)"
    fi
    echo "  b) Back"
    echo "  0) Exit"
    while true; do
        if (( PERFORMANCE_MODE )); then
            read -rp "Select scenario [1-4, b, 0]: " SCENARIO
            case "$SCENARIO" in
                1|2|3|4) break ;;
                b|B) NAV_BACK=1; return 0 ;;
                0) exit_program ;;
                *) warn "Invalid selection." ;;
            esac
        else
            read -rp "Select scenario [1-5, b, 0]: " SCENARIO
            case "$SCENARIO" in
                1|2|3|4|5) break ;;
                b|B) NAV_BACK=1; return 0 ;;
                0) exit_program ;;
                *) warn "Invalid selection." ;;
            esac
        fi
    done
    # Internal IDs remain explicit and stable for reports/plans.
    case "$SCENARIO" in
        1) SCENARIO_ID=1 ;;
        2) SCENARIO_ID=3 ;;
        3) SCENARIO_ID=5 ;;
        4) SCENARIO_ID=6 ;;
        5) SCENARIO_ID=7 ;;
    esac

    if [[ "$SCENARIO_ID" == "6" ]]; then
        read_manual_scenario
        return
    fi

    if [[ "$SCENARIO_ID" == "7" ]]; then
        read_timed_scenario
        return
    fi

    read -rp "Total Establishment requests: " EST_TOTAL
    read -rp "Total Modification requests: " MOD_TOTAL
    read -rp "Total Deletion requests: " DEL_TOTAL

    validate_nonnegative_int "$EST_TOTAL" || die "Invalid EST count."
    validate_nonnegative_int "$MOD_TOTAL" || die "Invalid MOD count."
    validate_nonnegative_int "$DEL_TOTAL" || die "Invalid DEL count."

    (( EST_TOTAL == 0 && (MOD_TOTAL > 0 || DEL_TOTAL > 0) )) && die "EST must be > 0 when MOD/DEL are requested."
    (( MOD_TOTAL > EST_TOTAL )) && die "MOD count cannot exceed EST source pool size."
    (( DEL_TOTAL > EST_TOTAL )) && die "DEL count cannot exceed EST source pool size."

    if [[ "$SCENARIO_ID" == "5" ]]; then
        read -rp "Maximum batch size [$DEFAULT_MAX_BATCH]: " MAX_BATCH_IN
        [[ -z "$MAX_BATCH_IN" ]] && MAX_BATCH_IN="$DEFAULT_MAX_BATCH"
        validate_positive_int "$MAX_BATCH_IN" || die "Invalid maximum batch size."
        MAX_BATCH="$MAX_BATCH_IN"
        read -rp "Minimum batch size [$DEFAULT_MIN_BATCH]: " MIN_BATCH_IN
        [[ -z "$MIN_BATCH_IN" ]] && MIN_BATCH_IN="$DEFAULT_MIN_BATCH"
        validate_positive_int "$MIN_BATCH_IN" || die "Invalid minimum batch size."
        MIN_BATCH="$MIN_BATCH_IN"
        (( MIN_BATCH <= MAX_BATCH )) || die "Minimum batch size cannot exceed maximum batch size."
        (( EST_TOTAL == 0 || EST_TOTAL >= MIN_BATCH )) || die "EST total ($EST_TOTAL) is smaller than minimum batch size ($MIN_BATCH)."
        (( MOD_TOTAL == 0 || MOD_TOTAL >= MIN_BATCH )) || die "MOD total ($MOD_TOTAL) is smaller than minimum batch size ($MIN_BATCH)."
        (( DEL_TOTAL == 0 || DEL_TOTAL >= MIN_BATCH )) || die "DEL total ($DEL_TOTAL) is smaller than minimum batch size ($MIN_BATCH)."
        batch_total_feasible "$EST_TOTAL" "$MIN_BATCH" "$MAX_BATCH" || die "EST total ($EST_TOTAL) cannot be partitioned into batches in range $MIN_BATCH..$MAX_BATCH."
        batch_total_feasible "$MOD_TOTAL" "$MIN_BATCH" "$MAX_BATCH" || die "MOD total ($MOD_TOTAL) cannot be partitioned into batches in range $MIN_BATCH..$MAX_BATCH."
        batch_total_feasible "$DEL_TOTAL" "$MIN_BATCH" "$MAX_BATCH" || die "DEL total ($DEL_TOTAL) cannot be partitioned into batches in range $MIN_BATCH..$MAX_BATCH."
        read -rp "Random seed [${DEFAULT_SEED:-auto}] (same seed = same plan; auto = new each run): " SEED_IN
        if [[ -n "$SEED_IN" ]]; then
            if [[ "${SEED_IN,,}" == "auto" ]]; then SEED="$(date +%s)"; else SEED="$SEED_IN"; fi
        elif [[ -n "$DEFAULT_SEED" ]]; then
            SEED="$DEFAULT_SEED"
        else
            SEED="$(date +%s)"
        fi
        validate_nonnegative_int "$SEED" || die "Seed must be an integer."
    fi

    DELAY_SEC="$DEFAULT_DELAY_SEC"
    HORMOZ_OPTION3_DELAY="$DEFAULT_HORMOZ_OPTION3_DELAY"
    CAPTURE_STOP_DELAY="$DEFAULT_CAPTURE_STOP_DELAY"
}

read_timed_scenario() {
    TIMED_SCENARIO_FILE="$BUILD_DIR/timed_scenario.example.txt"
    TIMED_MODE=""
    TIMED_DURATION=""

    echo
    echo "=== Timed Scenario Configuration ==="
    echo "Timing mode:"
    echo "  1) As fast as possible"
    echo "  2) Total test duration"
    echo "  3) Per-segment duration"
    echo "  b) Back"
    echo "  0) Exit"
    while true; do
        read -rp "Enter timing mode [1-3, b, 0]: " TIMED_MODE
        case "$TIMED_MODE" in
            1|2|3) break ;;
            b|B) NAV_BACK=1; return 0 ;;
            0) exit_program ;;
            *) warn "Invalid selection." ;;
        esac
    done

    echo
    if [[ "$TIMED_MODE" == "3" ]]; then
        echo "Enter batches one per line using: EST|MOD|DEL COUNT DURATION"
        echo "Example:"
        echo "  EST 150 1m"
        echo "  DEL 50 2m"
        echo "  MOD 20 3m"
        echo "  END"
    else
        echo "Enter batches one per line using: EST|MOD|DEL COUNT"
        echo "Example:"
        echo "  EST 150"
        echo "  DEL 50"
        echo "  MOD 20"
        echo "  END"
    fi
    echo

    # This is intentionally the user-facing example file requested for the timed
    # scenario. Recreate it on every timed run so an older run is never reused.
    : > "$TIMED_SCENARIO_FILE"

    while true; do
        read -rp "batch> " line
        [[ -z "$line" ]] && continue
        [[ "${line^^}" == "END" ]] && break

        if [[ "$TIMED_MODE" == "3" ]]; then
            if [[ "$line" =~ ^[[:space:]]*(EST|MOD|DEL)[[:space:]]+([0-9]+)[[:space:]]+([0-9]+[smh])[[:space:]]*$ ]]; then
                local type="${BASH_REMATCH[1]}"
                local count="${BASH_REMATCH[2]}"
                local duration="${BASH_REMATCH[3]}"
                (( 10#$count > 0 )) || { warn "Count must be > 0"; continue; }
                printf '%s %s %s\n' "$type" "$count" "$duration" >> "$TIMED_SCENARIO_FILE"
            else
                warn "Invalid batch. Use e.g. 'EST 150 1m' or 'DEL 50 2m', or END."
            fi
        else
            if [[ "$line" =~ ^[[:space:]]*(EST|MOD|DEL)[[:space:]]+([0-9]+)[[:space:]]*$ ]]; then
                local type="${BASH_REMATCH[1]}"
                local count="${BASH_REMATCH[2]}"
                (( 10#$count > 0 )) || { warn "Count must be > 0"; continue; }
                printf '%s %s\n' "$type" "$count" >> "$TIMED_SCENARIO_FILE"
            else
                warn "Invalid batch. Use e.g. 'EST 150' or 'DEL 50', or END."
            fi
        fi
    done

    [[ -s "$TIMED_SCENARIO_FILE" ]] || die "Timed scenario is empty."
    printf 'END\n' >> "$TIMED_SCENARIO_FILE"

    EST_TOTAL="$(awk '$1=="EST"{s+=$2} END{print s+0}' "$TIMED_SCENARIO_FILE")"
    MOD_TOTAL="$(awk '$1=="MOD"{s+=$2} END{print s+0}' "$TIMED_SCENARIO_FILE")"
    DEL_TOTAL="$(awk '$1=="DEL"{s+=$2} END{print s+0}' "$TIMED_SCENARIO_FILE")"

    (( EST_TOTAL > 0 )) || die "Timed scenario requires at least one EST batch."
    (( MOD_TOTAL <= EST_TOTAL )) || die "Timed scenario requires MOD total ($MOD_TOTAL) <= EST total ($EST_TOTAL)."
    (( DEL_TOTAL <= EST_TOTAL )) || die "Timed scenario requires DEL total ($DEL_TOTAL) <= EST total ($EST_TOTAL)."

    if [[ "$TIMED_MODE" == "2" ]]; then
        read -rp "Enter total test duration (e.g. 15m, 2h, 30s): " TIMED_DURATION
        [[ "$TIMED_DURATION" =~ ^[0-9]+[smh]$ ]] || die "Invalid total test duration. Use e.g. 15m, 2h, or 30s."
        (( 10#${TIMED_DURATION%?} > 0 )) || die "Total test duration must be greater than zero."
    elif [[ "$TIMED_MODE" == "3" ]]; then
        # The per-segment durations were already validated while collecting the
        # batch lines. The session_agent will use them from the scenario file.
        :
    fi

    log "Timed scenario saved to $TIMED_SCENARIO_FILE"
}

read_manual_scenario() {
    echo
    echo "Enter batches one per line using: EST|MOD|DEL COUNT"
    echo "Example:"
    echo "  EST 740"
    echo "  EST 100"
    echo "  MOD 200"
    echo "  DEL 87"
    echo "  END"
    echo

    : > "$WORK_DIR/manual_scenario.txt"
    while true; do
        read -rp "batch> " line
        [[ -z "$line" ]] && continue
        [[ "${line^^}" == "END" ]] && break
        if [[ "$line" =~ ^[[:space:]]*(EST|MOD|DEL)[[:space:]]+([0-9]+)[[:space:]]*$ ]]; then
            local type="${BASH_REMATCH[1]}"
            local count="${BASH_REMATCH[2]}"
            (( 10#$count > 0 )) || { warn "Count must be > 0"; continue; }
            printf '%s %s\n' "$type" "$count" >> "$WORK_DIR/manual_scenario.txt"
        else
            warn "Invalid batch. Use e.g. 'EST 740' or 'DEL 10', or END."
        fi
    done

    [[ -s "$WORK_DIR/manual_scenario.txt" ]] || die "Manual scenario is empty."

    EST_TOTAL="$(awk '$1=="EST"{s+=$2} END{print s+0}' "$WORK_DIR/manual_scenario.txt")"
    MOD_TOTAL="$(awk '$1=="MOD"{s+=$2} END{print s+0}' "$WORK_DIR/manual_scenario.txt")"
    DEL_TOTAL="$(awk '$1=="DEL"{s+=$2} END{print s+0}' "$WORK_DIR/manual_scenario.txt")"

    (( MOD_TOTAL <= EST_TOTAL )) || die "Manual scenario requires MOD total ($MOD_TOTAL) <= EST total ($EST_TOTAL)."
    (( DEL_TOTAL <= EST_TOTAL )) || die "Manual scenario requires DEL total ($DEL_TOTAL) <= EST total ($EST_TOTAL)."

    DELAY_SEC="$DEFAULT_DELAY_SEC"
    HORMOZ_OPTION3_DELAY="$DEFAULT_HORMOZ_OPTION3_DELAY"
    CAPTURE_STOP_DELAY="$DEFAULT_CAPTURE_STOP_DELAY"
}

print_summary() {
    echo
    echo "========================================"
    echo "Test Configuration"
    echo "========================================"
    if [[ "$RUN_MODE" == "single" ]]; then
        echo "Mode              : Single machine"
        echo "Project           : $PROJECT_ROOT"
    else
        echo "Mode              : Two machines"
        echo "Machine U         : $U_IP"
        echo "Remote user       : $REMOTE_USER"
        echo "Remote project    : $REMOTE_PROJECT_ROOT"
    fi
    echo "Scenario          : $SCENARIO"
    echo "EST total         : $EST_TOTAL"
    echo "MOD total         : $MOD_TOTAL"
    echo "DEL total         : $DEL_TOTAL"
    echo "Total messages    : $((EST_TOTAL + MOD_TOTAL + DEL_TOTAL))"
    if [[ "$SCENARIO_ID" == "5" ]]; then
        echo "Random batch size : $MIN_BATCH .. $MAX_BATCH"
    elif [[ "$SCENARIO_ID" == "7" ]]; then
        echo "Timed mode        : $TIMED_MODE"
        [[ -n "$TIMED_DURATION" ]] && echo "Total duration    : $TIMED_DURATION"
        echo "Scenario file     : $TIMED_SCENARIO_FILE"
    fi
    echo "Delay/batch       : ${DELAY_SEC}s"
    [[ -n "$SEED" ]] && echo "Random seed       : $SEED (same seed reproduces the same random plan)"
    echo "Timing: batch=$DELAY_SEC s, option3->0=$HORMOZ_OPTION3_DELAY s, capture stop=$CAPTURE_STOP_DELAY s"
    if [[ "$RUN_MODE" == "single" ]]; then
        echo "Verifier         : response-timeout ${UP_PFCP_VERIFY_RESPONSE_TIMEOUT}s, PFCP ports 8804,8805"
    else
        echo "Verifier         : response-timeout ${UP_PFCP_VERIFY_RESPONSE_TIMEOUT}s, PFCP ports 8805"
    fi

    if [[ "$SCENARIO_ID" == "6" ]]; then
        echo
        echo "Manual sequence:"
        nl -ba "$WORK_DIR/manual_scenario.txt"
    fi

    echo "========================================"
    echo
}

confirm() {
    (( AUTO_CONFIRM == 1 )) && return 0
    read -rp "Start test? [y/N]: " ans
    [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]] || return 1
    return 0
}


clear_shm() {
    log "Clearing SHM on C..."
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' rm -rf /dev/shm/*

    if [[ "$RUN_MODE" == "two" ]]; then
        log "Clearing SHM on U..."
        remote_sudo "rm -rf /dev/shm/*"
    fi
}

# Print the last lines of a log file (used when a process fails to start / dies).
single_show_log() {
    local f="$1"
    if [[ -s "$f" ]]; then
        echo "---- last lines of $f ----" >&2
        tail -n 25 "$f" >&2
        echo "---------------------------" >&2
    else
        echo "($f is empty or missing)" >&2
    fi
}

# Newest PID whose command line matches PATTERN (empty if none). Used to find the real
# process even if a wrapper (nohup/setsid/bash -lc) exited or forked.
single_find_pid() {
    pgrep -f -n -- "$1" 2>/dev/null || true
}

# Verify that all three single-machine processes are alive. Called after startup and
# before every batch: cause=109 (NO_UP_NODE_AVAILABLE) is what you get when the U side
# (vasel U / hormozu-mock-v2) is not running, so stop immediately instead of sending.
single_check_processes() {
    local failed=0
    if ! kill -0 "$LOCAL_VASEL_PID" >/dev/null 2>&1; then
        warn "C-role vasel_runner (PID $LOCAL_VASEL_PID) is not running."
        single_show_log "$LOG_DIR/vasel_runner_c.log"; failed=1
    fi
    if ! kill -0 "$REMOTE_VASEL_PID" >/dev/null 2>&1; then
        warn "U-role vasel_runner (PID $REMOTE_VASEL_PID) is not running."
        single_show_log "$LOG_DIR/vasel_runner_u.log"; failed=1
    fi
    if ! kill -0 "$REMOTE_HORMOZU_PID" >/dev/null 2>&1; then
        warn "hormozu-mock-v2 (PID $REMOTE_HORMOZU_PID) is not running."
        single_show_log "$LOG_DIR/hormozu_mock_u.log"; failed=1
    fi
    (( failed == 0 )) || die "Required U-side processes are not running; requests would fail with cause=109 (NO_UP_NODE_AVAILABLE)."
}

# Single machine: stop vasel_runner / hormozu-mock-v2 instances left over from an
# earlier run or a manual test. Must run BEFORE clear_shm, otherwise a still-running
# process can recreate shared-memory objects after they were wiped.
# The "[h]ormozu" bracket trick keeps pkill/pgrep -f from matching their own sudo/bash
# command line (which also contains the pattern).
single_check_leftovers() {
    local leftovers
    leftovers="$( { pgrep -a -x vasel_runner; pgrep -a -f '[h]ormozu-mock-v2'; } 2>/dev/null || true )"
    [[ -n "$leftovers" ]] || return 0

    # The previous round may still be shutting down: give it time to exit on its own
    # before treating these as stray processes (and before asking to kill them).
    log "Leftover processes found; giving them up to 60s to exit on their own..."
    local i
    for (( i=0; i<60; i++ )); do
        if ! { pgrep -x vasel_runner; pgrep -f '[h]ormozu-mock-v2'; } >/dev/null 2>&1; then
            log "They exited by themselves."
            return 0
        fi
        sleep 1
    done
    leftovers="$( { pgrep -a -x vasel_runner; pgrep -a -f '[h]ormozu-mock-v2'; } 2>/dev/null || true )"

    warn "These processes are already running and would clash with the test:"
    printf '%s\n' "$leftovers" >&2
    ps -o pid,ppid,stat,etime,cmd -p "$(pgrep -d, -x vasel_runner 2>/dev/null)" >&2 2>/dev/null || true
    if (( AUTO_CONFIRM == 1 )); then
        die "Stop them first (e.g. sudo pkill -x vasel_runner; sudo pkill -f '[h]ormozu-mock-v2')."
    fi
    local ans
    read -rp "Kill them now? [y/N]: " ans
    [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]] || die "Stop the running processes first."

    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -INT -x vasel_runner >/dev/null 2>&1 || true
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -TERM -f '[h]ormozu-mock-v2' >/dev/null 2>&1 || true
    sleep 3
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -KILL -x vasel_runner >/dev/null 2>&1 || true
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -KILL -f '[h]ormozu-mock-v2' >/dev/null 2>&1 || true
    sleep 1
    if { pgrep -x vasel_runner; pgrep -f '[h]ormozu-mock-v2'; } >/dev/null 2>&1; then
        die "Could not stop the leftover processes."
    fi
    log "Leftover processes stopped."
}

# Single-machine variant: the C-role and the U-role VASEL (plus hormozu-mock-v2) all
# run on this machine. The U-role processes get their own session (setsid) and are
# launched through a login shell (bash -lc), exactly like they are on machine U over
# SSH in two-machine mode, so they get the same environment. Their output goes to
# $LOG_DIR instead of /dev/null.
start_vasels_single() {
    log "Starting VASEL (C role) on this machine..."
    local c_pid_file="$RUN_DIR/local_vasel.pid"
    (
        cd "$BUILD_DIR"
        nohup ./vasel_runner </dev/null >"$LOG_DIR/vasel_runner_c.log" 2>&1 &
        echo $! > "$c_pid_file"
    )
    LOCAL_VASEL_PID="$(cat "$c_pid_file")"
    [[ "$LOCAL_VASEL_PID" =~ ^[0-9]+$ ]] || die "Failed to obtain the C-role VASEL PID."

    log "Waiting ${SINGLE_STARTUP_DELAY}s for the C-role VASEL to initialise..."
    sleep "$SINGLE_STARTUP_DELAY"
    kill -0 "$LOCAL_VASEL_PID" >/dev/null 2>&1 || { single_show_log "$LOG_DIR/vasel_runner_c.log"; die "C-role vasel_runner failed to stay running."; }

    log "Starting VASEL (U role) in a separate session (login shell, like machine U)..."
    local u_pid_file="$RUN_DIR/u_vasel.pid"
    remote_cmd "
        cd '$BUILD_DIR' || exit 1
        nohup setsid ./vasel_runner --config_path '$SINGLE_U_VASEL_CONFIG' </dev/null >'$LOG_DIR/vasel_runner_u.log' 2>&1 &
        echo \$! > '$u_pid_file'
    " || die "Failed to launch the U-role vasel_runner."
    sleep 1
    # Prefer the real process found by its command line; fall back to the PID file.
    REMOTE_VASEL_PID="$(single_find_pid "$SINGLE_U_VASEL_PATTERN")"
    [[ "$REMOTE_VASEL_PID" =~ ^[0-9]+$ ]] || REMOTE_VASEL_PID="$(cat "$u_pid_file" 2>/dev/null || true)"
    [[ "$REMOTE_VASEL_PID" =~ ^[0-9]+$ ]] || die "Failed to obtain the U-role VASEL PID. See $LOG_DIR/vasel_runner_u.log"

    log "Waiting ${SINGLE_STARTUP_DELAY}s for the U-role VASEL to initialise..."
    sleep "$SINGLE_STARTUP_DELAY"
    kill -0 "$REMOTE_VASEL_PID" >/dev/null 2>&1 || { single_show_log "$LOG_DIR/vasel_runner_u.log"; die "U-role vasel_runner failed to stay running."; }

    log "Starting hormozu-mock-v2 (U role) in a separate session (login shell)..."
    local hormozu_pid_file="$RUN_DIR/u_hormozu_mock.pid"
    remote_cmd "
        cd '$BUILD_DIR' || exit 1
        nohup setsid ./hormozu-mock-v2 0 </dev/null >'$LOG_DIR/hormozu_mock_u.log' 2>&1 &
        echo \$! > '$hormozu_pid_file'
    " || die "Failed to launch hormozu-mock-v2."
    sleep 1
    REMOTE_HORMOZU_PID="$(single_find_pid "$SINGLE_HORMOZU_PATTERN")"
    [[ "$REMOTE_HORMOZU_PID" =~ ^[0-9]+$ ]] || REMOTE_HORMOZU_PID="$(cat "$hormozu_pid_file" 2>/dev/null || true)"
    [[ "$REMOTE_HORMOZU_PID" =~ ^[0-9]+$ ]] || die "Failed to obtain the hormozu-mock-v2 PID. See $LOG_DIR/hormozu_mock_u.log"

    log "Waiting ${SINGLE_STARTUP_DELAY}s for hormozu-mock-v2 to connect..."
    sleep "$SINGLE_STARTUP_DELAY"
    single_check_processes
    log "Waiting ${STARTUP_SETTLE_SEC}s for the processes to settle before the first request..."
    sleep "$STARTUP_SETTLE_SEC"
    single_check_processes
    log "C-role VASEL (PID $LOCAL_VASEL_PID), U-role VASEL (PID $REMOTE_VASEL_PID) and hormozu-mock-v2 (PID $REMOTE_HORMOZU_PID) are running."
}

# Standard two-machine mode: stop vasel_runner / hormozu-mock-v2 left over from an earlier
# run (or a manual test) on C and on U. Must run BEFORE clear_shm. The "[h]ormozu" bracket
# trick keeps pgrep/pkill -f from matching their own command line.
two_check_leftovers() {
    local local_old remote_old
    local_old="$(pgrep -a -x vasel_runner 2>/dev/null || true)"
    remote_old="$(remote_cmd "pgrep -a -x vasel_runner; pgrep -a -f '[h]ormozu-mock-v2'" 2>/dev/null || true)"
    [[ -n "$local_old" || -n "$remote_old" ]] || return 0

    warn "These processes are already running and would clash with the test:"
    [[ -n "$local_old" ]] && { echo "--- C ---" >&2; printf '%s\n' "$local_old" >&2; }
    [[ -n "$remote_old" ]] && { echo "--- U ---" >&2; printf '%s\n' "$remote_old" >&2; }
    if (( AUTO_CONFIRM == 1 )); then
        die "Stop them first (pkill -x vasel_runner; pkill -f '[h]ormozu-mock-v2') on both machines."
    fi
    local ans
    read -rp "Kill them now (on C and U)? [y/N]: " ans
    [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]] || die "Stop the running processes first."

    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -INT -x vasel_runner >/dev/null 2>&1 || true
    remote_sudo "pkill -INT -x vasel_runner; pkill -TERM -f '[h]ormozu-mock-v2'; true" >/dev/null 2>&1 || true
    sleep 3
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' pkill -KILL -x vasel_runner >/dev/null 2>&1 || true
    remote_sudo "pkill -KILL -x vasel_runner; pkill -KILL -f '[h]ormozu-mock-v2'; true" >/dev/null 2>&1 || true
    sleep 1
    local_old="$(pgrep -a -x vasel_runner 2>/dev/null || true)"
    remote_old="$(remote_cmd "pgrep -a -x vasel_runner; pgrep -a -f '[h]ormozu-mock-v2'" 2>/dev/null || true)"
    [[ -z "$local_old" && -z "$remote_old" ]] || die "Could not stop the leftover processes."
    log "Leftover processes stopped."
}

# Standard two-machine mode: C-role VASEL, U-role VASEL and hormozu-mock-v2 must all be
# alive. Called after startup and before every batch (a dead U side makes the requests fail
# with cause=109, NO_UP_NODE_AVAILABLE).
two_check_processes() {
    local failed=0
    if ! kill -0 "$LOCAL_VASEL_PID" >/dev/null 2>&1; then
        warn "VASEL on C (PID $LOCAL_VASEL_PID) is not running."
        single_show_log "$LOG_DIR/vasel_runner_c.log"; failed=1
    fi
    if ! remote_cmd "kill -0 '$REMOTE_VASEL_PID' >/dev/null 2>&1"; then
        warn "VASEL on U (PID $REMOTE_VASEL_PID) is not running."
        remote_cmd "tail -n 25 '$REMOTE_STD_LOG_VASEL' 2>/dev/null" >&2 || true; failed=1
    fi
    if ! remote_cmd "kill -0 '$REMOTE_HORMOZU_PID' >/dev/null 2>&1"; then
        warn "hormozu-mock-v2 on U (PID $REMOTE_HORMOZU_PID) is not running."
        remote_cmd "tail -n 25 '$REMOTE_STD_LOG_HORMOZU' 2>/dev/null" >&2 || true; failed=1
    fi
    (( failed == 0 )) || die "Required processes are not running; requests would fail with cause=109 (NO_UP_NODE_AVAILABLE)."
}

# Start a detached process on U and print its PID. Bounded by a timeout so a broken SSH
# session can never hang the orchestrator.
remote_start_bg() {
    local cmd="$1"
    timeout 30 ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE_USER@$U_IP" "bash -lc $(printf '%q' "$cmd")" | tail -n 1
}

licensed_check_leftovers() {
    local local_old remote_old
    local_old="$(pgrep -a -f '[c]lient_loader' 2>/dev/null || true)"
    if [[ "$RUN_MODE" == "single" ]]; then
        remote_old=""
    else
        remote_old="$(remote_cmd "pgrep -a -f '[c]lient_loader' 2>/dev/null || true")"
    fi
    if [[ -n "$local_old" || -n "$remote_old" ]]; then
        warn "Existing client_loader process(es) were found. They may own the VASEL shared-memory state."
        [[ -n "$local_old" ]] && { echo "--- C ---"; printf '%s\n' "$local_old"; }
        [[ -n "$remote_old" ]] && { echo "--- U ---"; printf '%s\n' "$remote_old"; }
        die "Stop the old licensed client instances manually before starting a new run. The orchestrator will not kill processes it did not start."
    fi
}

licensed_check_processes() {
    local failed=0
    if [[ -z "$LOCAL_LOADER_PID" ]] || ! printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -0 "$LOCAL_LOADER_PID" >/dev/null 2>&1; then
        warn "C-side client_loader (PID ${LOCAL_LOADER_PID:-unknown}) is not running."
        [[ -f "$LOG_DIR/client_loader_c.log" ]] && tail -n 30 "$LOG_DIR/client_loader_c.log" >&2
        failed=1
    fi
    if [[ "$RUN_MODE" == "single" ]]; then
        if [[ -z "$LOCAL_U_LOADER_PID" ]] || ! printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -0 "$LOCAL_U_LOADER_PID" >/dev/null 2>&1; then
            warn "U-role client_loader on this machine (PID ${LOCAL_U_LOADER_PID:-unknown}) is not running."
            [[ -f "$LOG_DIR/client_loader_u.log" ]] && tail -n 30 "$LOG_DIR/client_loader_u.log" >&2
            failed=1
        fi
    elif [[ -z "$REMOTE_LOADER_PID" ]] || ! remote_sudo "kill -0 '$REMOTE_LOADER_PID' >/dev/null 2>&1" >/dev/null 2>&1; then
        warn "U-side client_loader (PID ${REMOTE_LOADER_PID:-unknown}) is not running."
        failed=1
    fi
    (( failed == 0 )) || die "A licensed VASEL client_loader exited. Check client_loader logs and License Server status."
}

start_licensed_clients() {
    log "Checking manually started License Server at $LICENSE_SERVER_IP:$LICENSE_SERVER_PORT..."
    timeout 3 bash -c "</dev/tcp/$LICENSE_SERVER_IP/$LICENSE_SERVER_PORT" 2>/dev/null \
        || { print_license_server_hint; die "License Server is unreachable. Start it manually and retry."; }
    resolve_client_loaders

    if [[ "$RUN_MODE" == "single" ]]; then
        LICENSE_SERVER_IP="127.0.0.1"
        log "Starting licensed VASEL C-role client on this machine (LIC_INSTANCE_ID=c)..."
        local c_cmd
        printf -v c_cmd 'cd %q || exit 1; LIC_INSTANCE_ID=c nohup setsid %q %q %q %q -- --config_path %q > %q 2>&1 < /dev/null & echo $!' \
            "$CLIENT_DIR" "$CLIENT_LOADER" "$LICENSE_SERVER_IP" "$LICENSE_ACTIVATION_CODE" "$LICENSE_SERVER_PORT" "$SINGLE_C_CLIENT_CONFIG" "$LOG_DIR/client_loader_c.log"
        LOCAL_LOADER_PID="$(local_sudo "$c_cmd")"
        [[ "$LOCAL_LOADER_PID" =~ ^[0-9]+$ ]] || die "Could not obtain C-role client_loader PID."

        log "Starting licensed VASEL U-role client on this machine (LIC_INSTANCE_ID=u)..."
        local u_cmd
        printf -v u_cmd 'cd %q || exit 1; LIC_INSTANCE_ID=u nohup setsid %q %q %q %q -- --config_path %q > %q 2>&1 < /dev/null & echo $!' \
            "$CLIENT_DIR" "$CLIENT_LOADER" "$LICENSE_SERVER_IP" "$LICENSE_ACTIVATION_CODE" "$LICENSE_SERVER_PORT" "$SINGLE_U_CLIENT_CONFIG" "$LOG_DIR/client_loader_u.log"
        LOCAL_U_LOADER_PID="$(local_sudo "$u_cmd")"
        [[ "$LOCAL_U_LOADER_PID" =~ ^[0-9]+$ ]] || die "Could not obtain U-role client_loader PID."

        log "Waiting 8 seconds for both licensed VASEL instances to initialize..."
        sleep 8
        licensed_check_processes

        log "Starting hormozu-mock-v2 locally with sudo..."
        REMOTE_HORMOZU_LOG="$LOG_DIR/hormozu_mock_u.log"
        # Pre-create the log as the invoking user. The root-started process can
        # append to it, while the orchestrator can still read/collect it later.
        touch "$REMOTE_HORMOZU_LOG" || die "Cannot create local hormozu-mock-v2 log: $REMOTE_HORMOZU_LOG"
        local h_cmd hpid
        printf -v h_cmd 'cd %q || exit 1; nohup setsid ./hormozu-mock-v2 0 </dev/null > %q 2>&1 & echo $!' \
            "$BUILD_DIR" "$REMOTE_HORMOZU_LOG"
        hpid="$(local_sudo "$h_cmd")"
        REMOTE_HORMOZU_PID="$(printf '%s\n' "$hpid" | tail -n 1)"
        [[ "$REMOTE_HORMOZU_PID" =~ ^[0-9]+$ ]] || die "Could not obtain local hormozu-mock-v2 PID."
        sleep 5
        if ! local_sudo "kill -0 '$REMOTE_HORMOZU_PID' >/dev/null 2>&1"; then
            warn "Local hormozu-mock-v2 log:"
            tail -n 80 "$REMOTE_HORMOZU_LOG" >&2 2>/dev/null || true
            die "hormozu-mock-v2 failed to stay running locally (PID $REMOTE_HORMOZU_PID)."
        fi
        licensed_check_processes
        log "Both licensed client_loader instances and local hormozu-mock-v2 are running."
        return 0
    fi

    log "Starting licensed VASEL on C through client_loader..."
    local c_cmd
    printf -v c_cmd 'cd %q || exit 1; nohup setsid %q %q %q > %q 2>&1 < /dev/null & echo $!' \
        "$CLIENT_DIR" "$CLIENT_LOADER" "$LICENSE_SERVER_IP" "$LICENSE_ACTIVATION_CODE" "$LOG_DIR/client_loader_c.log"
    LOCAL_LOADER_PID="$(local_sudo "$c_cmd")"
    [[ "$LOCAL_LOADER_PID" =~ ^[0-9]+$ ]] || die "Could not obtain C-side client_loader PID."

    log "Starting licensed VASEL on U through client_loader..."
    REMOTE_LOADER_LOG="$REMOTE_CLIENT_DIR/client_loader_orchestrator_${RUN_ID}.log"
    local u_log="$REMOTE_LOADER_LOG"
    local u_cmd
    printf -v u_cmd 'cd %q || exit 1; nohup setsid %q %q %q > %q 2>&1 < /dev/null & echo $!' \
        "$REMOTE_CLIENT_DIR" "$REMOTE_CLIENT_LOADER" "$LICENSE_SERVER_IP" "$LICENSE_ACTIVATION_CODE" "$u_log"
    REMOTE_LOADER_PID="$(remote_sudo "$u_cmd")"
    [[ "$REMOTE_LOADER_PID" =~ ^[0-9]+$ ]] || die "Could not obtain U-side client_loader PID."

    log "Waiting 8 seconds for both licensed VASEL instances to initialize..."
    sleep 8
    licensed_check_processes

    # The licensed client_loader creates Boost.Interprocess resources as root.
    # Run the U-side mock as root too, so it can open those resources.
    # Keep `cd` separate from the backgrounded command so $! is the mock PID.
    log "Starting hormozu-mock-v2 on U with sudo..."
    REMOTE_HORMOZU_LOG="$REMOTE_ROOT_BUILD/hormozu_mock_u_${RUN_ID}.log"
    local h_cmd hpid
    printf -v h_cmd 'cd %q || exit 1; nohup setsid ./hormozu-mock-v2 0 </dev/null > %q 2>&1 & echo $!' \
        "$REMOTE_ROOT_BUILD" "$REMOTE_HORMOZU_LOG"
    hpid="$(remote_sudo "$h_cmd")"
    REMOTE_HORMOZU_PID="$(printf '%s\n' "$hpid" | tail -n 1)"
    [[ "$REMOTE_HORMOZU_PID" =~ ^[0-9]+$ ]] || die "Could not obtain U-side hormozu-mock-v2 PID."
    sleep 5
    if ! remote_sudo "kill -0 '$REMOTE_HORMOZU_PID' >/dev/null 2>&1"; then
        remote_sudo "cat '$REMOTE_HORMOZU_LOG' 2>/dev/null || true" > "$LOG_DIR/hormozu_mock_u.log" 2>&1 || true
        warn "U-side hormozu-mock-v2 log (also saved to $LOG_DIR/hormozu_mock_u.log):"
        tail -n 80 "$LOG_DIR/hormozu_mock_u.log" >&2 2>/dev/null || true
        die "hormozu-mock-v2 failed to stay running on U (PID $REMOTE_HORMOZU_PID). Check the log above."
    fi
    licensed_check_processes
    log "Licensed VASEL loaders and hormozu-mock-v2 are running."
}


# Option 6: libvaselso.so via vasel_loader (no license server / client_loader).
# Uses the same C/U config split as standard and licensed single-machine modes.
start_so_clients() {
    resolve_vasel_so_paths
    local so_dir so_remote_dir
    so_dir="$(dirname "$VASEL_SO_PATH")"
    so_remote_dir="$(dirname "$REMOTE_VASEL_SO_PATH")"

    [[ -f "$VASEL_SO_PATH" ]] || die "VASEL .so not found: $VASEL_SO_PATH (set PFCP_VASEL_SO_PATH)"
    [[ -x "$VASEL_SO_LOADER" ]] || die "vasel_loader not executable: $VASEL_SO_LOADER (build it or set PFCP_VASEL_LOADER)"

    log "SO mode: product=$VASEL_SO_PATH loader=$VASEL_SO_LOADER"

    if [[ "$RUN_MODE" == "single" ]]; then
        log "Starting SO VASEL C-role on this machine..."
        local c_pid_file="$RUN_DIR/local_so_c.pid"
        (
            cd "$BUILD_DIR" || exit 1
            export LD_LIBRARY_PATH="$so_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            nohup setsid "$VASEL_SO_LOADER" --config_path "$SINGLE_C_CLIENT_CONFIG" \
                </dev/null >"$LOG_DIR/vasel_so_c.log" 2>&1 &
            echo $! > "$c_pid_file"
        )
        LOCAL_VASEL_PID="$(cat "$c_pid_file")"
        [[ "$LOCAL_VASEL_PID" =~ ^[0-9]+$ ]] || die "Could not obtain C-role vasel_loader PID."
        log "Waiting ${SINGLE_STARTUP_DELAY}s for C-role SO VASEL..."
        sleep "$SINGLE_STARTUP_DELAY"
        kill -0 "$LOCAL_VASEL_PID" >/dev/null 2>&1 || {
            single_show_log "$LOG_DIR/vasel_so_c.log"
            die "C-role vasel_loader failed to stay running."
        }

        log "Starting SO VASEL U-role on this machine..."
        local u_pid_file="$RUN_DIR/local_so_u.pid"
        (
            cd "$BUILD_DIR" || exit 1
            export LD_LIBRARY_PATH="$so_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            nohup setsid "$VASEL_SO_LOADER" --config_path "$SINGLE_U_CLIENT_CONFIG" \
                </dev/null >"$LOG_DIR/vasel_so_u.log" 2>&1 &
            echo $! > "$u_pid_file"
        )
        REMOTE_VASEL_PID="$(cat "$u_pid_file")"
        [[ "$REMOTE_VASEL_PID" =~ ^[0-9]+$ ]] || die "Could not obtain U-role vasel_loader PID."
        log "Waiting ${SINGLE_STARTUP_DELAY}s for U-role SO VASEL..."
        sleep "$SINGLE_STARTUP_DELAY"
        kill -0 "$REMOTE_VASEL_PID" >/dev/null 2>&1 || {
            single_show_log "$LOG_DIR/vasel_so_u.log"
            die "U-role vasel_loader failed to stay running."
        }

        log "Starting hormozu-mock-v2 locally..."
        local hormozu_pid_file="$RUN_DIR/u_hormozu_mock.pid"
        (
            cd "$BUILD_DIR" || exit 1
            nohup setsid ./hormozu-mock-v2 0 </dev/null >"$LOG_DIR/hormozu_mock_u.log" 2>&1 &
            echo $! > "$hormozu_pid_file"
        )
        sleep 1
        REMOTE_HORMOZU_PID="$(single_find_pid "$SINGLE_HORMOZU_PATTERN")"
        [[ "$REMOTE_HORMOZU_PID" =~ ^[0-9]+$ ]] || REMOTE_HORMOZU_PID="$(cat "$hormozu_pid_file" 2>/dev/null || true)"
        [[ "$REMOTE_HORMOZU_PID" =~ ^[0-9]+$ ]] || die "Failed to obtain hormozu-mock-v2 PID."
        log "Waiting ${SINGLE_STARTUP_DELAY}s for hormozu-mock-v2..."
        sleep "$SINGLE_STARTUP_DELAY"
        single_check_processes
        log "Waiting ${STARTUP_SETTLE_SEC}s to settle..."
        sleep "$STARTUP_SETTLE_SEC"
        single_check_processes
        log "SO mode single: C=$LOCAL_VASEL_PID U=$REMOTE_VASEL_PID hormozu=$REMOTE_HORMOZU_PID"
        return 0
    fi

    # ---- two machines ----
    log "Starting SO VASEL (C role) on C..."
    local c_pid_file="$RUN_DIR/local_so_c.pid"
    (
        cd "$BUILD_DIR" || exit 1
        export LD_LIBRARY_PATH="$so_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        nohup setsid "$VASEL_SO_LOADER" --config_path "$SINGLE_C_CLIENT_CONFIG" \
            </dev/null >"$LOG_DIR/vasel_so_c.log" 2>&1 &
        echo $! > "$c_pid_file"
    )
    LOCAL_VASEL_PID="$(cat "$c_pid_file")"
    [[ "$LOCAL_VASEL_PID" =~ ^[0-9]+$ ]] || die "Failed to obtain SO VASEL PID on C."
    log "Waiting ${TWO_STARTUP_DELAY}s for SO VASEL on C..."
    sleep "$TWO_STARTUP_DELAY"
    kill -0 "$LOCAL_VASEL_PID" >/dev/null 2>&1 || {
        single_show_log "$LOG_DIR/vasel_so_c.log"
        die "SO VASEL on C failed to stay running."
    }

    REMOTE_STD_LOG_VASEL="$REMOTE_ROOT_BUILD/vasel_so_u_orchestrator.log"
    REMOTE_STD_LOG_HORMOZU="$REMOTE_ROOT_BUILD/hormozu_mock_u_orchestrator.log"

    log "Starting SO VASEL (U role) on U..."
    local remote_cmd_u
    printf -v remote_cmd_u \
        'cd %q || exit 1; test -f %q || exit 2; test -x %q || exit 3; export LD_LIBRARY_PATH=%q${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}; nohup setsid %q --config_path %q </dev/null >%q 2>&1 & echo $!' \
        "$REMOTE_ROOT_BUILD" "$REMOTE_VASEL_SO_PATH" "$REMOTE_VASEL_SO_LOADER" \
        "$so_remote_dir" "$REMOTE_VASEL_SO_LOADER" "$SINGLE_U_VASEL_CONFIG" "$REMOTE_STD_LOG_VASEL"
    # U config on remote: prefer same path as single U config file name under /etc/vasel
    printf -v remote_cmd_u \
        'cd %q || exit 1; test -f %q || exit 2; LOADER=%q; SO=%q; SODIR=%q; CFG=%q; test -x "$LOADER" || LOADER=%q/vasel_loader; export LD_LIBRARY_PATH="$SODIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"; nohup setsid "$LOADER" --config_path "$CFG" </dev/null >%q 2>&1 & echo $!' \
        "$REMOTE_ROOT_BUILD" "$REMOTE_VASEL_SO_PATH" \
        "$REMOTE_VASEL_SO_LOADER" "$REMOTE_VASEL_SO_PATH" "$so_remote_dir" \
        "/etc/vasel/vasel-u.json" "$REMOTE_ROOT_BUILD" "$REMOTE_STD_LOG_VASEL"
    REMOTE_VASEL_PID="$(remote_start_bg "$remote_cmd_u")" || true
    [[ "$REMOTE_VASEL_PID" =~ ^[0-9]+$ ]] || die "Failed to start SO VASEL on U (check .so path and vasel_loader on U)."
    log "Waiting ${TWO_STARTUP_DELAY}s for SO VASEL on U..."
    sleep "$TWO_STARTUP_DELAY"
    if ! remote_cmd "kill -0 '$REMOTE_VASEL_PID' >/dev/null 2>&1"; then
        remote_cmd "tail -n 25 '$REMOTE_STD_LOG_VASEL' 2>/dev/null" >&2 || true
        die "SO VASEL on U failed to stay running."
    fi

    log "Starting hormozu-mock-v2 on U..."
    REMOTE_HORMOZU_PID="$(remote_start_bg "cd '$REMOTE_ROOT_BUILD' || exit 1; nohup setsid ./hormozu-mock-v2 0 </dev/null >'$REMOTE_STD_LOG_HORMOZU' 2>&1 & echo \$!")" || true
    [[ "$REMOTE_HORMOZU_PID" =~ ^[0-9]+$ ]] || die "Failed to start hormozu-mock-v2 on U."
    log "Waiting ${TWO_STARTUP_DELAY}s for hormozu-mock-v2..."
    sleep "$TWO_STARTUP_DELAY"
    two_check_processes
    log "Waiting ${STARTUP_SETTLE_SEC}s to settle..."
    sleep "$STARTUP_SETTLE_SEC"
    two_check_processes
    log "SO mode two-machine: C=$LOCAL_VASEL_PID U=$REMOTE_VASEL_PID hormozu=$REMOTE_HORMOZU_PID"
}

start_vasels() {
    if (( EXT_ACTIVE )); then
        start_licensed_clients
        return 0
    fi
    if (( SO_ACTIVE )); then
        start_so_clients
        return 0
    fi
    if [[ "$RUN_MODE" == "single" ]]; then
        start_vasels_single
        return 0
    fi

    log "Starting VASEL (C role) on C..."
    local c_pid_file="$RUN_DIR/local_vasel.pid"
    (
        cd "$BUILD_DIR"
        nohup ./vasel_runner </dev/null >"$LOG_DIR/vasel_runner_c.log" 2>&1 &
        echo $! > "$c_pid_file"
    )
    LOCAL_VASEL_PID="$(cat "$c_pid_file")"
    [[ "$LOCAL_VASEL_PID" =~ ^[0-9]+$ ]] || die "Failed to obtain the VASEL PID on C."
    log "Waiting ${TWO_STARTUP_DELAY}s for VASEL on C to initialise..."
    sleep "$TWO_STARTUP_DELAY"
    kill -0 "$LOCAL_VASEL_PID" >/dev/null 2>&1 || { single_show_log "$LOG_DIR/vasel_runner_c.log"; die "VASEL on C failed to stay running."; }

    REMOTE_STD_LOG_VASEL="$REMOTE_ROOT_BUILD/vasel_runner_u_orchestrator.log"
    REMOTE_STD_LOG_HORMOZU="$REMOTE_ROOT_BUILD/hormozu_mock_u_orchestrator.log"

    # Long-running processes: new session (setsid), every stdio stream detached from SSH.
    # Their output goes to a log file on U (copied to $LOG_DIR at the end of the run).
    log "Starting VASEL (U role) on U..."
    REMOTE_VASEL_PID="$(remote_start_bg "cd '$REMOTE_ROOT_BUILD' || exit 1; nohup setsid ./vasel_runner </dev/null >'$REMOTE_STD_LOG_VASEL' 2>&1 & echo \$!")" || true
    [[ "$REMOTE_VASEL_PID" =~ ^[0-9]+$ ]] || die "Failed to start/obtain the VASEL PID on U."
    log "Waiting ${TWO_STARTUP_DELAY}s for VASEL on U to initialise..."
    sleep "$TWO_STARTUP_DELAY"
    if ! remote_cmd "kill -0 '$REMOTE_VASEL_PID' >/dev/null 2>&1"; then
        remote_cmd "tail -n 25 '$REMOTE_STD_LOG_VASEL' 2>/dev/null" >&2 || true
        die "VASEL on U failed to stay running."
    fi

    log "Starting hormozu-mock-v2 on U..."
    REMOTE_HORMOZU_PID="$(remote_start_bg "cd '$REMOTE_ROOT_BUILD' || exit 1; nohup setsid ./hormozu-mock-v2 0 </dev/null >'$REMOTE_STD_LOG_HORMOZU' 2>&1 & echo \$!")" || true
    [[ "$REMOTE_HORMOZU_PID" =~ ^[0-9]+$ ]] || die "Failed to start/obtain the hormozu-mock-v2 PID on U."
    log "Waiting ${TWO_STARTUP_DELAY}s for hormozu-mock-v2 to connect..."
    sleep "$TWO_STARTUP_DELAY"
    two_check_processes

    log "Waiting ${STARTUP_SETTLE_SEC}s for C and U to settle before the first request..."
    sleep "$STARTUP_SETTLE_SEC"
    two_check_processes
    log "VASEL C (PID $LOCAL_VASEL_PID), VASEL U (PID $REMOTE_VASEL_PID) and hormozu-mock-v2 (PID $REMOTE_HORMOZU_PID) are running."
}

# Start a privileged "tail -n 0 -F /var/log/syslog | grep PATTERN >> OUTFILE" in its own
# session and print the PID of that session leader.
start_syslog_tail() {
    local pattern="$1" outfile="$2"
    local cmd="setsid bash -c 'tail -n 0 -F /var/log/syslog | grep --line-buffered -E \"$pattern\" >> \"$outfile\"' >/dev/null 2>&1 & echo \$!"
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' bash -lc "$cmd"
}

start_vasel_capture() {
    local batch_run_dir="$1"
    local local_log="$batch_run_dir/vasel_log_c"
    local local_pidfile="$batch_run_dir/vasel_tail_c.pid"
    local remote_pidfile="$REMOTE_ROOT_BUILD/vasel_tail_u.pid"

    if [[ "$RUN_MODE" == "single" ]]; then
        # Logs are written to build/vasel_log_c and build/vasel_log_u (grep vaselc /
        # vaselu). They are copied into the batch directory after the batch and then
        # removed from build/.
        local log_c="$SINGLE_LOG_C" log_u="$SINGLE_LOG_U"
        log "Starting fresh VASEL syslog capture (C and U roles)..."
        single_remove "$SINGLE_PCAP" "$log_c" "$log_u" "$SINGLE_ANALYSIS"
        : > "$log_c"
        : > "$log_u"

        LOCAL_TAIL_PID="$(start_syslog_tail "$SINGLE_LOG_PATTERN_C" "$log_c")"
        printf '%s\n' "$LOCAL_TAIL_PID" > "$local_pidfile"
        [[ "$LOCAL_TAIL_PID" =~ ^[0-9]+$ ]] || die "Failed to start VASEL log capture (C role)."

        REMOTE_TAIL_PID="$(start_syslog_tail "$SINGLE_LOG_PATTERN_U" "$log_u")"
        [[ "$REMOTE_TAIL_PID" =~ ^[0-9]+$ ]] || die "Failed to start VASEL log capture (U role)."
        return 0
    fi

    log "Starting fresh VASEL syslog capture on C and U..."
    rm -f "$BUILD_DIR/vasel_log_c" "$BUILD_DIR/captured_file.pcap" 2>/dev/null || true
    rm -f "$local_log"

    # Run the privileged tail under sudo, but return the PID through stdout.
    # Do not have the sudo shell create a user-readable PID file: that would
    # make the file root-owned and the following non-root cat would fail.
    local local_cmd="setsid bash -c 'tail -n 0 -F /var/log/syslog | grep --line-buffered vasel >> \"$local_log\"' >/dev/null 2>&1 & echo \$!"
    LOCAL_TAIL_PID="$(printf '%s\n' "$SUDO_PASS" | sudo -S -p '' bash -lc "$local_cmd")"
    printf '%s\n' "$LOCAL_TAIL_PID" > "$local_pidfile"
    [[ "$LOCAL_TAIL_PID" =~ ^[0-9]+$ ]] || die "Failed to start VASEL log capture on C."

    REMOTE_TAIL_PID="$(remote_sudo "rm -f '$REMOTE_ROOT_BUILD/vasel_log_c' '$REMOTE_ROOT_BUILD/vasel_log_u' '$REMOTE_ROOT_BUILD/captured_file.pcap' '$remote_pidfile'; touch '$REMOTE_ROOT_BUILD/vasel_log_u'; setsid bash -c 'tail -n 0 -F /var/log/syslog | grep --line-buffered vasel >> \"$REMOTE_ROOT_BUILD/vasel_log_u\"' >/dev/null 2>&1 & echo \$! > '$remote_pidfile'; chmod 644 '$remote_pidfile'; echo \$!")"
    [[ "$REMOTE_TAIL_PID" =~ ^[0-9]+$ ]] || die "Failed to start VASEL log capture on U."
}

stop_vasel_capture() {
    log "Stopping VASEL log capture on C and U..."
    if [[ -n "${LOCAL_TAIL_PID:-}" ]]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -TERM -- "-$LOCAL_TAIL_PID" >/dev/null 2>&1 || \
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -TERM "$LOCAL_TAIL_PID" >/dev/null 2>&1 || true
        LOCAL_TAIL_PID=""
    fi
    stop_u_tail
    sleep 1
}



start_tcpdump() {
    local pcap="$1"
    local pidfile="$RUN_DIR/tcpdump.pid"
    # Return the privileged tcpdump PID through stdout so the PID file remains
    # owned by the normal user rather than root.
    local cmd="nohup tcpdump -i any -n -s 0 -U '$TCPDUMP_FILTER' -w \"$pcap\" >/dev/null 2>&1 & echo \$!"
    LOCAL_TCPDUMP_PID="$(printf '%s\n' "$SUDO_PASS" | sudo -S -p '' bash -lc "$cmd")"
    printf '%s\n' "$LOCAL_TCPDUMP_PID" > "$pidfile"
    [[ "$LOCAL_TCPDUMP_PID" =~ ^[0-9]+$ ]] || die "Failed to start tcpdump."
}

stop_tcpdump() {
    if [[ -n "${LOCAL_TCPDUMP_PID:-}" ]]; then
        log "Stopping tcpdump..."
        printf '%s\n' "$SUDO_PASS" | sudo -S -p '' kill -INT "$LOCAL_TCPDUMP_PID" >/dev/null 2>&1 || true
        sleep 1
        LOCAL_TCPDUMP_PID=""
    fi
}



snapshot_shm() {
    local local_json="$BUILD_DIR/current_status_shm.json"
    local merged_json="$BUILD_DIR/current_status_shm_merge_with_pgwc_teid.json"
    if [[ "$RUN_MODE" == "single" ]]; then
        # Single machine: dump locally and copy within the same build directory (no scp).
        # dump_shm_to_json writes build/shm_state/current_status_shm.json and
        # current_status_shm_merge reads exactly that file (no copy elsewhere).
        log "Taking SHM snapshot..."
        if (( ${EXT_ACTIVE:-0} )); then
            local snapshot_owner="$(id -u):$(id -g)"
            local snapshot_cmd
            printf -v snapshot_cmd 'rm -f %q; cd %q && ./dump_shm_to_json && chown %q %q' \
                "$SINGLE_SHM_JSON" "$BUILD_DIR" "$snapshot_owner" "$SINGLE_SHM_JSON"
            local_sudo "$snapshot_cmd" || die "dump_shm_to_json failed"
        else
            rm -f "$SINGLE_SHM_JSON"
            (cd "$BUILD_DIR" && ./dump_shm_to_json) || die "dump_shm_to_json failed"
        fi
        [[ -f "$SINGLE_SHM_JSON" ]] || die "SHM snapshot was not created: $SINGLE_SHM_JSON"
        local_json="$SINGLE_SHM_JSON"
        rm -f "$merged_json" "$SINGLE_SHM_DIR/current_status_shm_merge_with_pgwc_teid.json"
    else
        log "Taking SHM snapshot from U..."
        local remote_json="$REMOTE_ROOT_BUILD/shm_state/current_status_shm.json"
        remote_cmd "cd '$REMOTE_ROOT_BUILD' && ./dump_shm_to_json" || die "dump_shm_to_json failed on U"
        scp -q "$REMOTE_USER@$U_IP:$remote_json" "$local_json" || die "Failed to copy SHM snapshot from U"
    fi
    local_exec "cd '$BUILD_DIR' && ./current_status_shm_merge shm_db '$local_json'" || die "current_status_shm_merge failed"
    if [[ "$RUN_MODE" == "single" && ! -f "$merged_json" \
          && -f "$SINGLE_SHM_DIR/current_status_shm_merge_with_pgwc_teid.json" ]]; then
        merged_json="$SINGLE_SHM_DIR/current_status_shm_merge_with_pgwc_teid.json"
    fi
    [[ -f "$merged_json" ]] || die "Missing merged SHM snapshot: $merged_json"
    SHM_SNAPSHOT_JSON="$local_json"
    SHM_SNAPSHOT_MERGED_JSON="$merged_json"
}

create_batch_input() {
    local type="$1" count="$2" out="$3"

    # Licensing mode with "fixed requests": the first run generates the batch input and stores
    # it; every later run (other flags / repetitions) copies the stored file instead of
    # calling session_agent again. The batch key is <batch number>_<type>_<count>, so the
    # (identical) execution plan maps every batch to the same stored request set.
    local fixed_file=""
    if (( LIC_ACTIVE && LIC_FIXED_REQUESTS )) && [[ -n "$LIC_FIXED_DIR" ]]; then
        fixed_file="$LIC_FIXED_DIR/$(printf 'batch_%04d_%s_%06d.json' "$BATCH_NO" "$type" "$count")"
        if [[ -s "$fixed_file" ]]; then
            log "Fixed requests: reusing $(basename "$fixed_file") (no new generation)."
            cp -f -- "$fixed_file" "$out" || die "Could not copy the fixed request file $fixed_file"
            # hormozc-mock-v3 merges the response causes back into the file that session_agent
            # normally leaves in build/output (it reports "Cannot open merged file" otherwise).
            # session_agent is not called here, so restore that canonical file from the stored
            # request set, exactly as session_agent would have written it.
            mkdir -p "$OUTPUT_DIR"
            local canon
            case "$type" in
                EST)
                    if (( EST_OFFSET == 0 )); then canon="$OUTPUT_DIR/merged_output.json"
                    else canon="$OUTPUT_DIR/merged_output_establishment_snapshot.json"; fi
                    EST_OFFSET=$((EST_OFFSET + count)) ;;
                MOD) canon="$OUTPUT_DIR/merged_output_2.json"; MOD_OFFSET=$((MOD_OFFSET + count)) ;;
                DEL) canon="$OUTPUT_DIR/merged_output_deletion.json"; DEL_OFFSET=$((DEL_OFFSET + count)) ;;
                *) die "Unknown batch type: $type" ;;
            esac
            cp -f -- "$fixed_file" "$canon" || die "Could not restore $canon from the fixed request file"
            return 0
        fi
    fi

    case "$type" in
        EST)
            if (( EST_OFFSET == 0 )); then
                rm -f "$OUTPUT_DIR/merged_output.json"
                local_exec "cd '$BUILD_DIR' && ./session_agent -n '$count' -e 100 -m 0" || die "session_agent establishment generation failed"
                [[ -f "$OUTPUT_DIR/merged_output.json" ]] || die "Missing merged_output.json"
                cp "$OUTPUT_DIR/merged_output.json" "$out"
            else
                snapshot_shm
                rm -f "$OUTPUT_DIR/merged_output_establishment_snapshot.json"
                local_exec "cd '$BUILD_DIR' && ./session_agent --establish-from '$SHM_SNAPSHOT_MERGED_JSON' --all -n '$count' -o '$OUTPUT_DIR/merged_output_establishment_snapshot.json'" || die "session_agent establish-from generation failed"
                [[ -f "$OUTPUT_DIR/merged_output_establishment_snapshot.json" ]] || die "Missing merged_output_establishment_snapshot.json"
                cp "$OUTPUT_DIR/merged_output_establishment_snapshot.json" "$out"
            fi
            EST_OFFSET=$((EST_OFFSET + count))
            ;;
        MOD)
            snapshot_shm
            rm -f "$OUTPUT_DIR/merged_output_2.json"
            local_exec "cd '$BUILD_DIR' && ./session_agent --modify-from '$SHM_SNAPSHOT_MERGED_JSON' --all -n '$count' -o '$OUTPUT_DIR/merged_output_2.json'" || die "session_agent modification generation failed"
            [[ -f "$OUTPUT_DIR/merged_output_2.json" ]] || die "Missing merged_output_2.json"
            cp "$OUTPUT_DIR/merged_output_2.json" "$out"
            MOD_OFFSET=$((MOD_OFFSET + count))
            ;;
        DEL)
            snapshot_shm
            rm -f "$OUTPUT_DIR/merged_output_deletion.json"
            local_exec "cd '$BUILD_DIR' && ./session_agent --delete-from '$SHM_SNAPSHOT_MERGED_JSON' --all -n '$count' -o '$OUTPUT_DIR/merged_output_deletion.json'" || die "session_agent deletion generation failed"
            [[ -f "$OUTPUT_DIR/merged_output_deletion.json" ]] || die "Missing merged_output_deletion.json"
            cp "$OUTPUT_DIR/merged_output_deletion.json" "$out"
            DEL_OFFSET=$((DEL_OFFSET + count))
            ;;
        *) die "Unknown batch type: $type" ;;
    esac

    if [[ -n "$fixed_file" ]]; then
        cp -f -- "$out" "$fixed_file" || die "Could not store the fixed request file $fixed_file"
        log "Fixed requests: stored $(basename "$fixed_file") for all later runs."
    fi
}

run_hormoz_send() {
    local input_file="$1" out_file="$2" tag="$3" cause_type="$4"
    local mock_log="$LOG_DIR/hormoz_${tag}.log"
    local fifo="$RUN_DIR/hormoz_${tag}.fifo"
    local generated_file
    case "$cause_type" in
        EST) generated_file="$OUTPUT_DIR/merged_with_cause.json" ;;
        MOD) generated_file="$OUTPUT_DIR/merged_with_cause_modification.json" ;;
        DEL) generated_file="$OUTPUT_DIR/merged_with_cause_deletion.json" ;;
        *) die "Unknown Hormoz request type: $cause_type" ;;
    esac
    rm -f "$generated_file" "$fifo"
    mkfifo "$fifo"
    # Open O_RDWR before launching the reader to avoid FIFO open deadlock.
    exec {hormoz_fd}<>"$fifo"
    log "Starting hormozc-mock-v3 for $tag..."
    local hormoz_pid
    if (( EXT_ACTIVE )); then
        hormoz_pid="$(start_root_hormozc_mock "$fifo" "$mock_log")" \
            || die "Could not start root-owned hormozc-mock-v3 for $tag. See $mock_log"
    else
        (cd "$BUILD_DIR" && ./hormozc-mock-v3 < "$fifo" >"$mock_log" 2>&1) &
        hormoz_pid=$!
    fi
    LOCAL_BATCH_HORMOZC_PID="$hormoz_pid"
    printf '%s\n' 1 >&"$hormoz_fd"
    printf '%s\n' "$input_file" >&"$hormoz_fd"

    # Send option 3 only after the initial menu/input sequence has been accepted.
    # We keep the same process open and use a FIFO; option 0 is never sent to a
    # new Hormoz process.
    printf '%s\n' 3 >&"$hormoz_fd"
    log "Waiting for option 3 processing to finish..."

    # Wait for the Hormoz output to settle, then apply the user's 30-second
    # retry/background wait before option 0.
    local elapsed=0 quiet=0 last_size=0 size=0
    while local_hormoz_alive "$hormoz_pid"; do
        size=$(wc -c < "$mock_log" 2>/dev/null || echo 0)
        if (( size == last_size )); then quiet=$((quiet + 1)); else quiet=0; last_size=$size; fi
        if (( quiet >= 15 )); then break; fi
        if (( elapsed >= 300 )); then
            exec {hormoz_fd}>&-
            local_hormoz_stop "$hormoz_pid"
            if (( ! EXT_ACTIVE )); then wait "$hormoz_pid" >/dev/null 2>&1 || true; fi
            LOCAL_BATCH_HORMOZC_PID=""
            rm -f "$fifo"
            die "Timed out waiting for hormozc-mock-v3 option 3 for $tag. See $mock_log"
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done

    log "Option 3 finished for $tag; waiting ${HORMOZ_OPTION3_DELAY}s before option 0..."
    sleep "$HORMOZ_OPTION3_DELAY"
    printf '%s\n' 0 >&"$hormoz_fd"
    exec {hormoz_fd}>&-

    local post=0
    while local_hormoz_alive "$hormoz_pid"; do
        if (( post >= 120 )); then
            local_hormoz_stop "$hormoz_pid"
            if (( ! EXT_ACTIVE )); then wait "$hormoz_pid" >/dev/null 2>&1 || true; fi
            LOCAL_BATCH_HORMOZC_PID=""
            rm -f "$fifo"
            die "Timed out waiting for hormozc-mock-v3 to exit for $tag. See $mock_log"
        fi
        sleep 1
        post=$((post + 1))
    done
    if (( ! EXT_ACTIVE )); then wait "$hormoz_pid" >/dev/null 2>&1 || true; fi
    LOCAL_BATCH_HORMOZC_PID=""
    [[ -f "$generated_file" ]] || die "Missing $(basename "$generated_file") for $tag. See $mock_log"
    cp "$generated_file" "$out_file"
    rm -f "$fifo"
}

copy_to_u() {
    local local_file="$1" remote_file="$2"
    scp -q "$local_file" "$REMOTE_USER@$U_IP:$remote_file"
}

get_up_pfcp_verify_flags() {
    if [[ "$RUN_MODE" == "single" ]]; then
        printf '%s' "$UP_PFCP_VERIFY_FLAGS_SINGLE"
    else
        printf '%s' "$UP_PFCP_VERIFY_FLAGS_TWO"
    fi
}

# Remove the analyzer output, the verifier report and the SHM snapshot of an earlier batch/run
# on U before they are regenerated. Without this, a file that cannot be overwritten (e.g.
# root-owned, left by a Licensed External run, whose remote commands run as root) or a tool
# that fails silently makes the script copy the OLD report/analysis back as if it were new.
clean_remote_verify_outputs() {
    local remote_dir="$1" analysis_r="$2" report_r="$3"
    remote_sudo "rm -f '$analysis_r' '$report_r' '$remote_dir/shm_state/current_status_shm.json'; if [ -d '$remote_dir/shm_state' ]; then chown -R '$REMOTE_USER' '$remote_dir/shm_state'; fi; true" >/dev/null 2>&1 \
        || warn "Could not clean stale verifier outputs on U ($remote_dir)."
}

run_verifier_remote() {
    local request_file="$1" report="$2" pcap="$3" log_c="$4" tag="$5"
    local remote_dir="$REMOTE_PROJECT_ROOT/build"
    # Transfer exactly: request JSON + pcap + vasel_log_c. vasel_log_u stays on U.
    copy_to_u "$request_file" "$remote_dir/$(basename "$request_file")"
    copy_to_u "$pcap" "$remote_dir/captured_file.pcap"
    copy_to_u "$log_c" "$remote_dir/vasel_log_c"

    local request_r="$remote_dir/$(basename "$request_file")"
    local analysis_r="$remote_dir/vasel_analysis.json"
    local report_r="$remote_dir/$(basename "$report")"
    clean_remote_verify_outputs "$remote_dir" "$analysis_r" "$report_r"

    log "Running vasel_log_analyzer on U for $tag..."
    set +e
    remote_cmd "cd '$remote_dir' && ./vasel_log_analyzer '$remote_dir/vasel_log_c' '$remote_dir/vasel_log_u' '$analysis_r'"
    local analyzer_rc=$?
    set -e
    if [[ "$analyzer_rc" -ne 0 ]]; then
        warn "vasel_log_analyzer returned exit code $analyzer_rc for $tag; continuing to up-pfcp-verify."
    fi
    remote_cmd "test -f '$analysis_r'" || die "vasel_log_analyzer did not create $analysis_r for $tag"

    # EST and MOD verification need a fresh SHM snapshot immediately before
    # up-pfcp-verify. The snapshot is required so verifier checks against the
    # current SHM state after the PFCP procedure has completed.
    local snapshot_r=""
    if [[ "$tag" == *"_EST_"* || "$tag" == *"_MOD_"* ]]; then
        snapshot_r="$remote_dir/shm_state/current_status_shm.json"
        log "Taking final SHM snapshot on U before up-pfcp-verify for $tag..."
        remote_cmd "cd '$remote_dir' && ./dump_shm_to_json" || die "dump_shm_to_json failed on U for $tag"
        remote_cmd "test -f '$snapshot_r'" || die "SHM snapshot was not created: $snapshot_r"
    fi

    log "Running up-pfcp-verify on U for $tag..."
    local verifier_rc=0
    set +e
    if [[ "$tag" == *"_EST_"* || "$tag" == *"_MOD_"* ]]; then
        remote_cmd "cd '$remote_dir' && ./up-pfcp-verify -i '$request_r' -o '$report_r' --pcap '$remote_dir/captured_file.pcap' --periodic-log '$analysis_r' --shm_snapshot '$snapshot_r' $(get_up_pfcp_verify_flags) -g 3"
        verifier_rc=$?
    else
        remote_cmd "cd '$remote_dir' && ./up-pfcp-verify -i '$request_r' -o '$report_r' --pcap '$remote_dir/captured_file.pcap' --periodic-log '$analysis_r' $(get_up_pfcp_verify_flags) -g 3"
        verifier_rc=$?
    fi
    set -e
    if ! scp -q "$REMOTE_USER@$U_IP:$report_r" "$report"; then
        warn "Verifier did not produce an HTML report for $tag (exit=$verifier_rc)"
    fi
    printf '%s\n' "$verifier_rc" > "${report%.html}.exitcode"
}

# Single-machine verifier: analyzer and verifier run locally on the canonical files in
# build/ (vasel_log_c, vasel_log_u, captured_file.pcap, vasel_analysis.json,
# shm_state/current_status_shm.json, output/merged_with_cause*.json). Afterwards the
# useful files are copied into the batch directory / run directory and the temporary
# ones are removed from build/.
run_verifier_local() {
    local verify_input="$1" report="$2" batch_run_dir="$3" tag="$4"
    local suffix="${report##*_pdr-verify-report_}"
    local tmp_report="$BUILD_DIR/pdr-verify-report_${suffix}"

    log "Running vasel_log_analyzer for $tag..."
    set +e
    (cd "$BUILD_DIR" && ./vasel_log_analyzer "$SINGLE_LOG_C" "$SINGLE_LOG_U" "$SINGLE_ANALYSIS")
    local analyzer_rc=$?
    set -e
    if [[ "$analyzer_rc" -ne 0 ]]; then
        warn "vasel_log_analyzer returned exit code $analyzer_rc for $tag; continuing to up-pfcp-verify."
    fi
    [[ -f "$SINGLE_ANALYSIS" ]] || die "vasel_log_analyzer did not create $SINGLE_ANALYSIS for $tag"

    # EST and MOD verification need a fresh SHM snapshot immediately before
    # up-pfcp-verify (same rule as in two-machine mode).
    local use_snapshot=0
    if [[ "$tag" == *"_EST_"* || "$tag" == *"_MOD_"* ]]; then
        use_snapshot=1
        log "Taking final SHM snapshot before up-pfcp-verify for $tag..."
        # Licensed client_loader creates the shared-memory objects as root, so
        # dump_shm_to_json must run with sudo in Licensed External mode. Give the
        # resulting JSON back to the invoking user so up-pfcp-verify and collection
        # can read it without requiring root.
        if (( ${EXT_ACTIVE:-0} )); then
            local snapshot_owner="$(id -u):$(id -g)"
            local snapshot_cmd
            printf -v snapshot_cmd 'rm -f %q; cd %q && ./dump_shm_to_json && chown %q %q' \
                "$SINGLE_SHM_JSON" "$BUILD_DIR" "$snapshot_owner" "$SINGLE_SHM_JSON"
            local_sudo "$snapshot_cmd" || die "dump_shm_to_json failed for $tag"
        else
            (cd "$BUILD_DIR" && ./dump_shm_to_json) || die "dump_shm_to_json failed for $tag"
        fi
        [[ -f "$SINGLE_SHM_JSON" ]] || die "SHM snapshot was not created: $SINGLE_SHM_JSON"
    fi

    log "Running up-pfcp-verify for $tag..."
    rm -f "$tmp_report"
    local verifier_rc=0
    set +e
    if (( ${EXT_ACTIVE:-0} )); then
        # In Licensed External mode client_loader creates vasel_up_shm_db as root.
        # The DEL verifier opens that live SHM directly (unlike EST/MOD, which
        # also consume a JSON snapshot), so run the verifier as root for every
        # operation. Return ownership of the HTML report to the invoking user.
        local verifier_cmd report_owner
        report_owner="$(id -u):$(id -g)"
        printf -v verifier_cmd 'cd %q && ./up-pfcp-verify -i %q -o %q --pcap %q --periodic-log %q' \
            "$BUILD_DIR" "$verify_input" "$tmp_report" "$SINGLE_PCAP" "$SINGLE_ANALYSIS"
        if (( use_snapshot )); then
            printf -v verifier_cmd '%s --shm_snapshot %q' "$verifier_cmd" "$SINGLE_SHM_JSON"
        fi
        verifier_cmd+=" $(get_up_pfcp_verify_flags) -g 3"
        printf -v verifier_cmd '%s && chown %q %q' "$verifier_cmd" "$report_owner" "$tmp_report"
        local_sudo "$verifier_cmd"
        verifier_rc=$?
    elif (( use_snapshot )); then
        (cd "$BUILD_DIR" && ./up-pfcp-verify -i "$verify_input" -o "$tmp_report" --pcap "$SINGLE_PCAP" --periodic-log "$SINGLE_ANALYSIS" --shm_snapshot "$SINGLE_SHM_JSON" $(get_up_pfcp_verify_flags) -g 3)
        verifier_rc=$?
    else
        (cd "$BUILD_DIR" && ./up-pfcp-verify -i "$verify_input" -o "$tmp_report" --pcap "$SINGLE_PCAP" --periodic-log "$SINGLE_ANALYSIS" $(get_up_pfcp_verify_flags) -g 3)
        verifier_rc=$?
    fi
    set -e

    # ---- collect results into the run directory ------------------------------------
    log "Collecting results for $tag into $batch_run_dir ..."
    local ok=1
    if [[ -f "$tmp_report" ]]; then
        single_collect "$tmp_report" "$report" || { warn "Could not copy the verifier report for $tag"; ok=0; }
    else
        warn "Verifier did not produce an HTML report for $tag (exit=$verifier_rc)"
    fi
    printf '%s\n' "$verifier_rc" > "${report%.html}.exitcode"

    single_collect "$SINGLE_PCAP"     "$batch_run_dir/captured_file.pcap"  || { warn "pcap not found for $tag"; ok=0; }
    single_collect "$SINGLE_LOG_C"    "$batch_run_dir/vasel_log_c"         || { warn "vasel_log_c not found for $tag"; ok=0; }
    single_collect "$SINGLE_LOG_U"    "$batch_run_dir/vasel_log_u"         || { warn "vasel_log_u not found for $tag"; ok=0; }
    single_collect "$SINGLE_ANALYSIS" "$batch_run_dir/vasel_analysis.json" || { warn "vasel_analysis.json not found for $tag"; ok=0; }
    if (( use_snapshot )); then
        single_collect "$SINGLE_SHM_JSON" "$batch_run_dir/shm_snapshot_final.json" || { warn "final SHM snapshot not found for $tag"; ok=0; }
    fi
    # The request JSON (input of up-pfcp-verify) was already copied into the batch
    # directory by run_hormoz_send; make sure it is there before deleting the original.
    [[ -f "$batch_run_dir/$(basename "$verify_input")" ]] || { single_collect "$verify_input" "$batch_run_dir/$(basename "$verify_input")" || ok=0; }

    if (( ok )); then
        single_remove "$tmp_report"
        single_cleanup_build
    else
        warn "Some results could not be collected for $tag; temporary files were left in $BUILD_DIR for inspection."
    fi
}

run_batch() {
    local type="$1" count="$2"
    BATCH_NO=$((BATCH_NO + 1))
    local batch_name="batch_$(printf '%04d' "$BATCH_NO")_${type}_$(printf '%06d' "$count")"
    local batch_run_dir="$BATCH_DIR/$batch_name"
    mkdir -p "$batch_run_dir"
    log "===== $batch_name ====="
    if (( EXT_ACTIVE )); then licensed_check_processes; fi
    if [[ "$RUN_MODE" == "single" ]] && (( ! EXT_ACTIVE )); then single_check_processes; fi
    if [[ "$RUN_MODE" == "two" ]] && (( ! EXT_ACTIVE )); then two_check_processes; fi

    local est_offset_before="$EST_OFFSET"
    local batch_input="$batch_run_dir/input.json"
    create_batch_input "$type" "$count" "$batch_input"

    # Keep the SHM snapshots that were used to generate this batch's input.
    if [[ "$RUN_MODE" == "single" ]] && { [[ "$type" != "EST" ]] || (( est_offset_before != 0 )); }; then
        single_collect "$SINGLE_SHM_JSON" "$batch_run_dir/shm_snapshot_before.json" || true
        single_collect "$SHM_SNAPSHOT_MERGED_JSON" "$batch_run_dir/shm_snapshot_before_merged.json" || true
    fi

    # VASEL and SHM remain running; only capture artifacts are reset.
    start_vasel_capture "$batch_run_dir"
    local pcap="$batch_run_dir/captured_file.pcap"
    # Single machine: tcpdump writes build/captured_file.pcap, which is copied into
    # the batch directory after the batch.
    if [[ "$RUN_MODE" == "single" ]]; then pcap="$SINGLE_PCAP"; fi
    start_tcpdump "$pcap"

    local request_file
    case "$type" in
        EST) request_file="$batch_run_dir/merged_with_cause.json" ;;
        MOD) request_file="$batch_run_dir/merged_with_cause_modification.json" ;;
        DEL) request_file="$batch_run_dir/merged_with_cause_deletion.json" ;;
        *) die "Unknown batch type: $type" ;;
    esac

    run_hormoz_send "$batch_input" "$request_file" "$batch_name" "$type"

    # After option 0, wait the configured delay before stopping tcpdump
    # and both VASEL tail processes.
    log "Waiting ${CAPTURE_STOP_DELAY}s before stopping capture for $batch_name..."
    sleep "$CAPTURE_STOP_DELAY"
    stop_tcpdump
    stop_vasel_capture

    # Reports are generated on U and copied back to the run root directory,
    # next to index.html. Use a batch-specific filename so multiple batches
    # of the same type never overwrite each other.
    local report
    case "$type" in
        EST)
            if (( est_offset_before == 0 )); then
                report="$REPORT_DIR/${batch_name}_pdr-verify-report_establishment.html"
            else
                report="$REPORT_DIR/${batch_name}_pdr-verify-report_est_snpsh.html"
            fi
            ;;
        MOD)
            report="$REPORT_DIR/${batch_name}_pdr-verify-report_modification.html"
            ;;
        DEL)
            report="$REPORT_DIR/${batch_name}_pdr-verify-report_deletion.html"
            ;;
        *)
            die "Unknown batch type: $type"
            ;;
    esac

    if [[ "$RUN_MODE" == "single" ]]; then
        # up-pfcp-verify reads the request JSON generated by hormozc-mock-v3 in build/output.
        local verify_input
        case "$type" in
            EST) verify_input="$OUTPUT_DIR/merged_with_cause.json" ;;
            MOD) verify_input="$OUTPUT_DIR/merged_with_cause_modification.json" ;;
            DEL) verify_input="$OUTPUT_DIR/merged_with_cause_deletion.json" ;;
        esac
        run_verifier_local "$verify_input" "$report" "$batch_run_dir" "$batch_name"
    else
        run_verifier_remote "$request_file" "$report" "$pcap" "$batch_run_dir/vasel_log_c" "$batch_name"
    fi
    cp "$batch_input" "$WORK_DIR/last_batch_input.json"
    log "Completed $batch_name"
}

run_timed_hormoz_waiter() {
    local mock_log="$LOG_DIR/hormoz_timed.log"
    local fifo="$RUN_DIR/hormoz_timed.fifo"

    rm -f "$fifo"
    mkfifo "$fifo"
    exec {TIMED_HORMOZC_FD}<>"$fifo"
    log "Starting hormozc-mock-v3 in timed wait mode..."
    if (( EXT_ACTIVE )); then
        LOCAL_TIMED_HORMOZC_PID="$(start_root_hormozc_mock "$fifo" "$mock_log")" \
            || die "Could not start root-owned hormozc-mock-v3 in timed mode. See $mock_log"
    else
        (cd "$BUILD_DIR" && ./hormozc-mock-v3 < "$fifo" >"$mock_log" 2>&1) &
        LOCAL_TIMED_HORMOZC_PID=$!
    fi

    printf '%s\n' 8 >&"$TIMED_HORMOZC_FD"
    sleep 1
    local_hormoz_alive "$LOCAL_TIMED_HORMOZC_PID" \
        || die "hormozc-mock-v3 did not stay running in timed wait mode. See $mock_log"
}

run_timed_session_agent() {
    local agent_log="$LOG_DIR/session_agent_timed.log"
    local input_file="$RUN_DIR/session_agent_timed_input.txt"
    local output_json="$OUTPUT_DIR/timed_requests.json"
    local sent_requests_json="$OUTPUT_DIR/timed_requests_sent_requests.json"

    # Timed mode can produce both the live/generated request stream and a
    # sent-requests artifact. Both belong exclusively to the timed scenario.
    rm -f "$output_json" "$sent_requests_json" "$OUTPUT_DIR/timed_requests_final_state.json"

    # Feed the interactive Timed menu through a regular file instead of a FIFO.
    # This avoids a wrapper/subshell deadlock and lets $! refer to the real
    # session_agent process. Keep the input file as a run artifact for debugging.
    {
        printf '%s\n' "$TIMED_MODE"
        if [[ "$TIMED_MODE" == "2" ]]; then
            printf '%s\n' "$TIMED_DURATION"
        fi
    } > "$input_file"

    # Create the log before launching the process so its existence itself is
    # a reliable indication that the live output path was initialized.
    : > "$agent_log"

    log "Starting session_agent timed scenario..."
    log "session_agent output will be shown live below and saved to $agent_log"
    log "session_agent control input: $input_file"

    # exec is intentional: the background PID below becomes the actual
    # session_agent PID, not an intermediate bash subshell.
    (
        cd "$BUILD_DIR" || exit 127
        exec stdbuf -oL -eL ./session_agent \
            --timed-scenario timed_scenario.example.txt \
            -o output/timed_requests.json \
            < "$input_file" \
            > >(tee -a "$agent_log") 2>&1
    ) &
    local agent_pid=$!

    log "session_agent PID: $agent_pid"

    local waited=0
    local last_progress_log=0
    while :; do
        # A direct child may briefly remain as a zombie until wait() collects it.
        # Treat a missing /proc entry or zombie state as process completion.
        if [[ ! -r "/proc/$agent_pid/stat" ]]; then
            break
        fi
        local proc_state
        proc_state="$(awk '{print $3}' "/proc/$agent_pid/stat" 2>/dev/null || true)"
        [[ "$proc_state" == "Z" ]] && break

        if (( waited > 0 && waited - last_progress_log >= 10 )); then
            log "session_agent is still running (PID $agent_pid, elapsed: ${waited}s). Live session_agent output is shown above."
            last_progress_log=$waited
        fi
        if (( waited >= 86400 )); then
            kill -TERM "$agent_pid" >/dev/null 2>&1 || true
            wait "$agent_pid" >/dev/null 2>&1 || true
            die "Timed session_agent exceeded the maximum execution wait. See $agent_log"
        fi
        sleep 1
        waited=$((waited + 1))
    done

    local agent_rc=0
    wait "$agent_pid" || agent_rc=$?
    (( agent_rc == 0 )) || die "session_agent timed scenario failed with exit code $agent_rc. See $agent_log"

    [[ -f "$OUTPUT_DIR/timed_requests_final_state.json" ]] \
        || die "Missing $OUTPUT_DIR/timed_requests_final_state.json after timed scenario. See $agent_log"

    # This artifact is produced by session_agent in build/output and must be
    # preserved under the timed batch directory before any build cleanup.
    [[ -f "$sent_requests_json" ]] \
        || die "Missing $sent_requests_json after timed scenario. See $agent_log"
}

stop_timed_hormoz_waiter() {
    [[ -n "${LOCAL_TIMED_HORMOZC_PID:-}" ]] || return 0

    # Option 0 cleanly exits hormozc-mock-v3 after option 8 has finished receiving
    # the timed request stream. Fall back to TERM if the process is no longer
    # accepting menu input.
    if [[ -n "${TIMED_HORMOZC_FD:-}" ]]; then
        printf '%s\n' 0 >&"$TIMED_HORMOZC_FD" 2>/dev/null || true
        exec {TIMED_HORMOZC_FD}>&- 2>/dev/null || true
        TIMED_HORMOZC_FD=""
    fi

    local waited=0
    while local_hormoz_alive "$LOCAL_TIMED_HORMOZC_PID" && (( waited < 30 )); do
        sleep 1
        waited=$((waited + 1))
    done
    if local_hormoz_alive "$LOCAL_TIMED_HORMOZC_PID"; then
        local_hormoz_stop "$LOCAL_TIMED_HORMOZC_PID"
    fi
    if (( ! EXT_ACTIVE )); then wait "$LOCAL_TIMED_HORMOZC_PID" >/dev/null 2>&1 || true; fi
    LOCAL_TIMED_HORMOZC_PID=""
    rm -f "$RUN_DIR/hormoz_timed.fifo"
}

run_timed_verifier_remote() {
    local request_file="$1" report="$2" pcap="$3" log_c="$4"
    local remote_dir="$REMOTE_PROJECT_ROOT/build"
    local request_r="$remote_dir/timed_requests_final_state.json"
    local analysis_r="$remote_dir/vasel_analysis.json"
    local snapshot_r="$remote_dir/shm_state/current_status_shm.json"
    local report_r="$remote_dir/$(basename "$report")"
    clean_remote_verify_outputs "$remote_dir" "$analysis_r" "$report_r"

    log "Copying timed request state, PCAP and C-role VASEL log to machine U..."
    copy_to_u "$request_file" "$request_r"
    copy_to_u "$pcap" "$remote_dir/captured_file.pcap"
    copy_to_u "$log_c" "$remote_dir/vasel_log_c"

    log "Running vasel_log_analyzer on U..."
    set +e
    remote_cmd "cd '$remote_dir' && ./vasel_log_analyzer '$remote_dir/vasel_log_c' '$remote_dir/vasel_log_u' '$analysis_r'"
    local analyzer_rc=$?
    set -e
    if [[ "$analyzer_rc" -ne 0 ]]; then
        warn "vasel_log_analyzer returned exit code $analyzer_rc; continuing to up-pfcp-verify."
    fi
    remote_cmd "test -f '$analysis_r'" || die "vasel_log_analyzer did not create $analysis_r"

    log "Taking final SHM snapshot on U..."
    remote_cmd "cd '$remote_dir' && ./dump_shm_to_json" || die "dump_shm_to_json failed on U"
    remote_cmd "test -f '$snapshot_r'" || die "SHM snapshot was not created: $snapshot_r"

    log "Running timed up-pfcp-verify on U..."
    local verifier_rc=0
    set +e
    remote_cmd "cd '$remote_dir' && ./up-pfcp-verify -i '$request_r' -o '$report_r' --pcap '$remote_dir/captured_file.pcap' --periodic-log '$analysis_r' --shm_snapshot '$snapshot_r' $(get_up_pfcp_verify_flags) -g 3 --timed"
    verifier_rc=$?
    set -e

    scp -q "$REMOTE_USER@$U_IP:$report_r" "$report" \
        || warn "Timed verifier did not produce an HTML report (exit=$verifier_rc)"
    printf '%s\n' "$verifier_rc" > "${report%.html}.exitcode"
}

run_timed_verifier_local() {
    local request_file="$1" report="$2" timed_run_dir="$3"
    local tmp_report="$BUILD_DIR/pdr-verify-report_timed.html"

    log "Running vasel_log_analyzer locally..."
    set +e
    (cd "$BUILD_DIR" && ./vasel_log_analyzer "$SINGLE_LOG_C" "$SINGLE_LOG_U" "$SINGLE_ANALYSIS")
    local analyzer_rc=$?
    set -e
    if [[ "$analyzer_rc" -ne 0 ]]; then
        warn "vasel_log_analyzer returned exit code $analyzer_rc; continuing to up-pfcp-verify."
    fi
    [[ -f "$SINGLE_ANALYSIS" ]] || die "vasel_log_analyzer did not create $SINGLE_ANALYSIS"

    log "Taking final SHM snapshot locally..."
    (cd "$BUILD_DIR" && ./dump_shm_to_json) || die "dump_shm_to_json failed"
    [[ -f "$SINGLE_SHM_JSON" ]] || die "SHM snapshot was not created: $SINGLE_SHM_JSON"

    log "Running timed up-pfcp-verify locally..."
    local verifier_rc=0
    set +e
    (cd "$BUILD_DIR" && ./up-pfcp-verify -i "$request_file" -o "$tmp_report" --pcap "$SINGLE_PCAP" --periodic-log "$SINGLE_ANALYSIS" --shm_snapshot "$SINGLE_SHM_JSON" $(get_up_pfcp_verify_flags) -g 3 --timed)
    verifier_rc=$?
    set -e

    if [[ -f "$tmp_report" ]]; then
        cp "$tmp_report" "$report"
    else
        warn "Timed verifier did not produce $tmp_report (exit=$verifier_rc)"
    fi
    printf '%s\n' "$verifier_rc" > "${report%.html}.exitcode"

    mkdir -p "$timed_run_dir"
    single_collect "$request_file" "$timed_run_dir/timed_requests_final_state.json" || true
    single_collect "$OUTPUT_DIR/timed_requests_sent_requests.json" "$timed_run_dir/timed_requests_sent_requests.json" || true
    single_collect "$SINGLE_PCAP" "$timed_run_dir/captured_file.pcap" || true
    single_collect "$SINGLE_LOG_C" "$timed_run_dir/vasel_log_c" || true
    single_collect "$SINGLE_LOG_U" "$timed_run_dir/vasel_log_u" || true
    single_collect "$SINGLE_ANALYSIS" "$timed_run_dir/vasel_analysis.json" || true
    single_collect "$SINGLE_SHM_JSON" "$timed_run_dir/shm_snapshot_final.json" || true
    single_collect "$report" "$timed_run_dir/$(basename "$report")" || true
    single_collect "$TIMED_SCENARIO_FILE" "$timed_run_dir/timed_scenario.example.txt" || true

    # Timed artifacts have now been collected into batches/timed_scenario;
    # remove the temporary verifier report only. The common single-machine
    # cleanup later removes the canonical build/output files.
    single_remove "$tmp_report"
}

build_plan_predefined() {
    local tmp="$WORK_DIR/plan.txt"
    : > "$tmp"
    case "$SCENARIO_ID" in
        1) (( EST_TOTAL > 0 )) && echo "EST $EST_TOTAL" >> "$tmp"; (( MOD_TOTAL > 0 )) && echo "MOD $MOD_TOTAL" >> "$tmp"; (( DEL_TOTAL > 0 )) && echo "DEL $DEL_TOTAL" >> "$tmp" ;;
        3) (( EST_TOTAL > 0 )) && echo "EST $EST_TOTAL" >> "$tmp"; (( DEL_TOTAL > 0 )) && echo "DEL $DEL_TOTAL" >> "$tmp"; (( MOD_TOTAL > 0 )) && echo "MOD $MOD_TOTAL" >> "$tmp" ;;
        6) cp "$WORK_DIR/manual_scenario.txt" "$tmp" ;;
        *) return 0 ;;
    esac
    # The last "(( n > 0 )) && echo ..." above returns 1 when that count is 0, which
    # would otherwise abort the whole script through "set -e".
    return 0
}

build_random_batch_plan() {
    local tmp="$WORK_DIR/plan.txt"
    : > "$tmp"

    # RANDOM_BATCH is feasibility-aware:
    # - the first batch is always EST;
    # - every emitted batch is MIN_BATCH..MAX_BATCH;
    # - the remaining requests of that same type must still be partitionable
    #   into valid batches, so we never create an impossible tail such as 221
    #   when the allowed range is 125..200;
    # - DEL is deferred when the current active EST pool is too small.
    local est=$EST_TOTAL mod=$MOD_TOTAL del=$DEL_TOTAL
    local active_est=0
    local mod_done=0
    local del_done=0
    local seed=$SEED
    local first=1

    # A remaining total is partitionable iff there is some number of batches k
    # for which k*MIN_BATCH <= remaining <= k*MAX_BATCH.
    remaining_partition_feasible() {
        local remaining="$1"
        (( remaining == 0 )) && return 0
        (( remaining >= MIN_BATCH )) || return 1
        local min_batches=$(( (remaining + MAX_BATCH - 1) / MAX_BATCH ))
        local max_batches=$(( remaining / MIN_BATCH ))
        (( min_batches <= max_batches ))
    }

    # Pick a random valid batch size for the current remaining total and max
    # capacity. The chosen size leaves either zero or a partitionable remainder.
    # MAX_BATCH is normally small (hundreds/thousands), so scanning this range
    # is cheap and makes the feasibility guarantee explicit.
    choose_batch_size() {
        local remaining="$1" max="$2" random_seed="$3"
        local candidates=() n=0
        local upper="$max"
        (( upper > remaining )) && upper=$remaining

        for (( n=MIN_BATCH; n<=upper; n++ )); do
            local tail=$((remaining - n))
            if remaining_partition_feasible "$tail"; then
                candidates+=("$n")
            fi
        done

        (( ${#candidates[@]} > 0 )) || return 1
        CHOSEN_BATCH="${candidates[$(( random_seed % ${#candidates[@]} ))]}"
        return 0
    }

    while (( est + mod + del > 0 )); do
        local eligible=()
        local est_max=0 mod_max=0 del_max=0

        if (( est > 0 )); then
            est_max=$est
            (( est_max > MAX_BATCH )) && est_max=$MAX_BATCH
            choose_batch_size "$est" "$est_max" "$seed" && eligible+=(EST)
        fi

        # MOD requests consume a session's one-time modification eligibility.
        # Therefore only sessions not already modified AND not reserved for
        # pending DEL requests are considered safely available for MOD.
        if (( mod > 0 && active_est > 0 )); then
            mod_max=$((active_est - mod_done - del))
            (( mod_max > mod )) && mod_max=$mod
            (( mod_max > MAX_BATCH )) && mod_max=$MAX_BATCH
            if (( mod_max >= MIN_BATCH )); then
                choose_batch_size "$mod" "$mod_max" "$seed" && eligible+=(MOD)
            fi
        fi

        # DEL consumes an active establishment. Reserve enough active sessions
        # for all still-pending MOD requests so a later MOD cannot exceed the
        # actually available SHM eligibility.
        if (( del > 0 && active_est > 0 )); then
            del_max=$((active_est - del_done - mod))
            (( del_max > del )) && del_max=$del
            (( del_max > MAX_BATCH )) && del_max=$MAX_BATCH
            if (( del_max >= MIN_BATCH )); then
                choose_batch_size "$del" "$del_max" "$seed" && eligible+=(DEL)
            fi
        fi

        # The first batch is always EST.
        if (( first )); then
            if (( est <= 0 )); then
                die "RANDOM_BATCH requires the first batch to be EST, but no EST requests remain."
            fi
            est_max=$est
            (( est_max > MAX_BATCH )) && est_max=$MAX_BATCH
            choose_batch_size "$est" "$est_max" "$seed" || die "RANDOM_BATCH cannot create a valid first EST batch with MIN_BATCH=$MIN_BATCH and MAX_BATCH=$MAX_BATCH."
            eligible=(EST)
        fi

        if (( ${#eligible[@]} == 0 )); then
            die "RANDOM_BATCH cannot produce a valid plan: remaining EST=$est MOD=$mod DEL=$del active_EST=$active_est with batch range $MIN_BATCH..$MAX_BATCH."
        fi

        local idx=$(( seed % ${#eligible[@]} ))
        local t="${eligible[$idx]}"
        seed=$(( (seed * 1103515245 + 12345) & 2147483647 ))

        local remaining=0 max=0 n=0
        case "$t" in
            EST)
                remaining=$est
                max=$remaining
                (( max > MAX_BATCH )) && max=$MAX_BATCH
                ;;
            MOD)
                remaining=$mod
                max=$((active_est - mod_done - del))
                (( max > remaining )) && max=$remaining
                (( max > MAX_BATCH )) && max=$MAX_BATCH
                ;;
            DEL)
                remaining=$del
                max=$((active_est - del_done - mod))
                (( max > remaining )) && max=$remaining
                (( max > MAX_BATCH )) && max=$MAX_BATCH
                ;;
        esac

        choose_batch_size "$remaining" "$max" "$seed" || die "RANDOM_BATCH cannot choose a valid $t batch (remaining=$remaining, max=$max, range=$MIN_BATCH..$MAX_BATCH)."
        n="$CHOSEN_BATCH"

        (( n >= MIN_BATCH && n <= MAX_BATCH )) || die "RANDOM_BATCH produced invalid $t batch size $n (range=$MIN_BATCH..$MAX_BATCH)."
        (( n <= remaining )) || die "RANDOM_BATCH produced $t batch $n larger than remaining $remaining."

        printf '%s %s\n' "$t" "$n" >> "$tmp"
        case "$t" in
            EST) est=$((est - n)); active_est=$((active_est + n));;
            MOD) mod=$((mod - n)); mod_done=$((mod_done + n));;
            DEL) del=$((del - n)); del_done=$((del_done + n)); active_est=$((active_est - n));;
        esac

        first=0
        seed=$(( (seed * 1103515245 + 12345) & 2147483647 ))
    done
}

create_index_html() {
    local out="$RUN_DIR/index.html"
    local data_file="$WORK_DIR/index_batches.tsv"

    # Build a small TSV summary first. PASS is extracted directly from the
    # verifier HTML using awk; no embedded Python is needed.
    : > "$data_file"

    shopt -s nullglob
    local report
    local reports=()

    # Keep timed and non-timed report discovery strictly separated. The timed
    # report is not a normal-batch report and must never be probed by NORMAL /
    # EST_DEL_MOD / RANDOM_BATCH / MANUAL runs.
    if [[ "$SCENARIO_ID" == "7" ]]; then
        [[ -f "$REPORT_DIR/pdr-verify-report_timed.html" ]] && reports+=("$REPORT_DIR/pdr-verify-report_timed.html")
    else
        reports=("$REPORT_DIR"/*_pdr-verify-report_*.html)
    fi

    for report in "${reports[@]}"; do
        local base
        local batch
        local rc
        local type
        local count
        local pass_pct
        local fail_pct

        base="$(basename "$report")"
        if [[ "$base" == "pdr-verify-report_timed.html" ]]; then
            batch="timed_scenario"
        else
            batch="${base%%_pdr-verify-report_*}"
        fi

        rc="N/A"
        if [[ -f "$REPORT_DIR/${base%.html}.exitcode" ]]; then
            rc="$(tr -d '[:space:]' < "$REPORT_DIR/${base%.html}.exitcode")"
        fi

        if [[ "$batch" == "timed_scenario" ]]; then
            # TIMED produces exactly one final verifier report for the whole
            # scenario. Treat that report as one logical batch/result in the
            # dashboard, regardless of how many PFCP requests were streamed
            # inside the timed scenario. Keep the real scenario request total
            # separate for display below.
            type="TIMED"
            count=1
        else
            type="$(printf '%s\n' "$batch" | awk -F_ '{print $3}')"
            count="$(printf '%s\n' "$batch" | awk -F_ '{print $4}' | sed 's/^0*//')"
            [[ -n "$count" ]] || count=0
        fi

        # The verifier report has:
        #   <div class="summary-cards">
        #       <div class="card pass">
        #           ...
        #           <div class="percentage">100.0%</div>
        #
        # Extract the percentage from the PASS card. The awk state machine
        # deliberately does not depend on exact whitespace or attribute order.
        pass_pct="$(
            awk '
                BEGIN {
                    in_summary = 0
                    in_pass = 0
                    found = 0
                }

                /<div[^>]*class[[:space:]]*=[[:space:]]*["'\''][^"'\'']*summary-cards[^"'\'']*["'\'']/ {
                    in_summary = 1
                }

                in_summary && /<div[^>]*class[[:space:]]*=[[:space:]]*["'\''][^"'\'']*card[[:space:]]+pass[^"'\'']*["'\'']/ {
                    in_pass = 1
                }

                in_pass && /<div[^>]*class[[:space:]]*=[[:space:]]*["'\''][^"'\'']*percentage[^"'\'']*["'\'']/ {
                    line = $0
                    sub(/^.*<div[^>]*class[[:space:]]*=[[:space:]]*["'\''][^"'\'']*percentage[^"'\'']*["'\''][^>]*>/, "", line)
                    sub(/<[^>]*>.*/, "", line)
                    if (match(line, /[0-9]+([.][0-9]+)?[[:space:]]*%/)) {
                        value = substr(line, RSTART, RLENGTH)
                        gsub(/[[:space:]]*%/, "", value)
                        print value
                        found = 1
                        exit
                    }
                }

                # Stop the PASS search once the summary-cards section closes.
                in_summary && /<\/div>/ {
                    # Do not terminate on the first closing div because the
                    # summary contains nested cards. The fallback below handles
                    # unusual HTML layouts.
                }
            ' "$report" | head -n 1
        )"

        # Robust fallback: scan the complete report for a percentage element
        # located near "card pass". This is only used if the normal extraction
        # above did not find a value.
        if [[ -z "$pass_pct" ]]; then
            pass_pct="$(
                awk '
                    {
                        text = text $0 "\n"
                    }
                    END {
                        IGNORECASE = 1
                        if (match(text, /class[[:space:]]*=[[:space:]]*["'\''][^"'\'']*card[[:space:]]+pass[^"'\'']*["'\''][[:space:]]*>/, m)) {
                            start = RSTART + RLENGTH
                            tail = substr(text, start)
                            if (match(tail, /class[[:space:]]*=[[:space:]]*["'\''][^"'\'']*percentage[^"'\'']*["'\''][^>]*>[[:space:]]*[0-9]+([.][0-9]+)?[[:space:]]*%/, p)) {
                                value = substr(tail, start + RSTART - 1, RLENGTH)
                                if (match(value, /[0-9]+([.][0-9]+)?/))
                                    print substr(value, RSTART, RLENGTH)
                            }
                        }
                    }
                ' "$report" | head -n 1
            )"
        fi

        # If a report does not expose the expected PASS card, mark it as N/A
        # rather than failing the whole test run.
        if [[ -z "$pass_pct" ]]; then
            pass_pct="N/A"
            fail_pct="N/A"
        else
            # Normalize numeric values to [0,100].
            pass_pct="$(awk -v p="$pass_pct" 'BEGIN {
                if (p < 0) p = 0;
                if (p > 100) p = 100;
                printf "%.1f", p
            }')"
            fail_pct="$(awk -v p="$pass_pct" 'BEGIN {
                f = 100 - p;
                if (f < 0) f = 0;
                if (f > 100) f = 100;
                printf "%.1f", f
            }')"
        fi

        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$batch" "$type" "$count" "$pass_pct" "$fail_pct" "$rc" "$base" \
            >> "$data_file"
    done

    # Escape values before inserting them into HTML.
    html_escape() {
        printf '%s' "$1" | sed \
            -e 's/&/\&amp;/g' \
            -e 's/</\&lt;/g' \
            -e 's/>/\&gt;/g' \
            -e 's/"/\&quot;/g' \
            -e "s/'/\&#39;/g"
    }

    local total_batches=0
    local total_requests=0
    local known_batches=0
    local overall_pass_sum=0
    local overall_fail_sum=0
    local verifier_ok_batches=0
    local verifier_failed_batches=0
    local batch_dirs_with_artifacts=0
    local pcap_batches=0
    local log_c_batches=0
    local analysis_batches=0

    while IFS=$'\t' read -r batch type count pass_pct fail_pct rc base; do
        [[ -n "$batch" ]] || continue

        total_batches=$((total_batches + 1))

        if [[ "$type" == "TIMED" ]]; then
            # TIMED still displays the real number of scenario requests in the
            # dashboard, while its verifier result is one logical batch result.
            total_requests=$((EST_TOTAL + MOD_TOTAL + DEL_TOTAL))
        elif [[ "$count" =~ ^[0-9]+$ ]]; then
            total_requests=$((total_requests + count))
        fi

        if [[ "$rc" == "0" ]]; then
            verifier_ok_batches=$((verifier_ok_batches + 1))
        elif [[ "$rc" =~ ^[0-9]+$ ]]; then
            verifier_failed_batches=$((verifier_failed_batches + 1))
        fi

        local batch_dir="$BATCH_DIR/$batch"
        if [[ -d "$batch_dir" ]]; then
            batch_dirs_with_artifacts=$((batch_dirs_with_artifacts + 1))
            [[ -f "$batch_dir/captured_file.pcap" ]] && pcap_batches=$((pcap_batches + 1))
            [[ -f "$batch_dir/vasel_log_c" ]] && log_c_batches=$((log_c_batches + 1))
            [[ -f "$batch_dir/vasel_analysis.json" ]] && analysis_batches=$((analysis_batches + 1))
        fi

        if [[ "$pass_pct" != "N/A" && "$fail_pct" != "N/A" ]]; then
            # Overall dashboard percentage is the arithmetic mean of the real
            # PASS/FAIL percentages reported by each verifier batch. Every
            # batch/report contributes one result. This is especially important
            # for TIMED, where the entire scenario has exactly one final report.
            known_batches=$((known_batches + 1))
            overall_pass_sum="$(awk \
                -v current="$overall_pass_sum" \
                -v p="$pass_pct" \
                'BEGIN { printf "%.6f", current + p }')"
            overall_fail_sum="$(awk \
                -v current="$overall_fail_sum" \
                -v f="$fail_pct" \
                'BEGIN { printf "%.6f", current + f }')"
        fi
    done < "$data_file"

    local overall_pass="0.0"
    local overall_fail="0.0"
    if (( known_batches > 0 )); then
        overall_pass="$(awk -v p="$overall_pass_sum" -v n="$known_batches" \
            'BEGIN { printf "%.1f", p / n }')"
        overall_fail="$(awk -v f="$overall_fail_sum" -v n="$known_batches" \
            'BEGIN { printf "%.1f", f / n }')"
    fi

    local donut_deg
    donut_deg="$(awk -v p="$overall_pass" 'BEGIN { printf "%.2f", p * 3.6 }')"

    local hero_machine_label="Machine U" hero_machine_value="$U_IP"
    if [[ "$RUN_MODE" == "single" ]]; then
        hero_machine_label="Mode"
        hero_machine_value="Single machine"
    fi

    {
        cat <<HTML
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PFCP Test Dashboard — $RUN_ID</title>
<style>
:root{
    --bg:#f4f7fb;
    --surface:#ffffff;
    --surface2:#f8fafc;
    --text:#172033;
    --muted:#64748b;
    --border:#e2e8f0;
    --pass:#16a34a;
    --fail:#dc2626;
    --info:#2563eb;
    --warning:#d97706;
    --shadow:0 10px 30px rgba(15,23,42,.08);
}
*{box-sizing:border-box}
body{
    margin:0;
    background:var(--bg);
    color:var(--text);
    font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;
}
.container{max-width:1500px;margin:0 auto;padding:32px 24px 48px}
.hero{
    background:linear-gradient(135deg,#0f172a,#1e293b);
    color:#fff;
    border-radius:22px;
    padding:30px 32px;
    box-shadow:var(--shadow);
    margin-bottom:24px;
}
.hero h1{margin:0 0 8px;font-size:30px}
.hero p{margin:5px 0;color:#cbd5e1}
.hero-grid{
    display:grid;
    grid-template-columns:repeat(4,minmax(0,1fr));
    gap:14px;
    margin-top:24px;
}
.hero-stat{
    background:rgba(255,255,255,.08);
    border:1px solid rgba(255,255,255,.12);
    border-radius:14px;
    padding:15px;
}
.hero-stat .label{font-size:12px;color:#cbd5e1;text-transform:uppercase;letter-spacing:.08em}
.hero-stat .value{font-size:22px;font-weight:750;margin-top:5px}
.section{margin-top:26px}
.section-title{font-size:21px;font-weight:750;margin:0 0 14px}
.cards{
    display:grid;
    grid-template-columns:repeat(4,minmax(0,1fr));
    gap:16px;
}
.card{
    background:var(--surface);
    border:1px solid var(--border);
    border-radius:18px;
    padding:20px;
    box-shadow:var(--shadow);
}
.metric-label{color:var(--muted);font-size:13px}
.metric-value{font-size:31px;font-weight:800;margin-top:7px}
.metric-sub{font-size:12px;color:var(--muted);margin-top:5px}
.pass-text{color:var(--pass)}
.fail-text{color:var(--fail)}
.info-text{color:var(--info)}
.dashboard-grid{
    display:grid;
    grid-template-columns:minmax(280px,360px) 1fr;
    gap:20px;
}
.chart-card{
    background:var(--surface);
    border:1px solid var(--border);
    border-radius:18px;
    padding:22px;
    box-shadow:var(--shadow);
}
.donut-wrap{
    display:flex;
    justify-content:center;
    align-items:center;
    padding:12px 0 18px;
}
.donut{
    width:210px;
    height:210px;
    border-radius:50%;
    background:conic-gradient(var(--pass) 0deg var(--pass-deg),var(--fail) var(--pass-deg) 360deg);
    display:flex;
    align-items:center;
    justify-content:center;
}
.donut-hole{
    width:132px;
    height:132px;
    border-radius:50%;
    background:var(--surface);
    display:flex;
    flex-direction:column;
    align-items:center;
    justify-content:center;
}
.donut-main{font-size:29px;font-weight:800}
.donut-sub{font-size:12px;color:var(--muted)}
.legend{display:flex;justify-content:center;gap:24px;font-size:13px;color:var(--muted)}
.legend-item{display:flex;align-items:center;gap:7px}
.dot{width:10px;height:10px;border-radius:50%}
.dot.pass{background:var(--pass)}
.dot.fail{background:var(--fail)}
.bar-list{display:flex;flex-direction:column;gap:13px;margin-top:6px}
.bar-row{
    display:grid;
    grid-template-columns:180px 1fr 60px;
    align-items:center;
    gap:12px;
}
.bar-label{font-size:13px;font-weight:650;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.bar-track{height:12px;background:#e2e8f0;border-radius:999px;overflow:hidden}
.bar-fill{height:100%;background:var(--pass);border-radius:999px}
.bar-value{text-align:right;font-size:13px;font-weight:750}
.table-wrap{
    background:var(--surface);
    border:1px solid var(--border);
    border-radius:18px;
    box-shadow:var(--shadow);
    overflow:auto;
}
table{width:100%;border-collapse:collapse;min-width:920px}
th,td{padding:13px 14px;border-bottom:1px solid var(--border);text-align:left;font-size:13px}
th{background:var(--surface2);color:#475569;font-size:12px;text-transform:uppercase;letter-spacing:.05em}
tr:last-child td{border-bottom:0}
tr:hover td{background:#fafcff}
.badge{
    display:inline-flex;
    align-items:center;
    border-radius:999px;
    padding:4px 9px;
    font-size:11px;
    font-weight:750;
}
.badge.est{background:#dbeafe;color:#1d4ed8}
.badge.mod{background:#fef3c7;color:#92400e}
.badge.del{background:#fee2e2;color:#b91c1c}
.badge.timed{background:#ede9fe;color:#6d28d9}
.status-pass{color:var(--pass);font-weight:750}
.status-fail{color:var(--fail);font-weight:750}
.status-na{color:var(--muted);font-weight:650}
.progress{
    width:130px;
    height:8px;
    background:#e2e8f0;
    border-radius:999px;
    overflow:hidden;
    display:inline-block;
    vertical-align:middle;
    margin-right:8px;
}
.progress > span{display:block;height:100%;background:var(--pass)}
a{color:var(--info);text-decoration:none;font-weight:650}
a:hover{text-decoration:underline}
.toolbar{
    display:flex;
    flex-wrap:wrap;
    gap:10px;
    align-items:center;
    justify-content:space-between;
    margin:0 0 14px;
}
.search{
    flex:1 1 280px;
    min-width:220px;
    padding:11px 13px;
    border:1px solid var(--border);
    border-radius:12px;
    font-size:13px;
    outline:none;
    background:var(--surface);
    color:var(--text);
}
.search:focus{border-color:#93c5fd;box-shadow:0 0 0 3px rgba(37,99,235,.10)}
.filters{display:flex;gap:7px;flex-wrap:wrap}
.filter-btn{
    border:1px solid var(--border);
    background:var(--surface);
    color:#475569;
    border-radius:10px;
    padding:9px 11px;
    font-size:12px;
    font-weight:750;
    cursor:pointer;
}
.filter-btn.active{background:#0f172a;color:#fff;border-color:#0f172a}
.meta-grid{
    display:grid;
    grid-template-columns:repeat(4,minmax(0,1fr));
    gap:12px;
}
.meta-item{
    background:var(--surface2);
    border:1px solid var(--border);
    border-radius:14px;
    padding:14px;
}
.meta-item .k{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em}
.meta-item .v{margin-top:5px;font-size:15px;font-weight:750;word-break:break-word}
.artifacts{display:flex;gap:6px;flex-wrap:wrap}
.artifact-link{
    display:inline-flex;
    align-items:center;
    border:1px solid var(--border);
    background:var(--surface2);
    border-radius:9px;
    padding:4px 7px;
    font-size:11px;
    font-weight:700;
}
.plan{
    background:#0f172a;
    color:#dbeafe;
    border-radius:18px;
    padding:18px 20px;
    overflow:auto;
    box-shadow:var(--shadow);
}
.plan pre{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:13px;line-height:1.7}
.note{font-size:12px;color:var(--muted);margin-top:10px}
.footer{margin-top:28px;color:var(--muted);font-size:12px;text-align:center}
@media(max-width:1000px){
    .cards{grid-template-columns:repeat(2,minmax(0,1fr))}
    .hero-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
    .meta-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
    .dashboard-grid{grid-template-columns:1fr}
}
@media(max-width:600px){
    .container{padding:18px 12px 35px}
    .hero{padding:22px}
    .hero-grid,.cards,.meta-grid{grid-template-columns:1fr}
    .bar-row{grid-template-columns:125px 1fr 52px}
}
</style>
</head>
<body>
<div class="container">

<section class="hero">
    <h1>PFCP / VASEL Test Dashboard</h1>
    <p>Run ID: <strong>$(html_escape "$RUN_ID")</strong></p>
    <p>Scenario: <strong>$(html_escape "$SCENARIO")</strong></p>
    <div class="hero-grid">
        <div class="hero-stat">
            <div class="label">Batches</div>
            <div class="value">$total_batches</div>
        </div>
        <div class="hero-stat">
            <div class="label">Requests</div>
            <div class="value">$total_requests</div>
        </div>
        <div class="hero-stat">
            <div class="label">Known Batch Results</div>
            <div class="value">$known_batches</div>
        </div>
        <div class="hero-stat">
            <div class="label">$(html_escape "$hero_machine_label")</div>
            <div class="value">$(html_escape "$hero_machine_value")</div>
        </div>
    </div>
</section>

<section class="section">
    <h2 class="section-title">Run Profile</h2>
    <div class="card">
        <div class="meta-grid">
            <div class="meta-item">
                <div class="k">Execution Mode</div>
                <div class="v">$(html_escape "$RUN_MODE")</div>
            </div>
            <div class="meta-item">
                <div class="k">Scenario</div>
                <div class="v">$(html_escape "$SCENARIO")</div>
            </div>
            <div class="meta-item">
                <div class="k">Verifier Response Timeout</div>
                <div class="v">${UP_PFCP_VERIFY_RESPONSE_TIMEOUT}s</div>
            </div>
            <div class="meta-item">
                <div class="k">PFCP Ports</div>
                <div class="v">$( [[ "$RUN_MODE" == "single" ]] && printf '8804, 8805' || printf '8805' )</div>
            </div>
            <div class="meta-item">
                <div class="k">Batch Delay</div>
                <div class="v">${DELAY_SEC}s</div>
            </div>
            <div class="meta-item">
                <div class="k">Option 3 → 0</div>
                <div class="v">${HORMOZ_OPTION3_DELAY}s</div>
            </div>
            <div class="meta-item">
                <div class="k">Capture Stop Delay</div>
                <div class="v">${CAPTURE_STOP_DELAY}s</div>
            </div>
            <div class="meta-item">
                <div class="k">Random Seed</div>
                <div class="v">$(html_escape "${SEED:-N/A}")</div>
            </div>
        </div>
    </div>
</section>

<section class="section">
    <h2 class="section-title">Overall Summary</h2>
    <div class="cards">
        <div class="card">
            <div class="metric-label">Total Requests</div>
            <div class="metric-value">$total_requests</div>
            <div class="metric-sub">EST $EST_TOTAL · MOD $MOD_TOTAL · DEL $DEL_TOTAL</div>
        </div>
        <div class="card">
            <div class="metric-label">Overall PASS</div>
            <div class="metric-value pass-text">${overall_pass}%</div>
            <div class="metric-sub">Average of verifier batch percentages</div>
        </div>
        <div class="card">
            <div class="metric-label">Overall FAIL</div>
            <div class="metric-value fail-text">${overall_fail}%</div>
            <div class="metric-sub">100% − PASS</div>
        </div>
        <div class="card">
            <div class="metric-label">Batch Reports</div>
            <div class="metric-value info-text">$total_batches</div>
            <div class="metric-sub">Verifier HTML reports found</div>
        </div>
        <div class="card">
            <div class="metric-label">Verifier Exit 0</div>
            <div class="metric-value pass-text">$verifier_ok_batches</div>
            <div class="metric-sub">Batches completed without verifier error</div>
        </div>
        <div class="card">
            <div class="metric-label">Verifier Non-zero</div>
            <div class="metric-value fail-text">$verifier_failed_batches</div>
            <div class="metric-sub">Batches with a non-zero verifier exit</div>
        </div>
        <div class="card">
            <div class="metric-label">Artifact Coverage</div>
            <div class="metric-value info-text">$batch_dirs_with_artifacts</div>
            <div class="metric-sub">Batch dirs · PCAP $pcap_batches · Logs $log_c_batches · Analysis $analysis_batches</div>
        </div>
    </div>
</section>

<section class="section dashboard-grid">
    <div class="chart-card">
        <h2 class="section-title">Overall PASS / FAIL</h2>
        <div class="donut-wrap">
            <div class="donut" style="--pass-deg:${donut_deg}deg">
                <div class="donut-hole">
                    <div class="donut-main">${overall_pass}%</div>
                    <div class="donut-sub">PASS</div>
                </div>
            </div>
        </div>
        <div class="legend">
            <div class="legend-item"><span class="dot pass"></span>PASS ${overall_pass}%</div>
            <div class="legend-item"><span class="dot fail"></span>FAIL ${overall_fail}%</div>
        </div>
        <div class="note">Overall percentages are the arithmetic mean of the real verifier PASS/FAIL percentages from all reported batches. TIMED contributes exactly one batch result for the whole scenario.</div>
    </div>

    <div class="chart-card">
        <h2 class="section-title">PASS Rate by Batch</h2>
        <div class="bar-list">
HTML

        if [[ ! -s "$data_file" ]]; then
            echo '<div class="note">No verifier HTML reports were found.</div>'
        else
            while IFS=$'\t' read -r batch type count pass_pct fail_pct rc base; do
                [[ -n "$batch" ]] || continue
                local bar_width="0"
                [[ "$pass_pct" != "N/A" ]] && bar_width="$pass_pct"
                echo "<div class=\"bar-row\">"
                echo "  <div class=\"bar-label\">$(html_escape "$batch")</div>"
                echo "  <div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:${bar_width}%\"></div></div>"
                echo "  <div class=\"bar-value\">$(html_escape "$pass_pct")%</div>"
                echo "</div>"
            done < "$data_file"
        fi

        cat <<'HTML'
        </div>
    </div>
</section>

<section class="section">
    <h2 class="section-title">Batch Details</h2>
    <div class="toolbar">
        <input id="batchFilter" class="search" type="search" placeholder="Filter batches by name or type...">
        <div class="filters" aria-label="Batch type filter">
            <button class="filter-btn active" data-filter="all" type="button">All</button>
            <button class="filter-btn" data-filter="EST" type="button">EST</button>
            <button class="filter-btn" data-filter="MOD" type="button">MOD</button>
            <button class="filter-btn" data-filter="DEL" type="button">DEL</button>
            <button class="filter-btn" data-filter="TIMED" type="button">TIMED</button>
        </div>
    </div>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>#</th>
                    <th>Batch</th>
                    <th>Type</th>
                    <th>Requests</th>
                    <th>PASS</th>
                    <th>FAIL</th>
                    <th>Verifier</th>
                    <th>Report</th>
                    <th>Artifacts</th>
                </tr>
            </thead>
            <tbody>
HTML

        local row=0
        if [[ -s "$data_file" ]]; then
            while IFS=$'\t' read -r batch type count pass_pct fail_pct rc base; do
                [[ -n "$batch" ]] || continue
                row=$((row + 1))

                local badge_class="${type,,}"
                local status_class="status-na"
                local status_text="N/A"

                if [[ "$rc" == "0" ]]; then
                    status_class="status-pass"
                    status_text="PASS (exit 0)"
                elif [[ "$rc" =~ ^[0-9]+$ ]]; then
                    status_class="status-fail"
                    status_text="FAIL (exit $rc)"
                fi

                local pass_display="$pass_pct"
                local fail_display="$fail_pct"
                [[ "$pass_display" != "N/A" ]] && pass_display="${pass_display}%"
                [[ "$fail_display" != "N/A" ]] && fail_display="${fail_display}%"

                echo "<tr data-type=\"$(html_escape "$type")\" data-batch=\"$(html_escape "$batch")\">"
                echo "  <td>$row</td>"
                echo "  <td><strong>$(html_escape "$batch")</strong></td>"
                echo "  <td><span class=\"badge $badge_class\">$(html_escape "$type")</span></td>"
                echo "  <td>$(html_escape "$count")</td>"
                echo "  <td><strong class=\"pass-text\">$(html_escape "$pass_display")</strong></td>"
                echo "  <td><strong class=\"fail-text\">$(html_escape "$fail_display")</strong></td>"
                echo "  <td><span class=\"$status_class\">$(html_escape "$status_text")</span></td>"
                local batch_prefix="batches/$(html_escape "$batch")"
                local request_name=""
                case "$type" in
                    EST) request_name="merged_with_cause.json" ;;
                    MOD) request_name="merged_with_cause_modification.json" ;;
                    DEL) request_name="merged_with_cause_deletion.json" ;;
                esac
                local artifact_html=""
                if [[ "$type" == "TIMED" ]]; then
                    [[ -f "$BATCH_DIR/$batch/timed_requests_final_state.json" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/timed_requests_final_state.json\">Final State</a>"
                    [[ -f "$BATCH_DIR/$batch/timed_requests_sent_requests.json" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/timed_requests_sent_requests.json\">Sent Requests</a>"
                    [[ -f "$BATCH_DIR/$batch/timed_scenario.example.txt" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/timed_scenario.example.txt\">Scenario</a>"
                    [[ -f "$BATCH_DIR/$batch/captured_file.pcap" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/captured_file.pcap\">PCAP</a>"
                    [[ -f "$BATCH_DIR/$batch/vasel_log_c" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/vasel_log_c\">Log C</a>"
                    [[ -f "$BATCH_DIR/$batch/vasel_log_u" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/vasel_log_u\">Log U</a>"
                    [[ -f "$BATCH_DIR/$batch/vasel_analysis.json" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/vasel_analysis.json\">Analysis</a>"
                    [[ -f "$BATCH_DIR/$batch/shm_snapshot_final.json" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/shm_snapshot_final.json\">SHM</a>"
                else
                    [[ -f "$BATCH_DIR/$batch/$request_name" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/$(html_escape "$request_name")\">JSON</a>"
                    [[ -f "$BATCH_DIR/$batch/input.json" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/input.json\">Input</a>"
                    [[ -f "$BATCH_DIR/$batch/captured_file.pcap" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/captured_file.pcap\">PCAP</a>"
                    [[ -f "$BATCH_DIR/$batch/vasel_log_c" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/vasel_log_c\">Log C</a>"
                    [[ -f "$BATCH_DIR/$batch/vasel_log_u" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/vasel_log_u\">Log U</a>"
                    [[ -f "$BATCH_DIR/$batch/vasel_analysis.json" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/vasel_analysis.json\">Analysis</a>"
                    [[ -f "$BATCH_DIR/$batch/shm_snapshot_final.json" ]] && artifact_html+="<a class=\"artifact-link\" href=\"$batch_prefix/shm_snapshot_final.json\">SHM</a>"
                fi
                [[ -z "$artifact_html" ]] && artifact_html='<span class="status-na">N/A</span>'
                echo "  <td><a href=\"$(html_escape "$base")\">Open report</a></td>"
                echo "  <td><div class=\"artifacts\">$artifact_html</div></td>"
                echo "</tr>"
            done < "$data_file"
        else
            echo '<tr><td colspan="9">No batch reports found.</td></tr>'
        fi

        cat <<'HTML'
            </tbody>
        </table>
    </div>
</section>

<section class="section">
    <h2 class="section-title">Execution Plan</h2>
    <div class="plan"><pre>
HTML

        if [[ -f "$WORK_DIR/plan.txt" ]]; then
            sed 's/&/\&amp;/g;s/</\&lt;/g;s/>/\&gt;/g' "$WORK_DIR/plan.txt"
        else
            echo 'Execution plan not found.'
        fi

        cat <<HTML
    </pre></div>
</section>

<div class="footer">
    Generated by PFCP / VASEL Test Orchestrator · Run $RUN_ID
</div>

</div>
<script>
(function(){
    const input = document.getElementById('batchFilter');
    const buttons = Array.from(document.querySelectorAll('.filter-btn'));
    const rows = Array.from(document.querySelectorAll('tbody tr[data-type]'));
    let activeType = 'all';

    function applyFilter(){
        const q = (input.value || '').trim().toLowerCase();
        rows.forEach(function(row){
            const type = (row.dataset.type || '').toLowerCase();
            const batch = (row.dataset.batch || '').toLowerCase();
            const matchesType = activeType === 'all' || type === activeType.toLowerCase();
            const matchesText = !q || batch.includes(q) || type.includes(q);
            row.style.display = (matchesType && matchesText) ? '' : 'none';
        });
    }

    if (input) input.addEventListener('input', applyFilter);
    buttons.forEach(function(btn){
        btn.addEventListener('click', function(){
            activeType = btn.dataset.filter || 'all';
            buttons.forEach(function(other){ other.classList.toggle('active', other === btn); });
            applyFilter();
        });
    });
})();
</script>
</body>
</html>
HTML
    } > "$out"

    log "Dashboard index generated: $out"
}

validate_execution_plan() {
    local first=""
    first="$(awk 'NF {print $1; exit}' "$WORK_DIR/plan.txt")"
    if [[ -n "$first" && "$first" != "EST" ]]; then
        die "Invalid execution plan: first request must be ESTABLISHMENT. MOD/DEL require existing establishment state."
    fi
}

run_timed_test() {
    local timed_run_dir="$BATCH_DIR/timed_scenario"
    local request_file="$OUTPUT_DIR/timed_requests_final_state.json"
    local report="$REPORT_DIR/pdr-verify-report_timed.html"

    mkdir -p "$timed_run_dir"
    cp "$TIMED_SCENARIO_FILE" "$RUN_DIR/timed_scenario.example.txt"

    cat > "$RUN_DIR/config.txt" <<CFG
RUN_ID=$RUN_ID
MODE=$RUN_MODE
LICENSED_EXTERNAL=$EXT_ACTIVE
LICENSE_SERVER=$LICENSE_SERVER_IP:$LICENSE_SERVER_PORT
U_IP=$U_IP
REMOTE_USER=$REMOTE_USER
REMOTE_PROJECT_ROOT=$REMOTE_PROJECT_ROOT
SCENARIO=$SCENARIO_ID
SCENARIO_NAME=$SCENARIO
TIMED_MODE=$TIMED_MODE
TIMED_DURATION=$TIMED_DURATION
TIMED_SCENARIO_FILE=$TIMED_SCENARIO_FILE
EST_TOTAL=$EST_TOTAL
MOD_TOTAL=$MOD_TOTAL
DEL_TOTAL=$DEL_TOTAL
VERIFY_RESPONSE_TIMEOUT=$UP_PFCP_VERIFY_RESPONSE_TIMEOUT
VERIFY_PFCP_PORTS=$( [[ "$RUN_MODE" == "single" ]] && printf '8804,8805' || printf '8805' )
CFG

    preflight
    [[ -d "$BUILD_DIR" ]] || die "Missing $BUILD_DIR. Build the project before running this script."
    if [[ "$RUN_MODE" == "two" ]]; then
        [[ -d "$REMOTE_PROJECT_ROOT/build" ]] || die "Missing $REMOTE_PROJECT_ROOT/build on machine U. Build the project on U before running this script."
    fi

    if (( EXT_ACTIVE )); then licensed_check_leftovers; fi
    if [[ "$RUN_MODE" == "single" ]]; then single_check_leftovers; fi
    if [[ "$RUN_MODE" == "two" ]] && (( ! EXT_ACTIVE )); then two_check_leftovers; fi
    clear_shm
    start_vasels

    # Hormoz C waits for the timed request stream before session_agent starts.
    run_timed_hormoz_waiter

    # Start both VASEL log captures and the requested PFCP packet capture before
    # session_agent begins generating/sending requests.
    if (( EXT_ACTIVE )); then licensed_check_processes; fi
    start_vasel_capture "$timed_run_dir"
    local pcap="$BUILD_DIR/captured_file.pcap"
    start_tcpdump "$pcap"

    run_timed_session_agent
    stop_timed_hormoz_waiter
    stop_tcpdump
    stop_vasel_capture

    [[ -f "$request_file" ]] || die "Missing timed final-state JSON: $request_file"

    if [[ "$RUN_MODE" == "single" ]]; then
        run_timed_verifier_local "$request_file" "$report" "$timed_run_dir"
    else
        run_timed_verifier_remote "$request_file" "$report" "$pcap" "$timed_run_dir/vasel_log_c"
        cp "$TIMED_SCENARIO_FILE" "$timed_run_dir/timed_scenario.example.txt"
        cp "$request_file" "$timed_run_dir/timed_requests_final_state.json"
        cp "$pcap" "$timed_run_dir/captured_file.pcap"
        cp "$timed_run_dir/vasel_log_c" "$RUN_DIR/vasel_log_c"
    fi

    # Keep a copy of the timed input/output artifacts under the run directory.
    cp "$request_file" "$RUN_DIR/timed_requests_final_state.json"
    cp "$pcap" "$RUN_DIR/captured_file.pcap"
    if [[ "$RUN_MODE" == "single" ]]; then
        cp "$BUILD_DIR/vasel_log_c" "$RUN_DIR/vasel_log_c"
    else
        cp "$timed_run_dir/vasel_log_c" "$RUN_DIR/vasel_log_c"
    fi

    # Keep the timed sent-requests artifact with the other timed batch outputs.
    # Do not expose or mix it with normal batch artifacts.
    cp "$OUTPUT_DIR/timed_requests_sent_requests.json" "$timed_run_dir/timed_requests_sent_requests.json"

    log "Timed scenario completed."
}

run_test() {
    init_run_state
    make_run_dirs
    setup_remote_root
    prompt_config
    if (( NAV_BACK )); then NAV_BACK=0; return 0; fi
    setup_remote_root
    print_summary
    if ! confirm; then
        log "Test cancelled."
        return 0
    fi
    execute_prepared_run
}

# Everything that happens after the questions have been answered (and confirmed). Also used
# by licensing mode, once per repetition.
execute_prepared_run() {
    if [[ "$SCENARIO_ID" == "7" ]]; then
        run_timed_test
        create_index_html
        log "Scenario completed."
        finish_processes
        if [[ "$RUN_MODE" == "single" ]]; then
            rm -f "$RUN_DIR"/*.pid "$RUN_DIR"/*.fifo 2>/dev/null || true
        fi
        log "Run directory: $RUN_DIR"
        log "Timed report: $RUN_DIR/pdr-verify-report_timed.html"
        echo
        echo "========================================"
        echo "TIMED TEST COMPLETED"
        echo "========================================"
        echo "Run directory : $RUN_DIR"
        echo "Timed report  : $RUN_DIR/pdr-verify-report_timed.html"
        echo
        return 0
    fi

    cat > "$RUN_DIR/config.txt" <<CFG
RUN_ID=$RUN_ID
MODE=$RUN_MODE
LICENSED_EXTERNAL=$EXT_ACTIVE
LICENSE_SERVER=$LICENSE_SERVER_IP:$LICENSE_SERVER_PORT
U_IP=$U_IP
REMOTE_USER=$REMOTE_USER
REMOTE_PROJECT_ROOT=$REMOTE_PROJECT_ROOT
SCENARIO=$SCENARIO_ID
SCENARIO_NAME=$SCENARIO
EST_TOTAL=$EST_TOTAL
MOD_TOTAL=$MOD_TOTAL
DEL_TOTAL=$DEL_TOTAL
MAX_BATCH=$MAX_BATCH
MIN_BATCH=$MIN_BATCH
SEED=$SEED
DELAY_SEC=$DELAY_SEC
HORMOZ_OPTION3_DELAY=$HORMOZ_OPTION3_DELAY
CAPTURE_STOP_DELAY=$CAPTURE_STOP_DELAY
VERIFY_RESPONSE_TIMEOUT=$UP_PFCP_VERIFY_RESPONSE_TIMEOUT
VERIFY_PFCP_PORTS=$( [[ "$RUN_MODE" == "single" ]] && printf '8804,8805' || printf '8805' )
CFG

    if [[ -n "${PERF_PLAN_SOURCE:-}" ]]; then
        [[ -f "$PERF_PLAN_SOURCE" ]] || die "Performance comparison plan is missing: $PERF_PLAN_SOURCE"
        cp "$PERF_PLAN_SOURCE" "$WORK_DIR/plan.txt"
        log "Reusing the same execution plan: $PERF_PLAN_SOURCE"
    elif [[ "$SCENARIO_ID" == "5" ]]; then
        build_random_batch_plan
    else
        build_plan_predefined
    fi

    log "Saving execution plan..."
    cp "$WORK_DIR/plan.txt" "$RUN_DIR/execution_plan.txt"
    validate_execution_plan
    preflight

    [[ -d "$BUILD_DIR" ]] || die "Missing $BUILD_DIR. Build the project before running this script."
    if [[ "$RUN_MODE" == "two" ]]; then
        [[ -d "$REMOTE_PROJECT_ROOT/build" ]] || die "Missing $REMOTE_PROJECT_ROOT/build on machine U. Build the project on U before running this script."
    fi

    if (( EXT_ACTIVE )); then licensed_check_leftovers; fi
    if [[ "$RUN_MODE" == "single" ]]; then single_check_leftovers; fi
    if [[ "$RUN_MODE" == "two" ]] && (( ! EXT_ACTIVE )); then two_check_leftovers; fi
    clear_shm
    start_vasels
    log "Starting scenario execution..."
    while read -r type count; do
        [[ -z "$type" ]] && continue
        run_batch "$type" "$count"
        if (( DELAY_SEC > 0 )); then
            log "Waiting ${DELAY_SEC}s before the next batch..."
            sleep "$DELAY_SEC"
        fi
    done < "$WORK_DIR/plan.txt"

    create_index_html
    log "Scenario completed."
    # Stop VASEL / hormoz processes so the next run in this session starts clean.
    finish_processes
    if [[ "$RUN_MODE" == "single" ]]; then
        # Stale pid files / fifos are meaningless once everything has stopped.
        rm -f "$RUN_DIR"/*.pid "$RUN_DIR"/*.fifo 2>/dev/null || true
        single_cleanup_build
    fi
    log "Run directory: $RUN_DIR"
    log "Index report:  $RUN_DIR/index.html"
    echo
    echo "========================================"
    echo "TEST COMPLETED"
    echo "========================================"
    echo "Run directory : $RUN_DIR"
    echo "Index report  : $RUN_DIR/index.html"
    echo "Batch reports : $REPORT_DIR"
    echo
}

# ======================================================================================
# Licensing mode
#
# Reads a configuration file with one compiler/linker flag per line. For the baseline
# (no flag) and then for every flag, the script
#   1. patches CMakeLists.txt in the project root (3 places, see lic_patch_cmake),
#   2. rebuilds the project (on C and, in two-machine mode, on U too),
#   3. runs the scenario that was chosen in the normal test dialogs N times,
# and finally writes a comparison report (index.html) with PASS % and pps for every
# single repetition plus the difference against the baseline.
# The original CMakeLists.txt is backed up first and restored when the script ends
# (also on Ctrl-C or on an error).
# ======================================================================================

LIC_MARK="PFCP-LICENSING-TEST-FLAG"

# Special line of the configuration file. It is NOT a compiler flag: the variant is built
# exactly like the baseline (unmodified CMakeLists.txt, no flag), and only after that normal
# build the three binaries are stripped (see lic_strip_binaries). It is therefore always
# measured on a freshly built, flag-free binary and never on a binary built with another flag.
LIC_STRIP_TOKEN="is_strip_true"
LIC_STRIP_BINARIES=(vasel_runner hormozu-mock-v2 hormozc-mock-v3)
LIC_STRIP_ARGS="--strip-all --remove-section=.comment --remove-section=.note.ABI-tag --remove-section=.note.gnu.build-id"
# Set by lic_prepare_variant_build when it fails: BUILD_FAILED or STRIP_FAILED.
LIC_LAST_FAIL_KIND=""

# Remove invisible Unicode direction marks (LRM/RLM, LRE..RLO/PDF, isolates) that editors
# sometimes insert into lines that mix Persian/Arabic and English text.
lic_strip_bidi() {
    local s="$1" m
    for m in $'\xe2\x80\x8e' $'\xe2\x80\x8f' $'\xe2\x80\xaa' $'\xe2\x80\xab' $'\xe2\x80\xac' \
             $'\xe2\x80\xad' $'\xe2\x80\xae' $'\xe2\x81\xa6' $'\xe2\x81\xa7' $'\xe2\x81\xa8' \
             $'\xe2\x81\xa9' $'\xef\xbb\xbf'; do
        s="${s//$m/}"
    done
    printf '%s' "$s"
}

# lic_note VID KIND MESSAGE: records that a variant (flag / command) did not work or was only
# partly accepted. builds/<vid>/incompat.txt is read by the HTML report.
#   KIND = BUILD_FAILED | STRIP_FAILED | FLAG_WARNING | RUN_ERROR
lic_note() {
    local vid="$1" kind="$2" msg="$3"
    mkdir -p "$LIC_DIR/builds/$vid"
    msg="$(printf '%s' "$msg" | tr '\n\t' '  ' | cut -c1-600)"
    printf '%s\t%s\n' "$kind" "$msg" >> "$LIC_DIR/builds/$vid/incompat.txt"
}

exit_program() {
    echo "Bye."
    exit 0
}

lic_vid() {
    if (( $1 == 0 )); then printf 'baseline'; else printf 'f%02d' "$1"; fi
}

lic_scenario_name() {
    case "${SCENARIO:-}" in
        1) printf 'NORMAL' ;;
        2) printf 'EST_DEL_MOD' ;;
        3) printf 'RANDOM_BATCH' ;;
        4) printf 'MANUAL' ;;
        5) printf 'TIMED' ;;
        *) printf '%s' "${SCENARIO:-?}" ;;
    esac
}

# Flags that must also reach the linker (target_link_options). Everything is always
# passed to target_compile_options; these are passed to the link step as well, because
# a flag such as -static or -Wl,--gc-sections has no effect at compile time.
lic_is_link_flag() {
    case "$1" in
        -static|-static-*|-Wl,*|-flto|-flto=*|-fuse-ld=*|-fsanitize=*|-pie|-no-pie|-s) return 0 ;;
    esac
    return 1
}

lic_flag_known() {
    local needle="$1" f
    (( ${#LIC_FLAGS[@]} > 0 )) || return 1
    for f in "${LIC_FLAGS[@]}"; do
        [[ "$f" == "$needle" ]] && return 0
    done
    return 1
}

# Parse the configuration file into LIC_FLAGS (one entry per usable line).
lic_load_config() {
    local path="$1" line tok bad
    local -a toks
    LIC_FLAGS=()
    if [[ ! -f "$path" || ! -r "$path" ]]; then
        warn "Configuration file not found or not readable: $path"
        return 1
    fi
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        line="$(lic_strip_bidi "$line")"
        line="${line%%#*}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -n "$line" ]] || continue
        if [[ "${line,,}" == "$LIC_STRIP_TOKEN" ]]; then
            if lic_flag_known "$LIC_STRIP_TOKEN"; then
                warn "Skipping duplicate line: $LIC_STRIP_TOKEN"
            else
                LIC_FLAGS+=("$LIC_STRIP_TOKEN")
            fi
            continue
        fi
        read -ra toks <<< "$line"
        bad=0
        for tok in "${toks[@]}"; do
            if [[ ! "$tok" =~ ^-[A-Za-z0-9_@%+=:,./-]+$ ]]; then
                warn "Skipping line with an unsupported flag: $line"
                bad=1
                break
            fi
        done
        if (( bad )); then continue; fi
        line="${toks[*]}"
        if lic_flag_known "$line"; then
            warn "Skipping duplicate flag line: $line"
            continue
        fi
        LIC_FLAGS+=("$line")
    done < "$path"
    if (( ${#LIC_FLAGS[@]} == 0 )); then
        warn "No usable flag was found in $path"
        return 1
    fi
    return 0
}

# Asks for the configuration file. Returns 0 when a usable file was loaded and 1 when
# the user chose "back".
lic_prompt_config_path() {
    local p
    while true; do
        echo
        echo "========================================"
        echo "Licensing mode - configuration file"
        echo "========================================"
        echo "One compiler/linker flag per line (empty lines and # comments are ignored)."
        echo "  b) Back"
        echo "  0) Exit"
        echo "========================================"
        read -rep "Path of the configuration file [${LIC_CONFIG_PATH:-none}]: " p
        case "$p" in
            b|B) return 1 ;;
            0) exit_program ;;
            "") p="$LIC_CONFIG_PATH" ;;
        esac
        [[ -n "$p" ]] || { warn "Please enter a path."; continue; }
        p="${p/#\~/$HOME}"
        if lic_load_config "$p"; then
            LIC_CONFIG_PATH="$(readlink -f -- "$p" 2>/dev/null || printf '%s' "$p")"
            echo "Loaded ${#LIC_FLAGS[@]} flag(s) from $LIC_CONFIG_PATH:"
            local i=0 f
            for f in "${LIC_FLAGS[@]}"; do
                i=$((i + 1))
                printf '  %2d) %s\n' "$i" "$f"
            done
            return 0
        fi
    done
}

lic_prompt_repeats() {
    local v
    while true; do
        read -rp "Repetitions of the test per variant (baseline and every flag) [$LIC_REPEATS] (b = back, 0 = exit): " v
        case "$v" in
            "") return 0 ;;
            b|B) NAV_BACK=1; return 0 ;;
            0) exit_program ;;
            *)
                if validate_positive_int "$v"; then
                    LIC_REPEATS=$((10#$v))
                    return 0
                fi
                warn "Enter a positive integer."
                ;;
        esac
    done
}

# Asks whether the requests must be identical in every run of the sweep.
# Returns 0 (answer stored in LIC_FIXED_REQUESTS or NAV_BACK=1 for "back").
lic_prompt_fixed_requests() {
    local v
    while true; do
        echo
        echo "Request generation during the licensing sweep:"
        echo "  y) FIXED - requests are generated once (baseline, first repetition) and the"
        echo "            same requests are used in every later run (all flags, all repetitions)"
        echo "  n) NEW   - new random requests are generated in every run (default)"
        read -rp "Keep the requests fixed for all runs? [y/N] (b = back, 0 = exit): " v
        case "${v,,}" in
            ""|n|no) LIC_FIXED_REQUESTS=0; return 0 ;;
            y|yes)
                LIC_FIXED_REQUESTS=1
                if [[ "${SCENARIO_ID:-}" == "7" ]]; then
                    warn "TIMED scenario: session_agent streams the requests live, so the script can only keep the scenario definition (types, counts, durations) fixed; the request contents are still generated in every run."
                fi
                return 0
                ;;
            b) NAV_BACK=1; return 0 ;;
            0) exit_program ;;
            *) warn "Please answer y, n, b or 0." ;;
        esac
    done
}

# lic_patch_cmake SRC DST FLAG...
# Writes DST = SRC with the flag(s) added in the three places:
#   1) after add_executable(hormozc-mock-v3 ...)       (inside if(BUILD_UTILS))
#   2) + 3) inside foreach(file IN LISTS FILES_TO_COMPILE), for the targets
#      vasel_runner and hormozu-mock-v2
lic_patch_cmake() {
    local src="$1" dst="$2"
    shift 2
    local cflags="$*" lflags="" f
    if (( LIC_ALSO_LINK )); then
        for f in "$@"; do
            if lic_is_link_flag "$f"; then lflags+="${lflags:+ }$f"; fi
        done
    fi
    python3 - "$src" "$dst" "$cflags" "$lflags" "$LIC_MARK" <<'PY'
import re, sys

src, dst, cflags, lflags, MARK = sys.argv[1:6]
text = open(src, encoding="utf-8").read()


def fail(msg):
    sys.stderr.write("CMake patch error: %s\n" % msg)
    sys.exit(2)


# 1) hormozc-mock-v3 (inside if(BUILD_UTILS))
pat1 = re.compile(r'^([ \t]*)add_executable\(\s*hormozc-mock-v3\b[^\n]*\)[^\n]*\n', re.M | re.I)
n1 = len(pat1.findall(text))
if n1 != 1:
    fail("expected exactly one add_executable(hormozc-mock-v3 ...) line, found %d" % n1)


def ins1(m):
    ind = m.group(1)
    out = m.group(0)
    out += "%s# %s: %s\n" % (ind, MARK, cflags)
    out += "%starget_compile_options(hormozc-mock-v3 PRIVATE %s)\n" % (ind, cflags)
    if lflags:
        out += "%starget_link_options(hormozc-mock-v3 PRIVATE %s)\n" % (ind, lflags)
    return out


text = pat1.sub(ins1, text, count=1)

# 2) + 3) vasel_runner / hormozu-mock-v2 inside the foreach over FILES_TO_COMPILE
pat2 = re.compile(
    r'(foreach\(\s*file\s+IN\s+LISTS\s+FILES_TO_COMPILE\s*\).*?)^([ \t]*)endforeach\(\s*\)',
    re.M | re.S | re.I)
n2 = len(pat2.findall(text))
if n2 != 1:
    fail("expected exactly one foreach(file IN LISTS FILES_TO_COMPILE) ... endforeach() block, found %d" % n2)


def ins2(m):
    body, ind = m.group(1), m.group(2)
    p = ind + "    "
    if not body.endswith("\n"):
        body += "\n"
    blk = "%s# %s: %s\n" % (p, MARK, cflags)
    blk += '%sif(target_name STREQUAL "vasel_runner" OR\n' % p
    blk += '%s   target_name STREQUAL "hormozu-mock-v2")\n' % p
    blk += "%s    target_compile_options(${target_name} PRIVATE %s)\n" % (p, cflags)
    if lflags:
        blk += "%s    target_link_options(${target_name} PRIVATE %s)\n" % (p, lflags)
    blk += "%sendif()\n" % p
    return body + blk + ind + "endforeach()"


text = pat2.sub(ins2, text, count=1)
open(dst, "w", encoding="utf-8").write(text)
PY
}

lic_restore_cmake() {
    if [[ -n "${LIC_CMAKE_BACKUP:-}" && -f "$LIC_CMAKE_BACKUP" ]]; then
        if cp -f -- "$LIC_CMAKE_BACKUP" "$LIC_CMAKE_FILE" 2>/dev/null; then
            log "Original $LIC_CMAKE_FILE restored."
        else
            warn "Could not restore $LIC_CMAKE_FILE. The original copy is $LIC_CMAKE_BACKUP"
        fi
    fi
    LIC_CMAKE_BACKUP=""
    if [[ -n "${LIC_REMOTE_CMAKE_BACKUP:-}" ]]; then
        if remote_cmd "cp -f '$LIC_REMOTE_CMAKE_BACKUP' '$REMOTE_PROJECT_ROOT/CMakeLists.txt' && rm -f '$LIC_REMOTE_CMAKE_BACKUP'"; then
            log "Original CMakeLists.txt restored on machine U."
        else
            warn "Could not restore CMakeLists.txt on machine U. The original copy is $LIC_REMOTE_CMAKE_BACKUP"
        fi
    fi
    LIC_REMOTE_CMAKE_BACKUP=""
}

lic_build_local() {
    local log_file="$1" rc=0
    {
        echo "### cmake configure $(date '+%F %T')"
        cmake -S "$PROJECT_ROOT" -B "$BUILD_DIR" ${LIC_CMAKE_EXTRA_ARGS} && \
        {
            echo "### cmake build $(date '+%F %T')"
            cmake --build "$BUILD_DIR" -j "$LIC_BUILD_JOBS"
        }
    } >"$log_file" 2>&1 || rc=$?
    return "$rc"
}

lic_build_remote() {
    local log_file="$1" rroot="$REMOTE_PROJECT_ROOT"
    remote_cmd "cd '$rroot' && echo '### remote cmake configure' && cmake -S '$rroot' -B '$rroot/build' ${LIC_CMAKE_EXTRA_ARGS} && echo '### remote cmake build' && cmake --build '$rroot/build' -j \"\$(nproc)\"" >"$log_file" 2>&1
}

lic_binary_sizes() {
    local a b c
    a="$(stat -c %s "$BUILD_DIR/hormozc-mock-v3" 2>/dev/null || echo NA)"
    b="$(stat -c %s "$BUILD_DIR/vasel_runner" 2>/dev/null || echo NA)"
    if [[ "$RUN_MODE" == "two" ]]; then
        c="$(remote_cmd "stat -c %s '$REMOTE_PROJECT_ROOT/build/hormozu-mock-v2'" 2>/dev/null || echo NA)"
    else
        c="$(stat -c %s "$BUILD_DIR/hormozu-mock-v2" 2>/dev/null || echo NA)"
    fi
    printf 'hormozc-mock-v3=%s;vasel_runner=%s;hormozu-mock-v2=%s' "$a" "$b" "$c"
}

# Strip the three binaries (post-build step of the "is_strip_true" variant). Runs on C and,
# in two-machine mode, on U as well. Returns 1 (and records STRIP_FAILED) if any strip failed.
lic_strip_binaries() {
    local bdir="$1" vid="$2" b out failed=0
    local slog="$bdir/strip.log"
    : > "$slog"
    log "Stripping binaries (variant '$vid'): ${LIC_STRIP_BINARIES[*]}"
    if ! command -v strip >/dev/null 2>&1; then
        warn "'strip' command not found on C; the strip step cannot be applied."
        lic_note "$vid" STRIP_FAILED "strip command not found on machine C"
        return 1
    fi
    for b in "${LIC_STRIP_BINARIES[@]}"; do
        # shellcheck disable=SC2086
        if out="$(cd "$BUILD_DIR" && strip $LIC_STRIP_ARGS "$b" 2>&1)"; then
            echo "C: strip $b OK" >> "$slog"
        else
            warn "strip failed on C for $b: $out"
            echo "C: strip $b FAILED: $out" >> "$slog"
            lic_note "$vid" STRIP_FAILED "strip failed on C for $b: $out"
            failed=1
        fi
        if [[ "$RUN_MODE" == "two" ]]; then
            if out="$(remote_cmd "cd '$REMOTE_PROJECT_ROOT/build' && strip $LIC_STRIP_ARGS '$b'" 2>&1)"; then
                echo "U: strip $b OK" >> "$slog"
            else
                warn "strip failed on U for $b: $out"
                echo "U: strip $b FAILED: $out" >> "$slog"
                lic_note "$vid" STRIP_FAILED "strip failed on U for $b: $out"
                failed=1
            fi
        fi
    done
    (( failed == 0 ))
}

# Delete the built binaries (C and, in two-machine mode, U) so the next build relinks them
# from the object files. Used before the strip variant, so that strip never runs on a binary
# that was built with another variant's flags, and before the final restore build.
lic_remove_binaries() {
    local b
    for b in "${LIC_STRIP_BINARIES[@]}"; do rm -f -- "$BUILD_DIR/$b"; done
    if [[ "$RUN_MODE" == "two" ]]; then
        for b in "${LIC_STRIP_BINARIES[@]}"; do
            remote_cmd "rm -f '$REMOTE_PROJECT_ROOT/build/$b'" || true
        done
    fi
}

# After a successful build, look for compiler/linker messages showing that a flag was not
# understood or ignored (the build still succeeded, but the flag had no / only partial effect).
lic_scan_build_warnings() {
    local vid="$1" f="$2" hits
    [[ -f "$f" ]] || return 0
    hits="$(grep -Eih 'unrecognized (command[- ]line )?option|unknown (warning )?option|ignoring (unknown|unrecognized)|option .*(is )?(ignored|not supported)|is not supported|argument unused' "$f" | sort -u | head -n 3 | tr '\n' ' ')"
    if [[ -n "$hits" ]]; then
        warn "Variant '$vid': the compiler/linker reported an ignored or unsupported option: $hits"
        lic_note "$vid" FLAG_WARNING "build succeeded but reported: $hits"
    fi
}

# Patch + build one variant (0 = baseline without any flag). Sets LIC_LAST_BUILD_SECONDS
# and LIC_LAST_BINSIZES. The "is_strip_true" variant is built exactly like the baseline
# (original CMakeLists.txt, no flag) and the binaries are stripped after the build.
# On failure it sets LIC_LAST_FAIL_KIND (BUILD_FAILED or STRIP_FAILED) and writes a note
# for the HTML report.
lic_prepare_variant_build() {
    local idx="$1" vid flags bdir t0 is_strip=0
    vid="$(lic_vid "$idx")"
    flags="${LIC_VARIANT_FLAGS[$idx]}"
    bdir="$LIC_DIR/builds/$vid"
    mkdir -p "$bdir"
    LIC_LAST_BUILD_SECONDS="NA"
    LIC_LAST_BINSIZES="NA"
    LIC_LAST_FAIL_KIND="BUILD_FAILED"
    [[ "$flags" == "$LIC_STRIP_TOKEN" ]] && is_strip=1

    if [[ -z "$flags" || $is_strip -eq 1 ]]; then
        cp -f -- "$LIC_CMAKE_BACKUP" "$bdir/CMakeLists.patched.txt" || return 1
    else
        # shellcheck disable=SC2086  # flags are validated tokens; splitting is intended
        if ! lic_patch_cmake "$LIC_CMAKE_BACKUP" "$bdir/CMakeLists.patched.txt" $flags; then
            warn "Could not apply flag '$flags' to CMakeLists.txt for variant '$vid'."
            lic_note "$vid" BUILD_FAILED "could not patch CMakeLists.txt with the flag '$flags'"
            return 1
        fi
    fi
    cp -f -- "$bdir/CMakeLists.patched.txt" "$LIC_CMAKE_FILE" || return 1

    # Strip variant: make sure strip runs on a plain, freshly linked, flag-free binary.
    if (( is_strip )); then lic_remove_binaries; fi

    t0=$SECONDS
    log "Building variant '$vid' (${flags:-no flag}) on C... (log: $bdir/build_c.log)"
    if ! lic_build_local "$bdir/build_c.log"; then
        warn "Build failed on C for variant '$vid' (${flags}). The flag is probably not compatible. See $bdir/build_c.log"
        lic_note "$vid" BUILD_FAILED "build failed on C (flag not compatible?): $(grep -Ei 'error|undefined reference' "$bdir/build_c.log" | head -n 2 | tr '\n' ' ')"
        return 1
    fi
    lic_scan_build_warnings "$vid" "$bdir/build_c.log"
    if [[ "$RUN_MODE" == "two" ]]; then
        log "Building variant '$vid' on U... (log: $bdir/build_u.log)"
        if ! scp -q "$bdir/CMakeLists.patched.txt" "$REMOTE_USER@$U_IP:$REMOTE_PROJECT_ROOT/CMakeLists.txt" >"$bdir/build_u.log" 2>&1; then
            warn "Could not copy CMakeLists.txt to machine U."
            lic_note "$vid" BUILD_FAILED "could not copy CMakeLists.txt to machine U"
            return 1
        fi
        if ! lic_build_remote "$bdir/build_u.log"; then
            warn "Build failed on U for variant '$vid' (${flags}). The flag is probably not compatible. See $bdir/build_u.log"
            lic_note "$vid" BUILD_FAILED "build failed on U (flag not compatible?): $(grep -Ei 'error|undefined reference' "$bdir/build_u.log" | head -n 2 | tr '\n' ' ')"
            return 1
        fi
        lic_scan_build_warnings "$vid" "$bdir/build_u.log"
    fi

    if (( is_strip )); then
        if ! lic_strip_binaries "$bdir" "$vid"; then
            warn "Variant '$vid' ($LIC_STRIP_TOKEN): the strip command did not work / is not compatible. See $bdir/strip.log"
            LIC_LAST_FAIL_KIND="STRIP_FAILED"
            return 1
        fi
    fi
    LIC_LAST_BUILD_SECONDS=$((SECONDS - t0))
    LIC_LAST_BINSIZES="$(lic_binary_sizes)"
    log "Variant '$vid' built in ${LIC_LAST_BUILD_SECONDS}s."
    return 0
}

# Prints one TSV line with 12 fields:
#   pass_pct batches rc_nonzero pkts window_s est_pkts mod_pkts del_pkts est_pps mod_pps del_pps avg_pps
#
# PASS % is the arithmetic mean over all verifier batch reports of the run (same rule as
# the dashboard of a normal run).
#
# pps is computed from the PFCP captures (captured_file.pcap of every batch):
#   * a pcap is decoded with tshark (-Y pfcp); when tshark is missing or returns nothing,
#     a built-in pcap/PFCP parser is used instead (Ethernet, Linux cooked SLL/SLL2, raw IP);
#   * only PFCP messages with message type 50..55 are counted
#       establishment = 50 (request) + 51 (response)
#       modification  = 52 + 53
#       deletion      = 54 + 55
#   * AND only messages exchanged in the first LIC_PPS_WINDOW seconds (default 8) after the
#     first such message of that pcap (retries start after ~10 s, so they are excluded);
#   * pps of one type in one pcap = packets of that type in the window / (time of its last
#     packet - time of its first packet); several pcaps (batches) of a run are pooled:
#     sum(packets) / sum(durations);
#   * avg_pps of the run = arithmetic mean of the est/mod/del pps that exist.
# A per-pcap breakdown is written to <run_dir>/pps_detail.tsv.
lic_run_metrics() {
    local run_dir="$1" scenario_id="$2"
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' chmod -R a+rX "$run_dir" >/dev/null 2>&1 || true
    python3 - "$run_dir" "$scenario_id" "$LIC_PPS_WINDOW" <<'PY'
import glob, os, shutil, struct, subprocess, sys

run_dir, scenario = sys.argv[1], sys.argv[2]
try:
    WINDOW = float(sys.argv[3])
    if WINDOW <= 0:
        raise ValueError
except (IndexError, ValueError):
    WINDOW = 8.0
NA = "NA"

# PFCP message types that count for pps (3GPP TS 29.244)
GROUP = {50: "est", 51: "est", 52: "mod", 53: "mod", 54: "del", 55: "del"}
GROUPS = ("est", "mod", "del")
PFCP_PORTS = (8804, 8805)

TABLE = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


# ---- decoding with tshark ---------------------------------------------------------------
def read_tshark(path):
    exe = shutil.which("tshark")
    if not exe:
        return []
    cmd = [exe, "-n", "-r", path,
           "-d", "udp.port==8804,pfcp", "-d", "udp.port==8805,pfcp",
           "-Y", "pfcp && !icmp && !icmpv6",
           "-T", "fields", "-e", "frame.time_epoch", "-e", "pfcp.msg_type",
           "-E", "separator=/t"]
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=900, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if res.returncode != 0:
        return []
    out = []
    for ln in res.stdout.decode("utf-8", "replace").splitlines():
        parts = ln.split("\t")
        if len(parts) < 2 or not parts[0] or not parts[1]:
            continue
        try:
            out.append((float(parts[0]), int(parts[1].split(",")[0])))
        except ValueError:
            continue
    return out


# ---- built-in fallback parser -----------------------------------------------------------
def l3_offset(link, d):
    """(offset of the IP header, ethertype or None when it must be sniffed) or None."""
    if link == 1:                                   # Ethernet (+ VLAN tags)
        off, et = 14, (d[12] << 8) | d[13]
        while et in (0x8100, 0x88A8):
            et = (d[off + 2] << 8) | d[off + 3]
            off += 4
        return off, et
    if link == 113:                                 # Linux cooked v1 (tcpdump -i any)
        return 16, (d[14] << 8) | d[15]
    if link == 276:                                 # Linux cooked v2 (tcpdump -i any, new libpcap)
        return 20, (d[0] << 8) | d[1]
    if link == 0:                                   # BSD loopback
        return 4, None
    if link in (101, 12, 14):                       # raw IP
        return 0, None
    return None


def pfcp_type(link, d):
    try:
        r = l3_offset(link, d)
        if r is None:
            return None
        off, et = r
        if et is None:
            ver = d[off] >> 4
            et = 0x0800 if ver == 4 else (0x86DD if ver == 6 else 0)
        if et == 0x0800:
            if d[off + 9] != 17:                    # not UDP
                return None
            if (((d[off + 6] << 8) | d[off + 7]) & 0x1FFF) != 0:   # non-first fragment
                return None
            u = off + (d[off] & 0x0F) * 4
        elif et == 0x86DD:
            nh, u = d[off + 6], off + 40
            while nh in (0, 43, 60):                # hop-by-hop / routing / destination options
                nh2 = d[u]
                u += (d[u + 1] + 1) * 8
                nh = nh2
            if nh != 17:
                return None
        else:
            return None
        sport, dport = (d[u] << 8) | d[u + 1], (d[u + 2] << 8) | d[u + 3]
        if sport not in PFCP_PORTS and dport not in PFCP_PORTS:
            return None
        p = u + 8
        if (d[p] >> 5) != 1:                        # PFCP version must be 1
            return None
        return d[p + 1]
    except IndexError:
        return None


def read_native(path):
    out = []
    try:
        f = open(path, "rb")
    except OSError:
        return out
    with f:
        hdr = f.read(24)
        if len(hdr) < 24 or hdr[:4] not in TABLE:
            return out
        end, div = TABLE[hdr[:4]]
        link = struct.unpack(end + "I", hdr[20:24])[0] & 0x0FFFFFFF
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            sec, frac, incl, _orig = struct.unpack(end + "IIII", rh)
            data = f.read(incl)
            if len(data) < incl:
                break
            msg = pfcp_type(link, data)
            if msg is not None:
                out.append((sec + frac / div, msg))
    return out


def read_pcap(path):
    pk = read_tshark(path)
    if pk:
        return pk, "tshark"
    return read_native(path), "builtin"


# ---- collect the pcap files of the run --------------------------------------------------
if scenario == "7":
    pcaps = [os.path.join(run_dir, "captured_file.pcap")]
else:
    pcaps = sorted(glob.glob(os.path.join(run_dir, "batches", "*", "captured_file.pcap")))

cnt = dict.fromkeys(GROUPS, 0)       # packets of the type inside the window (all batches)
pn = dict.fromkeys(GROUPS, 0)        # packets that went into the pps (span > 0)
pt = dict.fromkeys(GROUPS, 0.0)      # sum of the durations that went into the pps
win_total = 0.0
detail = ["pcap\tsource\tpfcp_50_55_total\tin_window\tgroup\tpkts\tfirst_s\tlast_s\tspan_s\tpps"]

for p in pcaps:
    if not os.path.exists(p):
        continue
    pk, source = read_pcap(p)
    pk = [(t, m) for t, m in pk if m in GROUP]
    rel = os.path.relpath(p, run_dir)
    if not pk:
        detail.append("%s\t%s\t0\t0\t-\t0\t-\t-\t-\t-" % (rel, source))
        continue
    t0 = min(t for t, _ in pk)
    win = [(t, GROUP[m]) for t, m in pk if t - t0 <= WINDOW]
    wt = [t for t, _ in win]
    win_total += max(wt) - min(wt)
    for g in GROUPS:
        ts = [t for t, gg in win if gg == g]
        if not ts:
            continue
        span = max(ts) - min(ts)
        cnt[g] += len(ts)
        pps_b = "NA"
        if span > 0:
            pn[g] += len(ts)
            pt[g] += span
            pps_b = "%.2f" % (len(ts) / span)
        detail.append("%s\t%s\t%d\t%d\t%s\t%d\t%.6f\t%.6f\t%.6f\t%s" % (
            rel, source, len(pk), len(win), g, len(ts), min(ts) - t0, max(ts) - t0, span, pps_b))

pps = {g: (pn[g] / pt[g] if pt[g] > 0 else None) for g in GROUPS}
have = [v for v in pps.values() if v is not None]
avg = (sum(have) / len(have)) if have else None
total = sum(cnt.values())

try:
    with open(os.path.join(run_dir, "pps_detail.tsv"), "w", encoding="utf-8") as fh:
        fh.write("# window = first %.3f s after the first PFCP 50..55 message of each pcap\n" % WINDOW)
        fh.write("\n".join(detail) + "\n")
        fh.write("# pooled: %s\n" % "; ".join(
            "%s=%s pps (%d pkts / %.3f s)" % (g, ("%.2f" % pps[g]) if pps[g] is not None else NA, pn[g], pt[g])
            for g in GROUPS))
        fh.write("# avg_pps = %s\n" % (("%.2f" % avg) if avg is not None else NA))
except OSError:
    pass


def fm(x, d=2):
    return NA if x is None else "%.*f" % (d, x)


if total > 0:
    pkts_s, window_s = str(total), "%.3f" % win_total
    est_n, mod_n, del_n = str(cnt["est"]), str(cnt["mod"]), str(cnt["del"])
else:
    pkts_s = window_s = est_n = mod_n = del_n = NA

passes, batches, rc_bad = [], 0, 0
tsv = os.path.join(run_dir, "work", "index_batches.tsv")
if os.path.exists(tsv):
    for ln in open(tsv, encoding="utf-8", errors="replace"):
        c = ln.rstrip("\n").split("\t")
        if len(c) < 6 or not c[0]:
            continue
        batches += 1
        try:
            passes.append(float(c[3]))
        except ValueError:
            pass
        if c[5].strip() not in ("0", ""):
            rc_bad += 1
pass_pct = "%.2f" % (sum(passes) / len(passes)) if passes else NA
print("\t".join([pass_pct, str(batches) if batches else NA, str(rc_bad) if batches else NA,
                 pkts_s, window_s, est_n, mod_n, del_n,
                 fm(pps["est"]), fm(pps["mod"]), fm(pps["del"]), fm(avg)]))
PY
}

lic_record_result() {
    local idx="$1" rep="$2" status="$3" rc="$4" dur="$5" run_rel="$6" metrics="$7"
    local vid flag
    vid="$(lic_vid "$idx")"
    flag="${LIC_VARIANT_FLAGS[$idx]}"
    [[ -n "$flag" ]] || flag="(baseline: no flag)"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$idx" "$vid" "$flag" "$rep" "$status" "$rc" "$dur" \
        "$LIC_LAST_BUILD_SECONDS" "$LIC_LAST_BINSIZES" "$run_rel" "$metrics" >> "$LIC_RESULTS"
}

# One repetition of the prepared test in its own run directory. It runs in a subshell, so
# a failure (die) only marks this repetition as ERROR and the sweep continues.
lic_run_repetition() {
    local idx="$1" rep="$2" vid name run_dir rc t0 status metrics
    vid="$(lic_vid "$idx")"
    name="$(printf '%s_rep%02d' "$vid" "$rep")"
    run_dir="$LIC_DIR/runs/$name"
    log "===== licensing run: variant=$vid repetition=$rep/$LIC_REPEATS ====="

    t0=$SECONDS
    set +e
    (
        set -Eeuo pipefail
        trap cleanup EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        init_run_state "${LIC_ID}_${name}" "$run_dir"
        make_run_dirs
        setup_remote_root
        if [[ "$SCENARIO_ID" == "6" ]]; then
            cp -f -- "$LIC_DIR/manual_scenario.txt" "$WORK_DIR/manual_scenario.txt"
        fi
        {
            echo "VARIANT=$vid"
            echo "FLAG=${LIC_VARIANT_FLAGS[$idx]:-<none>}"
            echo "REPETITION=$rep"
        } > "$RUN_DIR/variant.txt"
        execute_prepared_run
    )
    rc=$?
    set -e

    status="OK"
    if (( rc != 0 )); then
        status="ERROR"
        warn "Variant '$vid' repetition $rep failed (exit $rc); the flag/command may be incompatible with the program at run time."
        lic_note "$vid" RUN_ERROR "repetition $rep failed with exit code $rc"
    fi
    metrics="$(lic_run_metrics "$run_dir" "$SCENARIO_ID")" || metrics="$LIC_NA_METRICS"
    lic_record_result "$idx" "$rep" "$status" "$rc" "$((SECONDS - t0))" "runs/$name" "$metrics"
    log "Result: variant=$vid rep=$rep status=$status (PASS% / batches / rc!=0 / PFCP pkts / window s / est,mod,del pkts / est,mod,del,avg pps: ${metrics//$'\t'/ / })"
}

lic_write_meta() {
    local state="$1"
    LIC_RUN_STATE="$state"
    cat > "$LIC_DIR/meta.txt" <<META
LIC_ID=$LIC_ID
STATE=$state
MODE=$RUN_MODE
U_IP=${U_IP:-}
SCENARIO=${SCENARIO:-}
SCENARIO_NAME=$(lic_scenario_name)
SCENARIO_ID=${SCENARIO_ID:-}
EST_TOTAL=${EST_TOTAL:-0}
MOD_TOTAL=${MOD_TOTAL:-0}
DEL_TOTAL=${DEL_TOTAL:-0}
MIN_BATCH=${MIN_BATCH:-}
MAX_BATCH=${MAX_BATCH:-}
SEED=${SEED:-}
TIMED_MODE=${TIMED_MODE:-}
TIMED_DURATION=${TIMED_DURATION:-}
REPEATS=$LIC_REPEATS
FIXED_REQUESTS=$LIC_FIXED_REQUESTS
CONFIG_PATH=$LIC_CONFIG_PATH
PPS_WINDOW=$LIC_PPS_WINDOW
FLAG_COUNT=${#LIC_FLAGS[@]}
LINK_FLAGS=$LIC_ALSO_LINK
STARTED=${LIC_STARTED:-}
UPDATED=$(date '+%F %T')
META
}

# Called from the EXIT trap: if the sweep did not finish, mark it and write the report
# with what exists so far.
lic_abort_finalize() {
    [[ "${LIC_RUN_STATE:-}" == "running" && -n "${LIC_DIR:-}" && -d "${LIC_DIR:-}" ]] || return 0
    lic_write_meta aborted
    lic_write_report || true
    warn "Licensing run was interrupted. Partial report: $LIC_DIR/index.html"
    warn "The binaries in build/ may belong to the last built variant; rebuild before normal use."
}

lic_write_report() {
    [[ -s "${LIC_RESULTS:-}" ]] || return 0
    python3 - "$LIC_DIR" "$LIC_RESULTS" <<'PY'
import html, math, os, sys, datetime

lic_dir, results = sys.argv[1], sys.argv[2]
esc = lambda x: html.escape(str(x), quote=True)

meta = {}
mp = os.path.join(lic_dir, "meta.txt")
if os.path.exists(mp):
    for ln in open(mp, encoding="utf-8", errors="replace"):
        if "=" in ln:
            k, v = ln.rstrip("\n").split("=", 1)
            meta[k] = v

COLS = ["idx", "vid", "flag", "rep", "status", "rc", "dur", "build_s", "binsizes", "run_rel",
        "pass_pct", "batches", "rc_nonzero", "pkts", "window_s", "est_pkts", "mod_pkts", "del_pkts",
        "est_pps", "mod_pps", "del_pps", "avg_pps"]
rows = []
for ln in open(results, encoding="utf-8", errors="replace"):
    ln = ln.rstrip("\n")
    if not ln:
        continue
    parts = ln.split("\t")
    parts += ["NA"] * (len(COLS) - len(parts))
    rows.append(dict(zip(COLS, parts)))


def num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def stats(vals):
    vals = [v for v in vals if v is not None]
    n = len(vals)
    if n == 0:
        return None
    m = sum(vals) / n
    sd = math.sqrt(sum((v - m) ** 2 for v in vals) / (n - 1)) if n > 1 else 0.0
    return {"n": n, "mean": m, "sd": sd, "min": min(vals), "max": max(vals)}


def f1(x, d=1):
    return "&mdash;" if x is None else "{:,.{d}f}".format(x, d=d)


def sgn(x, d=1, suf=""):
    return "&mdash;" if x is None else "{:+,.{d}f}{s}".format(x, d=d, s=suf)


V = {}
for r in rows:
    try:
        i = int(r["idx"])
    except ValueError:
        continue
    v = V.setdefault(i, {"idx": i, "vid": r["vid"], "flag": r["flag"], "rows": [],
                         "build_s": r["build_s"], "binsizes": r["binsizes"]})
    v["rows"].append(r)
order = sorted(V)
for i in order:
    v = V[i]
    ok = [r for r in v["rows"] if r["status"] == "OK"]
    v["ok"] = ok
    v["pass"] = stats([num(r["pass_pct"]) for r in ok])
    v["pps"] = stats([num(r["avg_pps"]) for r in ok])     # av = mean of the per-repetition averages
    v["est"] = stats([num(r["est_pps"]) for r in ok])
    v["mod"] = stats([num(r["mod_pps"]) for r in ok])
    v["del"] = stats([num(r["del_pps"]) for r in ok])
base = V.get(0)

# ---- incompatibility notes written by the script (builds/<vid>/incompat.txt) -------------
NOTE_TITLES = {"BUILD_FAILED": "Build failed", "STRIP_FAILED": "Strip command failed",
               "FLAG_WARNING": "Flag ignored / unsupported (build succeeded)", "RUN_ERROR": "Test run failed"}
for i in order:
    v = V[i]
    notes = []
    npath = os.path.join(lic_dir, "builds", v["vid"], "incompat.txt")
    if os.path.exists(npath):
        for ln in open(npath, encoding="utf-8", errors="replace"):
            kind, _, msg = ln.rstrip("\n").partition("\t")
            if kind:
                notes.append((kind, msg))
    v["notes"] = notes
    kinds = set(k for k, _ in notes)
    sts = set(r["status"] for r in v["rows"])
    # "incompatible" = the flag/command did not build, strip failed, or no repetition finished OK
    v["incompat"] = bool(sts & {"BUILD_FAILED", "STRIP_FAILED"}) or bool(kinds & {"BUILD_FAILED", "STRIP_FAILED"}) \
        or (v["rows"] and not v["ok"])
    v["partial"] = (not v["incompat"]) and bool(kinds & {"FLAG_WARNING", "RUN_ERROR"})
bad_variants = [V[i] for i in order if V[i]["incompat"]]
warn_variants = [V[i] for i in order if V[i]["partial"]]


def delta(v, key):
    """(absolute delta, percent delta, verdict) of variant v against the baseline."""
    if base is None or v["idx"] == 0:
        return None, None, "base"
    b, c = base.get(key), v.get(key)
    if not b or not c:
        return None, None, "na"
    d = c["mean"] - b["mean"]
    pct = (d / b["mean"] * 100.0) if b["mean"] else None
    noisy = (b["n"] > 1 or c["n"] > 1)
    noise = max(b["sd"], c["sd"])
    if noisy and abs(d) <= noise:
        return d, pct, "noise"
    if d == 0:
        return d, pct, "zero"
    return d, pct, ("up" if d > 0 else "down")


for i in order:
    v = V[i]
    v["d_pass"], _, v["pass_verdict"] = delta(v, "pass")
    v["d_pps"], v["d_pps_pct"], v["pps_verdict"] = delta(v, "pps")


def cls_for(verdict):
    return {"up": "pos", "down": "neg"}.get(verdict, "zero")


def badge(status):
    c = {"OK": "b-ok", "ERROR": "b-bad", "BUILD_FAILED": "b-warn", "STRIP_FAILED": "b-warn"}.get(status, "b-neutral")
    return '<span class="badge %s">%s</span>' % (c, esc(status))


def flag_label(v):
    if v["idx"] == 0:
        return '<span class="badge b-base">baseline</span> no flag'
    if v["flag"] == "is_strip_true":
        return ('<span class="badge b-base">post-build strip</span> <code>is_strip_true</code> '
                '<span class="sub">(normal build without flag, then strip --strip-all)</span>')
    return "<code>%s</code>" % esc(v["flag"])


total_runs = len(rows)
ok_runs = sum(1 for r in rows if r["status"] == "OK")
state = meta.get("STATE", "?")
now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

h = []
h.append("""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PFCP Licensing Flag Report - %s</title><style>
:root{--bg:#f4f7fb;--surface:#fff;--text:#172033;--muted:#64748b;--border:#e2e8f0;--pass:#16a34a;--fail:#dc2626;--info:#2563eb;--warn:#d97706;--shadow:0 10px 30px rgba(15,23,42,.08)}
*{box-sizing:border-box}
body{margin:0;font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
.wrap{max-width:1320px;margin:0 auto;padding:24px}
.hero{background:linear-gradient(135deg,#1e3a8a,#2563eb);color:#fff;border-radius:18px;padding:28px 32px;box-shadow:var(--shadow)}
.hero h1{margin:0 0 4px;font-size:26px}.hero p{margin:0;opacity:.85}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.chip{background:rgba(255,255,255,.16);border-radius:999px;padding:4px 12px;font-size:13px}
.banner{background:#fef3c7;color:#92400e;border:1px solid #fcd34d;border-radius:12px;padding:10px 16px;margin:16px 0;font-weight:600}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px;margin:20px 0}
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:16px 18px;box-shadow:var(--shadow)}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.card .v{font-size:26px;font-weight:700;margin-top:4px}.card .s{color:var(--muted);font-size:12.5px}
section{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:20px 22px;margin:20px 0;box-shadow:var(--shadow)}
h2{margin:0 0 14px;font-size:18px}h3{margin:18px 0 8px;font-size:15px}
table{width:100%%;border-collapse:collapse;font-size:13.5px}
th,td{padding:9px 10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{background:#f8fafc;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
tr.base td{background:#f1f5f9}
.tw{overflow-x:auto}
.badge{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600}
.b-ok{background:#dcfce7;color:#166534}.b-bad{background:#fee2e2;color:#991b1b}.b-warn{background:#fef3c7;color:#92400e}
.b-neutral{background:#e2e8f0;color:#334155}.b-base{background:#dbeafe;color:#1e40af}
.pos{color:var(--pass);font-weight:600}.neg{color:var(--fail);font-weight:600}.zero{color:var(--muted)}
.sub{color:var(--muted);font-size:12px}
.bars .row{display:grid;grid-template-columns:280px 1fr 190px;gap:10px;align-items:center;margin:7px 0;font-size:13px}
.bars .lab{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.track{background:#e8eef7;border-radius:8px;height:16px;position:relative;overflow:hidden}
.fill{height:100%%;background:var(--info);border-radius:8px}.fill.base{background:#64748b}
.fill.pass{background:var(--pass)}
.dt{background:#e8eef7;border-radius:8px;height:16px;position:relative;overflow:hidden}
.dt:after{content:"";position:absolute;left:50%%;top:0;bottom:0;width:2px;background:#94a3b8}
.dfill{position:absolute;top:0;bottom:0}.dfill.p{left:50%%;background:var(--pass)}.dfill.m{right:50%%;background:var(--fail)}
code{background:#f1f5f9;padding:1px 6px;border-radius:6px;font-size:12.5px;word-break:break-all}
details{margin:8px 0}summary{cursor:pointer;font-weight:600}
.note{color:var(--muted);font-size:12.5px;margin-top:10px}
a{color:var(--info);text-decoration:none}a:hover{text-decoration:underline}
@media(max-width:860px){.bars .row{grid-template-columns:1fr}}
</style></head><body><div class="wrap">""" % esc(meta.get("LIC_ID", "")))

h.append('<div class="hero"><h1>Licensing flag performance report</h1>'
         '<p>PASS % and packets-per-second per repetition, compared with the build without any flag.</p><div class="chips">')
chips = [
    "Run: " + meta.get("LIC_ID", "?"),
    "Mode: " + ("single machine" if meta.get("MODE") == "single" else "two machines"),
    "Scenario: %s (EST %s / MOD %s / DEL %s)" % (meta.get("SCENARIO_NAME", "?"), meta.get("EST_TOTAL", "?"),
                                                  meta.get("MOD_TOTAL", "?"), meta.get("DEL_TOTAL", "?")),
    "Repetitions per variant: " + meta.get("REPEATS", "?"),
    ("Requests: TIMED - scenario definition fixed, stream content regenerated by session_agent"
     if (meta.get("FIXED_REQUESTS") == "1" and meta.get("SCENARIO_ID") == "7") else
     "Requests: fixed (generated once, replayed in every run)" if meta.get("FIXED_REQUESTS") == "1"
     else "Requests: new in every run"),
    "Flags: " + meta.get("FLAG_COUNT", "?"),
    "Started: " + meta.get("STARTED", "?"),
    "Report generated: " + now,
]
if meta.get("SEED"):
    chips.append("Seed: " + meta["SEED"])
for c in chips:
    h.append('<span class="chip">%s</span>' % esc(c))
h.append("</div></div>")
if state != "finished":
    h.append('<div class="banner">This report is %s - it only contains the repetitions finished so far.</div>'
             % ("still running" if state == "running" else "incomplete (the run was %s)" % esc(state)))

if bad_variants or warn_variants:
    h.append('<div class="banner" style="background:#fee2e2;color:#991b1b;border-color:#fca5a5">WARNING: %d flag(s)/command(s) '
             'did not work or are not compatible with this program%s - see &quot;Incompatible or failed flags / commands&quot; below.</div>'
             % (len(bad_variants), (" (and %d more only partly accepted)" % len(warn_variants)) if warn_variants else ""))

# ---- overview cards ----------------------------------------------------------------
cmp_vars = [V[i] for i in order if i != 0 and V[i].get("d_pps_pct") is not None]
worst = min(cmp_vars, key=lambda v: v["d_pps_pct"]) if cmp_vars else None
best = max(cmp_vars, key=lambda v: v["d_pps_pct"]) if cmp_vars else None


def card(k, v, s=""):
    return '<div class="card"><div class="k">%s</div><div class="v">%s</div><div class="s">%s</div></div>' % (k, v, s)


h.append('<div class="cards">')
h.append(card("Variants", str(len(order)), "baseline + %d flag(s)" % max(len(order) - 1, 0)))
h.append(card("Runs", "%d / %d" % (ok_runs, total_runs), "finished OK / recorded"))
if bad_variants or warn_variants:
    h.append(card("Incompatible", '<span class="neg">%d</span>' % len(bad_variants),
                  "flag(s)/command(s) that failed" + (", %d partly accepted" % len(warn_variants) if warn_variants else "")))
if base and base["pass"]:
    h.append(card("Baseline PASS", "%s%%" % f1(base["pass"]["mean"], 2), "mean of %d run(s)" % base["pass"]["n"]))
if base and base["pps"]:
    h.append(card("Baseline avg pps", f1(base["pps"]["mean"]), "&plusmn; %s (sd)" % f1(base["pps"]["sd"])))
if worst:
    h.append(card("Largest pps drop", sgn(worst["d_pps_pct"], 1, "%"), "<code>%s</code>" % esc(worst["flag"])))
if best and best is not worst:
    h.append(card("Largest pps gain", sgn(best["d_pps_pct"], 1, "%"), "<code>%s</code>" % esc(best["flag"])))
h.append("</div>")

# ---- summary table -----------------------------------------------------------------
h.append('<section><h2>Summary: every flag against the baseline</h2><div class="tw"><table><thead><tr>'
         '<th>#</th><th>Flag</th><th class="n">Runs OK</th><th class="n">PASS % (mean &plusmn; sd)</th>'
         '<th class="n">PASS min&ndash;max</th><th class="n">&Delta; PASS (pp)</th>'
         '<th class="n">Avg pps (mean &plusmn; sd)</th><th class="n">pps min&ndash;max</th>'
         '<th class="n">&Delta; pps</th><th class="n">Est pps (mean)</th><th class="n">Mod pps (mean)</th>'
         '<th class="n">Del pps (mean)</th><th>Verdict</th></tr></thead><tbody>')
VERDICT = {"base": ("b-base", "reference"), "up": ("b-ok", "faster"), "down": ("b-bad", "slower"),
           "noise": ("b-neutral", "within noise"), "zero": ("b-neutral", "no change"), "na": ("b-neutral", "n/a")}
for i in order:
    v = V[i]
    p, q = v["pass"], v["pps"]
    vc, vt = VERDICT[v["pps_verdict"]]
    if v["incompat"]:
        vc, vt = "b-bad", "NOT COMPATIBLE / failed"
    elif v["partial"]:
        vc, vt = "b-warn", "partly ignored / run errors"
    h.append('<tr class="%s"><td>%s</td><td>%s</td><td class="n">%d / %d</td>' % (
        "base" if i == 0 else "", i, flag_label(v), len(v["ok"]), len(v["rows"])))
    h.append('<td class="n">%s</td><td class="n">%s</td>' % (
        "&mdash;" if not p else "%s &plusmn; %s" % (f1(p["mean"], 2), f1(p["sd"], 2)),
        "&mdash;" if not p else "%s&ndash;%s" % (f1(p["min"], 2), f1(p["max"], 2))))
    h.append('<td class="n %s">%s</td>' % (cls_for(v["pass_verdict"]), "&mdash;" if i == 0 else sgn(v["d_pass"], 2)))
    h.append('<td class="n">%s</td><td class="n">%s</td>' % (
        "&mdash;" if not q else "%s &plusmn; %s" % (f1(q["mean"]), f1(q["sd"])),
        "&mdash;" if not q else "%s&ndash;%s" % (f1(q["min"]), f1(q["max"]))))
    if i == 0 or v["d_pps_pct"] is None:
        h.append('<td class="n zero">&mdash;</td>')
    else:
        h.append('<td class="n %s">%s<div class="sub">%s pps</div></td>' % (
            cls_for(v["pps_verdict"]), sgn(v["d_pps_pct"], 1, "%"), sgn(v["d_pps"], 1)))
    for key in ("est", "mod", "del"):
        st = v[key]
        h.append('<td class="n">%s</td>' % ("&mdash;" if not st else f1(st["mean"], 2)))
    h.append('<td><span class="badge %s">%s</span></td></tr>' % (vc, vt))
h.append("</tbody></table></div>")
h.append('<div class="note"><b>&Delta;</b> = variant mean minus baseline mean. A change smaller than the run-to-run '
         'standard deviation (of the baseline or of the variant) is shown as &quot;within noise&quot;; with only one '
         'repetition there is no noise estimate, so use more repetitions to trust small differences. '
         'Verdict is based on the average pps (av) of the variant.</div></section>')

# ---- incompatible / failed flags ----------------------------------------------------
if bad_variants or warn_variants:
    h.append('<section><h2>Incompatible or failed flags / commands</h2>'
             '<p class="note" style="margin-top:0">These variants did not work as intended. The terminal showed the same '
             'WARNING while the test was running.</p><div class="tw"><table><thead><tr><th>#</th><th>Flag / command</th>'
             '<th>Result</th><th>Details</th><th>Logs</th></tr></thead><tbody>')
    for v in bad_variants + warn_variants:
        res = '<span class="badge b-bad">not compatible / failed</span>' if v["incompat"] else '<span class="badge b-warn">partly accepted</span>'
        det = "".join('<div><b>%s:</b> %s</div>' % (esc(NOTE_TITLES.get(k, k)), esc(m)) for k, m in v["notes"])
        if not det:
            det = "No repetition finished successfully."
        lk = []
        for fn, lab in (("build_c.log", "build log C"), ("build_u.log", "build log U"), ("strip.log", "strip log")):
            if os.path.exists(os.path.join(lic_dir, "builds", v["vid"], fn)):
                lk.append('<a href="builds/%s/%s">%s</a>' % (esc(v["vid"]), fn, lab))
        h.append('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            v["idx"], flag_label(v), res, det, " &middot; ".join(lk)))
    h.append("</tbody></table></div></section>")

# ---- charts ------------------------------------------------------------------------
means = [V[i]["pps"]["mean"] for i in order if V[i]["pps"]]
if means:
    mx = max(means) or 1.0
    h.append('<section><h2>Average pps by variant</h2><div class="bars">')
    for i in order:
        v = V[i]
        if not v["pps"]:
            continue
        h.append('<div class="row"><div class="lab" title="%s">%s</div><div class="track"><div class="fill %s" style="width:%.1f%%"></div></div>'
                 '<div>%s &plusmn; %s</div></div>' % (
                     esc(v["flag"]), "baseline" if i == 0 else esc(v["flag"]), "base" if i == 0 else "",
                     v["pps"]["mean"] / mx * 100.0, f1(v["pps"]["mean"]), f1(v["pps"]["sd"])))
    h.append("</div></section>")

dvars = [V[i] for i in order if i != 0 and V[i].get("d_pps_pct") is not None]
if dvars:
    mxd = max(abs(v["d_pps_pct"]) for v in dvars) or 1.0
    h.append('<section><h2>pps change against the baseline (%)</h2><div class="bars">')
    for v in dvars:
        w = abs(v["d_pps_pct"]) / mxd * 50.0
        side = "p" if v["d_pps_pct"] >= 0 else "m"
        h.append('<div class="row"><div class="lab" title="%s">%s</div><div class="dt"><div class="dfill %s" style="width:%.1f%%"></div></div>'
                 '<div class="%s">%s</div></div>' % (esc(v["flag"]), esc(v["flag"]), side, w,
                                                    cls_for(v["pps_verdict"]), sgn(v["d_pps_pct"], 1, "%")))
    h.append("</div></section>")

pm = [V[i] for i in order if V[i]["pass"]]
if pm:
    h.append('<section><h2>PASS % by variant</h2><div class="bars">')
    for v in pm:
        h.append('<div class="row"><div class="lab" title="%s">%s</div><div class="track"><div class="fill pass" style="width:%.1f%%"></div></div>'
                 '<div>%s%%</div></div>' % (esc(v["flag"]), "baseline" if v["idx"] == 0 else esc(v["flag"]),
                                             max(0.0, min(100.0, v["pass"]["mean"])), f1(v["pass"]["mean"], 2)))
    h.append("</div></section>")

# ---- every repetition --------------------------------------------------------------
h.append("<section><h2>All repetitions</h2>")
for i in order:
    v = V[i]
    h.append('<h3>%s %s</h3>' % (flag_label(v), '<span class="sub">build %ss &middot; %s</span>' % (
        esc(v["build_s"]), esc(v["binsizes"].replace(";", " &middot; ")) if v["binsizes"] != "NA" else "")))
    h.append('<div class="tw"><table><thead><tr><th>Rep</th><th>Status</th><th class="n">PASS %</th>'
             '<th class="n">Batches</th><th class="n">Verifier rc&ne;0</th>'
             '<th class="n">Establishment pps</th><th class="n">Modification pps</th>'
             '<th class="n">Deletion pps</th><th class="n">Average pps</th>'
             '<th class="n">PFCP pkts est / mod / del</th><th class="n">Window s</th>'
             '<th class="n">Run time (s)</th><th>Links</th></tr></thead><tbody>')
    for r in v["rows"]:
        rel = r["run_rel"]
        links = []
        if os.path.exists(os.path.join(lic_dir, rel, "index.html")):
            links.append('<a href="%s/index.html">run report</a>' % esc(rel))
        if os.path.isdir(os.path.join(lic_dir, rel)):
            links.append('<a href="%s/">run folder</a>' % esc(rel))
        if os.path.exists(os.path.join(lic_dir, rel, "pps_detail.tsv")):
            links.append('<a href="%s/pps_detail.tsv">pps detail</a>' % esc(rel))
        bl = os.path.join("builds", r["vid"])
        if os.path.exists(os.path.join(lic_dir, bl, "build_c.log")):
            links.append('<a href="%s/build_c.log">build log</a>' % esc(bl))
        h.append('<tr><td>%s</td><td>%s</td><td class="n">%s</td><td class="n">%s</td><td class="n">%s</td>'
                 '<td class="n">%s</td><td class="n">%s</td><td class="n">%s</td><td class="n"><b>%s</b></td>'
                 '<td class="n">%s / %s / %s</td><td class="n">%s</td><td class="n">%s</td><td>%s</td></tr>' % (
                     esc(r["rep"]), badge(r["status"]), esc(r["pass_pct"]), esc(r["batches"]), esc(r["rc_nonzero"]),
                     esc(r["est_pps"]), esc(r["mod_pps"]), esc(r["del_pps"]), esc(r["avg_pps"]),
                     esc(r["est_pkts"]), esc(r["mod_pkts"]), esc(r["del_pkts"]), esc(r["window_s"]), esc(r["dur"]),
                     " &middot; ".join(links)))
    h.append("</tbody>")

    # mean over the finished repetitions: the "av" value of the variant
    def _m(st, d=2):
        return "&mdash;" if not st else f1(st["mean"], d)
    h.append('<tfoot><tr class="base"><td colspan="2"><b>Average of %d OK repetition(s) (av%d)</b></td>'
             '<td class="n">%s</td><td colspan="2"></td><td class="n">%s</td><td class="n">%s</td>'
             '<td class="n">%s</td><td class="n"><b>%s</b></td><td colspan="4"></td></tr></tfoot>' % (
                 len(v["ok"]), i + 1, _m(v["pass"]), _m(v["est"]), _m(v["mod"]), _m(v["del"]), _m(v["pps"])))
    h.append("</table></div>")
    for r in v["rows"]:
        tsv = os.path.join(lic_dir, r["run_rel"], "work", "index_batches.tsv")
        if not os.path.exists(tsv):
            continue
        brs = []
        for ln in open(tsv, encoding="utf-8", errors="replace"):
            c = ln.rstrip("\n").split("\t")
            if len(c) >= 7 and c[0]:
                brs.append(c)
        if not brs:
            continue
        h.append('<details><summary>Rep %s - %d batch result(s)</summary><div class="tw"><table><thead><tr>'
                 '<th>Batch</th><th>Type</th><th class="n">Requests</th><th class="n">PASS %%</th>'
                 '<th class="n">FAIL %%</th><th class="n">Verifier rc</th><th>Report</th></tr></thead><tbody>'
                 % (esc(r["rep"]), len(brs)))
        for c in brs:
            href = "%s/%s" % (r["run_rel"], c[6])
            link = '<a href="%s">open</a>' % esc(href) if os.path.exists(os.path.join(lic_dir, href)) else "&mdash;"
            h.append('<tr><td>%s</td><td>%s</td><td class="n">%s</td><td class="n">%s</td><td class="n">%s</td>'
                     '<td class="n">%s</td><td>%s</td></tr>' % (esc(c[0]), esc(c[1]), esc(c[2]), esc(c[3]),
                                                               esc(c[4]), esc(c[5]), link))
        h.append("</tbody></table></div></details>")
h.append("</section>")

# ---- method ------------------------------------------------------------------------
h.append('<section><h2>How the numbers are produced</h2><ul class="note" style="line-height:1.8">'
         "<li>Every variant is a fresh build: CMakeLists.txt gets the flag in the three places "
         "(hormozc-mock-v3, vasel_runner, hormozu-mock-v2), the project is rebuilt, and the same scenario is "
         "repeated %s time(s). The baseline is built from the unmodified CMakeLists.txt.</li>"
         "<li><code>is_strip_true</code> is not a compile flag: that variant is built normally (no flag) and, after the build, "
         "<code>strip --strip-all --remove-section=.comment --remove-section=.note.ABI-tag --remove-section=.note.gnu.build-id</code> "
         "is run on vasel_runner, hormozu-mock-v2 and hormozc-mock-v3 (binaries are deleted and relinked first, so strip never runs on "
         "a binary built with another flag). Flags/commands that fail are listed in the incompatibility section.</li>"
         "<li>Flags such as <code>-static</code>, <code>-Wl,...</code>, <code>-flto</code> are also passed with "
         "target_link_options so they really reach the linker (%s).</li>"
         "<li><b>PASS %%</b> of a run is the arithmetic mean of the verifier PASS percentages of all its batch reports "
         "(the same rule as the dashboard of a normal run).</li>"
         "<li><b>pps</b> comes from the pcap files of the run (decoded with tshark, built-in parser as fallback). "
         "Only PFCP messages of type 50..55 are counted (establishment = 50/51, modification = 52/53, "
         "deletion = 54/55) <b>and</b> only those exchanged in the first %s s after the first such message of a "
         "capture (the first retry comes after ~10 s, so retries are never counted). "
         "<b>Establishment / Modification / Deletion pps</b> = packets of that type &divide; (time of its last "
         "packet &minus; time of its first packet); the batches of one repetition are pooled "
         "(sum of packets &divide; sum of durations). <b>Average pps</b> of a repetition = mean of the "
         "establishment, modification and deletion pps that exist (a type not used by the scenario is left out). "
         "<b>av</b> of a variant = mean of the Average pps of its repetitions.</li>"
         "<li>Raw data: <a href=\"lic_results.tsv\">lic_results.tsv</a> &middot; "
         "<a href=\"pps_summary.txt\">pps_summary.txt</a> (every pps value as plain text) &middot; flag list: "
         "<a href=\"flags.txt\">flags.txt</a> &middot; original build file: "
         "<a href=\"CMakeLists.txt.orig\">CMakeLists.txt.orig</a></li></ul></section>"
         % (esc(meta.get("REPEATS", "?")), "enabled" if meta.get("LINK_FLAGS") == "1" else "disabled",
            esc(meta.get("PPS_WINDOW", "8"))))
h.append("</div></body></html>")

def tx(x):
    return "NA" if x is None else "%.2f" % x


lines = ["PPS summary - only PFCP message types 50..55 inside the first %s s of each capture" % meta.get("PPS_WINDOW", "8"),
         "establishment = 50+51, modification = 52+53, deletion = 54+55; average = mean of the three", ""]
for i in order:
    v = V[i]
    title = "base" if i == 0 else "flag %d (%s)" % (i, v["flag"])
    names = []
    for k, r in enumerate(v["rows"], 1):
        ordinal = {1: "first", 2: "second", 3: "third"}.get(k, "#%d" % k)
        lines.append("%s time of test %s (status %s):" % (ordinal, title, r["status"]))
        lines.append("  establishment pps%d: %s" % (k, tx(num(r["est_pps"]))))
        lines.append("  modification  pps%d: %s" % (k, tx(num(r["mod_pps"]))))
        lines.append("  deletion      pps%d: %s" % (k, tx(num(r["del_pps"]))))
        lines.append("  average       pps%d: %s" % (k, tx(num(r["avg_pps"]))))
        if r["status"] == "OK" and num(r["avg_pps"]) is not None:
            names.append(("a%d%d" % (i + 1, k), num(r["avg_pps"])))
    if names:
        expr = " + ".join(n for n, _ in names)
        val = sum(x for _, x in names) / len(names)
        lines.append("average for test %s: av%d = (%s) / %d = %s" % (title, i + 1, expr, len(names), tx(val)))
    else:
        lines.append("average for test %s: av%d = NA (no repetition produced a pps value)" % (title, i + 1))
    lines.append("")
with open(os.path.join(lic_dir, "pps_summary.txt"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines))

out = os.path.join(lic_dir, "index.html")
tmp = out + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    f.write("".join(h))
os.replace(tmp, out)
PY
}

lic_preflight() {
    require_cmd cmake
    require_cmd python3
    require_cmd stat
    [[ -f "$LIC_CMAKE_FILE" ]] || die "CMakeLists.txt not found in the project root: $LIC_CMAKE_FILE"
    if grep -q "$LIC_MARK" "$LIC_CMAKE_FILE"; then
        die "$LIC_CMAKE_FILE still contains a patch from an interrupted licensing run. Restore it first (git checkout CMakeLists.txt, or copy build/test_runs/<lic run>/CMakeLists.txt.orig over it)."
    fi
    [[ -f "$BUILD_DIR/CMakeCache.txt" ]] || die "No CMake cache in $BUILD_DIR. Configure and build the project once the usual way, then start licensing mode."

    local tmp
    tmp="$(mktemp)"
    if ! lic_patch_cmake "$LIC_CMAKE_FILE" "$tmp" -O3; then
        rm -f "$tmp"
        die "CMakeLists.txt does not have the expected structure for the three flag locations."
    fi
    rm -f "$tmp"

    if [[ "$RUN_MODE" == "two" ]]; then
        require_cmd ssh
        require_cmd scp
        if ! remote_cmd "command -v cmake >/dev/null 2>&1 && test -f '$REMOTE_PROJECT_ROOT/CMakeLists.txt' && test -f '$REMOTE_PROJECT_ROOT/build/CMakeCache.txt'"; then
            die "Machine U needs cmake, $REMOTE_PROJECT_ROOT/CMakeLists.txt and an already configured $REMOTE_PROJECT_ROOT/build."
        fi
        if remote_cmd "grep -q '$LIC_MARK' '$REMOTE_PROJECT_ROOT/CMakeLists.txt'"; then
            die "CMakeLists.txt on machine U still contains a patch from an interrupted licensing run. Restore it first."
        fi
    fi
}

lic_print_summary() {
    print_summary
    local n="${#LIC_FLAGS[@]}" i=0 f
    echo "Licensing mode"
    echo "----------------------------------------"
    echo "Config file       : $LIC_CONFIG_PATH"
    echo "Flags             : $n (plus 1 baseline without flag)"
    for f in "${LIC_FLAGS[@]}"; do
        i=$((i + 1))
        printf '    %2d) %s\n' "$i" "$f"
    done
    echo "Repetitions       : $LIC_REPEATS per variant"
    if (( LIC_FIXED_REQUESTS )); then
        echo "Requests          : FIXED (generated once in baseline rep 1, replayed in every later run)"
    else
        echo "Requests          : NEW in every run"
    fi
    echo "Builds            : $((n + 1))  (each on C$([[ "$RUN_MODE" == "two" ]] && printf ' and on U'))"
    echo "Test runs         : $(( (n + 1) * LIC_REPEATS ))"
    echo "Link flags        : $([[ "$LIC_ALSO_LINK" == "1" ]] && printf 'also added with target_link_options' || printf 'compile options only')"
    echo "CMakeLists.txt    : $LIC_CMAKE_FILE (backed up, restored at the end)"
    echo "========================================"
    echo
}

run_licensing_test() {
    LIC_ID="lic_$(date +%Y%m%d_%H%M%S)"
    LIC_DIR="$TEST_RUNS_DIR/$LIC_ID"
    LIC_RUN_STATE=""
    LIC_FIXED_REQUESTS=0
    LIC_FIXED_DIR=""

    # ---- questions (same dialogs as the standard mode, plus the repetition count) ----
    init_run_state "${LIC_ID}_prep" "$LIC_DIR/_prep"
    make_run_dirs
    setup_remote_root
    prompt_config
    if (( NAV_BACK )); then NAV_BACK=0; rm -rf -- "$LIC_DIR"; return 0; fi
    setup_remote_root
    lic_prompt_repeats
    if (( NAV_BACK )); then NAV_BACK=0; rm -rf -- "$LIC_DIR"; return 0; fi
    lic_prompt_fixed_requests
    if (( NAV_BACK )); then NAV_BACK=0; rm -rf -- "$LIC_DIR"; return 0; fi

    lic_preflight
    lic_print_summary
    if ! confirm; then
        log "Test cancelled."
        rm -rf -- "$LIC_DIR"
        return 0
    fi

    # ---- set-up ----------------------------------------------------------------------
    mkdir -p "$LIC_DIR/builds" "$LIC_DIR/runs"
    if (( LIC_FIXED_REQUESTS )); then
        LIC_FIXED_DIR="$LIC_DIR/fixed_requests"
        mkdir -p "$LIC_FIXED_DIR"
    fi
    LIC_RESULTS="$LIC_DIR/lic_results.tsv"
    : > "$LIC_RESULTS"
    LIC_STARTED="$(date '+%F %T')"
    cp -f -- "$LIC_CONFIG_PATH" "$LIC_DIR/config_file.txt"
    printf '%s\n' "${LIC_FLAGS[@]}" > "$LIC_DIR/flags.txt"
    if [[ "$SCENARIO_ID" == "6" ]]; then
        cp -f -- "$WORK_DIR/manual_scenario.txt" "$LIC_DIR/manual_scenario.txt"
    fi
    cp -f -- "$LIC_CMAKE_FILE" "$LIC_DIR/CMakeLists.txt.orig"
    LIC_CMAKE_BACKUP="$LIC_DIR/CMakeLists.txt.orig"
    if [[ "$RUN_MODE" == "two" ]]; then
        LIC_REMOTE_CMAKE_BACKUP="$REMOTE_PROJECT_ROOT/CMakeLists.txt.lic_orig"
        remote_cmd "cp -f '$REMOTE_PROJECT_ROOT/CMakeLists.txt' '$LIC_REMOTE_CMAKE_BACKUP'" \
            || { LIC_REMOTE_CMAKE_BACKUP=""; die "Could not back up CMakeLists.txt on machine U."; }
    fi
    LIC_VARIANT_FLAGS=("" "${LIC_FLAGS[@]}")
    lic_write_meta running

    # ---- sweep: baseline first, then every flag --------------------------------------
    local total="${#LIC_VARIANT_FLAGS[@]}" i r build_ok
    for (( i = 0; i < total; i++ )); do
        build_ok=1
        lic_prepare_variant_build "$i" || build_ok=0
        for (( r = 1; r <= LIC_REPEATS; r++ )); do
            if (( build_ok )); then
                lic_run_repetition "$i" "$r"
            else
                lic_record_result "$i" "$r" "${LIC_LAST_FAIL_KIND:-BUILD_FAILED}" "NA" "0" "runs/$(printf '%s_rep%02d' "$(lic_vid "$i")" "$r")" "$LIC_NA_METRICS"
            fi
            lic_write_report || warn "Could not update the licensing report."
            sleep "$LIC_COOLDOWN"
        done
    done

    # ---- put everything back as it was ----------------------------------------------
    lic_restore_cmake
    log "Rebuilding the original (no-flag) configuration so build/ matches CMakeLists.txt again..."
    # A stripped binary is "up to date" for make, so force a relink after the strip variant.
    if lic_flag_known "$LIC_STRIP_TOKEN"; then lic_remove_binaries; fi
    if ! lic_build_local "$LIC_DIR/builds/final_restore_c.log"; then
        warn "Final rebuild on C failed. See $LIC_DIR/builds/final_restore_c.log"
    fi
    if [[ "$RUN_MODE" == "two" ]]; then
        if ! lic_build_remote "$LIC_DIR/builds/final_restore_u.log"; then
            warn "Final rebuild on U failed. See $LIC_DIR/builds/final_restore_u.log"
        fi
    fi
    lic_write_meta finished
    lic_write_report || warn "Could not write the final licensing report."

    echo
    echo "========================================"
    echo "LICENSING TEST COMPLETED"
    echo "========================================"
    echo "Run directory : $LIC_DIR"
    echo "Final report  : $LIC_DIR/index.html"
    echo
}

# ======================================================================================
# Menus
# ======================================================================================

dispatch_run() {
    if (( LIC_ACTIVE )); then
        run_licensing_test
    else
        run_test
    fi
}

# Menu for "Running on two machines".
two_machine_menu() {
    local choice
    RUN_MODE="two"
    load_connection_defaults
    while true; do
        echo
        echo "========================================"
        echo "PFCP / VASEL Test Orchestrator - Two machines"
        if (( EXT_ACTIVE )); then echo "(Licensed External: client_loader mode)"; elif (( LIC_ACTIVE )); then echo "(compiler/linker flags sweep)"; fi
        echo "========================================"
        echo "  1) Run test"
        echo "  2) Settings"
        echo "  b) Back"
        echo "  0) Exit"
        echo "----------------------------------------"
        echo "U IP    : ${DEFAULT_U_IP:-<not set>}"
        echo "SSH user: ${DEFAULT_REMOTE_USER:-<not set>}"
        echo "Project : ${DEFAULT_REMOTE_PROJECT_ROOT:-<auto>}"
        echo "========================================"
        read -rp "Select [1-2, b, 0]: " choice
        case "$choice" in
            1) dispatch_run ;;
            2) settings_menu ;;
            b|B) return 0 ;;
            0) exit_program ;;
            *) warn "Invalid selection." ;;
        esac
    done
}

# One machine or two machines (used by both the standard and the licensing mode).
machine_mode_menu() {
    local choice
    while true; do
        echo
        echo "========================================"
        echo "PFCP / VASEL Test Orchestrator"
        if (( EXT_ACTIVE )); then
            echo "Licensed External (manual License Server + client_loader)"
        elif (( LIC_ACTIVE )); then
            echo "Licensing mode - ${#LIC_FLAGS[@]} flag(s) from $LIC_CONFIG_PATH"
        else
            echo "Standard mode"
        fi
        echo "========================================"
        echo
        echo "  1) Running on two machines"
        echo "  2) Running on a single machine"
        echo "  b) Back"
        echo "  0) Exit"
        echo "========================================"
        read -rp "Select [1-2, b, 0]: " choice
        case "$choice" in
            1) two_machine_menu ;;
            2) RUN_MODE="single"; dispatch_run; RUN_MODE="two" ;;
            b|B) return 0 ;;
            0) exit_program ;;
            *) warn "Invalid selection." ;;
        esac
    done
}

# Read the exact Verification PPS card from verifier-generated reports.
# If an operation has multiple batches, its run-level value is the mean of those cards.
performance_extract_pps() {
    local run_dir="$1" report_suffix="$2"
    python3 - "$run_dir" "$report_suffix" <<'PYEXTRACT'
import math, sys
from pathlib import Path
from html.parser import HTMLParser

class Parser(HTMLParser):
    def __init__(self):
        super().__init__(); self.label=False; self.label_text=[]
        self.wait=False; self.value=False; self.value_text=[]; self.values=[]
    def handle_starttag(self, tag, attrs):
        if tag.lower() != 'div': return
        classes=dict(attrs).get('class','').split()
        if 'label' in classes:
            self.label=True; self.label_text=[]
        elif 'value' in classes and self.wait:
            self.value=True; self.value_text=[]
    def handle_data(self, data):
        if self.label: self.label_text.append(data)
        if self.value: self.value_text.append(data)
    def handle_endtag(self, tag):
        if tag.lower() != 'div': return
        if self.label:
            if ''.join(self.label_text).strip() == 'Verification PPS': self.wait=True
            self.label=False
        elif self.value:
            raw=''.join(self.value_text).strip().replace(',','')
            try:
                x=float(raw)
                if math.isfinite(x) and x >= 0: self.values.append(x)
            except ValueError: pass
            self.value=False; self.wait=False

root=Path(sys.argv[1]); operation=sys.argv[2]
# The first EST batch uses the full establishment report suffix. Later EST
# batches use the est_snpsh suffix because they verify against the subsequent
# shared-memory snapshot. Both belong to the Establishment operation.
suffixes = {
    'establishment': ('establishment', 'est_snpsh'),
    'modification': ('modification',),
    'deletion': ('deletion',),
}.get(operation, (operation,))
files=[]
for suffix in suffixes:
    files.extend(root.rglob(f'*_pdr-verify-report_{suffix}.html'))
files=sorted(set(files))
values=[]
for f in files:
    parser=Parser()
    try:
        parser.feed(f.read_text(encoding='utf-8', errors='replace'))
        values.extend(parser.values)
    except OSError: pass
if values: print(f'{sum(values)/len(values):.6f}\t{len(values)}\t{len(files)}')
else: print(f'NA\t0\t{len(files)}')
PYEXTRACT
}

performance_generate_html_report() {
    python3 - "$PERF_ROOT" "$PERF_ROOT/results.tsv" "$PERF_ROOT/runs.tsv" "$SCENARIO" "$PERF_ROUNDS" "$EST_TOTAL" "$MOD_TOTAL" "$DEL_TOTAL" <<'PYREPORT'
import csv, html, sys
from pathlib import Path
root=Path(sys.argv[1]); results=Path(sys.argv[2]); runsfile=Path(sys.argv[3])
scenario=sys.argv[4]; rounds=int(sys.argv[5]); counts=sys.argv[6:9]
scenario = {"1":"NORMAL (EST → MOD → DEL)", "2":"EST_DEL_MOD (EST → DEL → MOD)", "3":"RANDOM_BATCH", "4":"MANUAL"}.get(scenario, scenario)
rows=list(csv.DictReader(results.open(encoding='utf-8'), delimiter='\t'))
runs=list(csv.DictReader(runsfile.open(encoding='utf-8'), delimiter='\t'))
ops=[('establishment','Establishment'),('modification','Modification'),('deletion','Deletion')]
def num(v):
    try: return float(v) if v not in ('','NA','None') else None
    except (TypeError,ValueError): return None
def fmt(v): return 'N/A' if v is None else f'{v:,.3f}'
def change(l,n): return None if l is None or n is None or n==0 else (l-n)/n*100
css='''body{font-family:Arial,sans-serif;margin:32px;color:#202124}h1{margin-bottom:6px}.muted{color:#5f6368;font-size:13px}.meta{padding:14px;background:#f6f8fa;border-radius:8px;margin:18px 0}table{border-collapse:collapse;width:100%;margin:12px 0 30px}th,td{border:1px solid #dfe3e8;padding:10px;text-align:right}th:first-child,td:first-child{text-align:left}th{background:#f1f3f4}.avg{font-weight:bold;background:#f8f9fa}.good{color:#137333}.bad{color:#b3261e}.na{color:#6b7280}section{margin-top:30px}.runs a{color:#1967d2;text-decoration:none}'''
out=['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">','<title>Licensing Performance Comparison</title><style>'+css+'</style></head><body>','<h1>Licensing Performance Comparison</h1>',f'<div class="muted">Verifier-generated HTML reports · {rounds} paired rounds</div>','<div class="meta">',f'<div><b>Scenario:</b> {html.escape(scenario)}</div>',f'<div><b>Requested operations:</b> Establishment {counts[0]}, Modification {counts[1]}, Deletion {counts[2]}</div>','<div><b>Metric:</b> exact <i>Verification PPS</i> card from verifier-generated reports.</div>','<div><b>Multiple batches:</b> run-level operation PPS is the arithmetic mean of valid report-card values.</div>','<div><b>Change:</b> (Licensed − Normal) / Normal × 100. Negative means lower PPS in licensed mode.</div>','</div>']
for op,title in ops:
    data=sorted((r for r in rows if r['operation']==op),key=lambda r:int(r['round']))
    pairs=[]; out.append(f'<section><h2>{title}</h2><table><thead><tr><th>Round</th><th>Licensed PPS</th><th>Normal PPS</th><th>Change (%)</th><th>Valid reports (L / N)</th></tr></thead><tbody>')
    for r in data:
        l,n=num(r['licensed_pps']),num(r['normal_pps']); d=change(l,n)
        if l is not None and n is not None: pairs.append((l,n))
        dtext='N/A' if d is None else f'{d:+.2f}%'; cls='na' if d is None else ('bad' if d<0 else 'good')
        out.append(f"<tr><td>{r['round']}</td><td>{fmt(l)}</td><td>{fmt(n)}</td><td class='{cls}'>{dtext}</td><td>{r['licensed_valid']} / {r['normal_valid']}</td></tr>")
    if pairs:
        al=sum(x[0] for x in pairs)/len(pairs); an=sum(x[1] for x in pairs)/len(pairs); d=change(al,an)
        dt='N/A' if d is None else f'{d:+.2f}%'; cls='na' if d is None else ('bad' if d<0 else 'good')
        out.append(f"<tr class='avg'><td>Average ({len(pairs)} paired rounds)</td><td>{fmt(al)}</td><td>{fmt(an)}</td><td class='{cls}'>{dt}</td><td>—</td></tr>")
    else: out.append("<tr class='avg'><td>Average</td><td colspan='4'>No paired valid PPS values</td></tr>")
    out.append('</tbody></table></section>')
out.append('<section class="runs"><h2>Run directories</h2><ul>')
for r in runs:
    for mode,key in [('Normal','normal_dir'),('Licensed','licensed_dir')]:
        rel=Path(r[key]).relative_to(root); href=html.escape((rel/'index.html').as_posix(),quote=True)
        out.append(f"<li>Round {r['round']} · {mode}: <a href='{href}'>{html.escape(str(rel))}</a></li>")
out.append('</ul></section><p class="muted">N/A means no matching report or no valid Verification PPS value. Missing values are never treated as zero.</p></body></html>')
(root/'index.html').write_text('\n'.join(out),encoding='utf-8')
PYREPORT
}

performance_execute_mode() {
    local mode="$1" round_no="$2" run_dir run_id round_tag
    printf -v round_tag '%03d' "$round_no"
    run_id="performance_${PERF_SESSION_ID}_round_${round_tag}_${mode}"
    run_dir="$PERF_ROOT/round_${round_tag}_${mode}"
    if [[ "$mode" == "licensed" ]]; then EXT_ACTIVE=1; else EXT_ACTIVE=0; fi
    LIC_ACTIVE=0
    init_run_state "$run_id" "$run_dir"
    make_run_dirs
    setup_remote_root
    if [[ -z "$PERF_PLAN_SOURCE" && "$SCENARIO_ID" == "6" ]]; then
        [[ -s "$PERF_MANUAL_SOURCE" ]] || die "Saved manual performance scenario is missing: $PERF_MANUAL_SOURCE"
        cp "$PERF_MANUAL_SOURCE" "$WORK_DIR/manual_scenario.txt"
    fi
    execute_prepared_run
    PERF_LAST_RUN_DIR="$RUN_DIR"
    if [[ -z "$PERF_PLAN_SOURCE" ]]; then
        [[ -s "$RUN_DIR/execution_plan.txt" ]] || die "First performance run did not produce execution_plan.txt."
        PERF_PLAN_SOURCE="$RUN_DIR/execution_plan.txt"
    fi
}

performance_mode_menu() {
    local choice
    while true; do
        echo
        echo "========================================"
        echo "PFCP / VASEL Performance Test"
        echo "========================================"
        echo "  1) Running on two machines"
        echo "  2) Running on a single machine"
        echo "  b) Back"
        echo "  0) Exit"
        echo "========================================"
        read -rp "Select [1-2, b, 0]: " choice
        case "$choice" in
            1) RUN_MODE="two"; return 0 ;;
            2) RUN_MODE="single"; return 0 ;;
            b|B) return 1 ;;
            0) exit_program ;;
            *) warn "Invalid selection." ;;
        esac
    done
}

performance_entry() {
    local input rounds round_no round_tag normal_dir licensed_dir
    local normal_pps licensed_pps normal_valid normal_files licensed_valid licensed_files
    local op
    PERFORMANCE_MODE=1; EXT_ACTIVE=0; LIC_ACTIVE=0; NAV_BACK=0
    if ! performance_mode_menu; then
        PERFORMANCE_MODE=0
        return 0
    fi

    PERF_CONFIG_DIR="${TMPDIR:-/tmp}/pfcp-performance-config-$$"
    init_run_state "performance-config-$$" "$PERF_CONFIG_DIR"
    make_run_dirs
    setup_remote_root
    prompt_config
    if (( NAV_BACK )); then
        NAV_BACK=0; PERFORMANCE_MODE=0
        rm -rf "$PERF_CONFIG_DIR"
        return 0
    fi
    setup_remote_root

    if [[ "$RUN_MODE" == "single" ]]; then
        LICENSE_SERVER_IP="127.0.0.1"
        read -rp "Local Licensing directory [$CLIENT_DIR]: " input
        [[ -n "$input" ]] && CLIENT_DIR="$input"
        REMOTE_CLIENT_DIR="$CLIENT_DIR"
        echo "Single-machine performance mode will use the manually started License Server at 127.0.0.1:$LICENSE_SERVER_PORT."
    else
        REMOTE_CLIENT_DIR="${PFCP_REMOTE_CLIENT_DIR:-/home/$REMOTE_USER/licensing/licensing_git/licensing}"
        read -rp "Local Licensing directory [$CLIENT_DIR]: " input
        [[ -n "$input" ]] && CLIENT_DIR="$input"
        read -rp "Remote Licensing directory [$REMOTE_CLIENT_DIR]: " input
        [[ -n "$input" ]] && REMOTE_CLIENT_DIR="$input"
    fi

    while true; do
        read -rp "Number of paired rounds (N): " input
        if validate_positive_int "$input"; then rounds=$((10#$input)); break; fi
        warn "Enter a positive integer for the number of rounds."
    done
    PERF_ROUNDS="$rounds"
    PERF_MANUAL_SOURCE=""
    if [[ "$SCENARIO_ID" == "6" ]]; then
        PERF_MANUAL_SOURCE="$WORK_DIR/manual_scenario.txt"
    fi

    print_summary
    echo "Performance comparison: $PERF_ROUNDS rounds; one Normal and one Licensed External test per round."
    echo "Execution order alternates by round to reduce order-related bias."
    echo "Execution topology: $([[ "$RUN_MODE" == "single" ]] && echo 'single machine' || echo 'two machines')."
    echo "License Server must already be running at $LICENSE_SERVER_IP:$LICENSE_SERVER_PORT."
    if ! confirm; then
        log "Performance test cancelled."
        PERFORMANCE_MODE=0
        rm -rf "$PERF_CONFIG_DIR"
        return 0
    fi

    mkdir -p "$TEST_RUNS_DIR"
    PERF_SESSION_ID="$(date +%Y%m%d_%H%M%S)_$$"
    PERF_ROOT="$TEST_RUNS_DIR/performance_$PERF_SESSION_ID"
    mkdir -p "$PERF_ROOT"
    PERF_PLAN_SOURCE=""
    printf 'round\toperation\tnormal_pps\tnormal_valid\tnormal_reports\tlicensed_pps\tlicensed_valid\tlicensed_reports\n' > "$PERF_ROOT/results.tsv"
    printf 'round\tnormal_dir\tlicensed_dir\n' > "$PERF_ROOT/runs.tsv"

    for ((round_no=1; round_no<=PERF_ROUNDS; round_no++)); do
        printf -v round_tag '%03d' "$round_no"
        log "========== Performance round $round_tag / $PERF_ROUNDS =========="
        normal_dir=""; licensed_dir=""
        if (( round_no % 2 == 1 )); then
            performance_execute_mode normal "$round_no"; normal_dir="$PERF_LAST_RUN_DIR"
            performance_execute_mode licensed "$round_no"; licensed_dir="$PERF_LAST_RUN_DIR"
        else
            performance_execute_mode licensed "$round_no"; licensed_dir="$PERF_LAST_RUN_DIR"
            performance_execute_mode normal "$round_no"; normal_dir="$PERF_LAST_RUN_DIR"
        fi
        printf '%s\t%s\t%s\n' "$round_no" "$normal_dir" "$licensed_dir" >> "$PERF_ROOT/runs.tsv"

        for op in establishment modification deletion; do
            IFS=$'\t' read -r normal_pps normal_valid normal_files < <(performance_extract_pps "$normal_dir" "$op")
            IFS=$'\t' read -r licensed_pps licensed_valid licensed_files < <(performance_extract_pps "$licensed_dir" "$op")
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round_no" "$op" "$normal_pps" "$normal_valid" "$normal_files" "$licensed_pps" "$licensed_valid" "$licensed_files" >> "$PERF_ROOT/results.tsv"
        done
    done

    EXT_ACTIVE=0
    performance_generate_html_report
    rm -rf "$PERF_CONFIG_DIR"
    PERFORMANCE_MODE=0
    echo; echo "========================================"; echo "PERFORMANCE COMPARISON COMPLETED"; echo "========================================"
    echo "Rounds       : $PERF_ROUNDS"
    echo "Mode         : $([[ "$RUN_MODE" == "single" ]] && echo 'Single machine' || echo 'Two machines')"
    echo "Report       : $PERF_ROOT/index.html"
    echo "Raw results  : $PERF_ROOT/results.tsv"
    echo "Run folders  : $PERF_ROOT/round_NNN_{normal,licensed}/"; echo
}


# ======================================================================================
# Option 5: repeat the standard (normal) test N times and report PPS per round + average
#
# Every round is exactly the standard-mode test (option 3: EXT_ACTIVE=0, LIC_ACTIVE=0), on
# one machine or on two machines. The first round builds the execution plan; every other
# round reuses that very plan, so all rounds send identical traffic and the PPS values are
# comparable. PPS is read with performance_extract_pps (verifier "Verification PPS" card).
# TIMED scenario is not offered here (it produces no per-operation PPS reports).
# ======================================================================================

normal_repeat_generate_html_report() {
    local report_title="${NREP_REPORT_TITLE:-Normal Test}"
    python3 - "$NREP_ROOT" "$NREP_ROOT/results.tsv" "$NREP_ROOT/runs.tsv" "$SCENARIO" "$NREP_ROUNDS" "$EST_TOTAL" "$MOD_TOTAL" "$DEL_TOTAL" "$RUN_MODE" "$report_title" <<'PYNREP'
import csv, html, sys
from pathlib import Path
root=Path(sys.argv[1]); results=Path(sys.argv[2]); runsfile=Path(sys.argv[3])
scenario=sys.argv[4]; rounds=int(sys.argv[5]); counts=sys.argv[6:9]; run_mode=sys.argv[9]; report_title=sys.argv[10]
scenario={"1":"NORMAL (EST → MOD → DEL)","2":"EST_DEL_MOD (EST → DEL → MOD)","3":"RANDOM_BATCH","4":"MANUAL"}.get(scenario,scenario)
topology='Single machine' if run_mode=='single' else 'Two machines'
rows=list(csv.DictReader(results.open(encoding='utf-8'),delimiter='\t'))
runs=list(csv.DictReader(runsfile.open(encoding='utf-8'),delimiter='\t'))
ops=[('establishment','Establishment'),('modification','Modification'),('deletion','Deletion')]
def num(v):
    try: return float(v) if v not in ('','NA','None') else None
    except (TypeError,ValueError): return None
def fmt(v): return 'N/A' if v is None else f'{v:,.3f}'
css='''body{font-family:Arial,sans-serif;margin:32px;color:#202124}h1{margin-bottom:6px}.muted{color:#5f6368;font-size:13px}.meta{padding:14px;background:#f6f8fa;border-radius:8px;margin:18px 0}table{border-collapse:collapse;width:100%;margin:12px 0 30px}th,td{border:1px solid #dfe3e8;padding:10px;text-align:right}th:first-child,td:first-child{text-align:left}th{background:#f1f3f4}.avg{font-weight:bold;background:#f8f9fa}.na{color:#6b7280}section{margin-top:30px}.runs a{color:#1967d2;text-decoration:none}'''
out=['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">','<title>'+html.escape(report_title)+' - Repeated Runs</title><style>'+css+'</style></head><body>','<h1>'+html.escape(report_title)+' &mdash; Repeated Runs</h1>',f'<div class="muted">Verifier-generated HTML reports · {rounds} rounds</div>','<div class="meta">',f'<div><b>Topology:</b> {html.escape(topology)}</div>',f'<div><b>Scenario:</b> {html.escape(scenario)}</div>',f'<div><b>Requested operations:</b> Establishment {counts[0]}, Modification {counts[1]}, Deletion {counts[2]}</div>','<div><b>Metric:</b> exact <i>Verification PPS</i> card from verifier-generated reports.</div>','<div><b>Multiple batches:</b> run-level operation PPS is the arithmetic mean of valid report-card values.</div>','<div><b>Average:</b> arithmetic mean over the rounds that have a valid PPS value.</div>','</div>']
for op,title in ops:
    data=sorted((r for r in rows if r['operation']==op),key=lambda r:int(r['round']))
    vals=[]
    out.append(f'<section><h2>{title}</h2><table><thead><tr><th>Round</th><th>PPS</th><th>Valid reports</th></tr></thead><tbody>')
    for r in data:
        v=num(r['pps'])
        if v is not None: vals.append(v)
        cls='' if v is not None else " class='na'"
        out.append(f"<tr><td>{r['round']}</td><td{cls}>{fmt(v)}</td><td>{r['valid']} / {r['reports']}</td></tr>")
    if vals:
        out.append(f"<tr class='avg'><td>Average ({len(vals)} of {len(data)} rounds)</td><td>{fmt(sum(vals)/len(vals))}</td><td>&mdash;</td></tr>")
    else:
        out.append("<tr class='avg'><td>Average</td><td colspan='2'>No valid PPS values</td></tr>")
    out.append('</tbody></table></section>')
out.append('<section class="runs"><h2>Run directories</h2><ul>')
for r in runs:
    rel=Path(r['run_dir']).relative_to(root); href=html.escape((rel/'index.html').as_posix(),quote=True)
    out.append(f"<li>Round {r['round']}: <a href='{href}'>{html.escape(str(rel))}</a></li>")
out.append('</ul></section><p class="muted">N/A means no matching report or no valid Verification PPS value. Missing values are never treated as zero.</p></body></html>')
(root/'index.html').write_text('\n'.join(out),encoding='utf-8')
PYNREP
}

normal_repeat_execute_round() {
    local round_no="$1" run_dir run_id round_tag run_prefix="normalrepeat"
    (( SO_ACTIVE )) && run_prefix="sorepeat"
    printf -v round_tag '%03d' "$round_no"
    run_id="${run_prefix}_${NREP_SESSION_ID}_round_${round_tag}"
    run_dir="$NREP_ROOT/round_${round_tag}"
    EXT_ACTIVE=0
    LIC_ACTIVE=0
    init_run_state "$run_id" "$run_dir"
    make_run_dirs
    setup_remote_root
    if [[ -z "$PERF_PLAN_SOURCE" && "$SCENARIO_ID" == "6" ]]; then
        [[ -s "$PERF_MANUAL_SOURCE" ]] || die "Saved manual scenario is missing: $PERF_MANUAL_SOURCE"
        cp "$PERF_MANUAL_SOURCE" "$WORK_DIR/manual_scenario.txt"
    fi
    execute_prepared_run
    PERF_LAST_RUN_DIR="$RUN_DIR"
    if [[ -z "$PERF_PLAN_SOURCE" ]]; then
        [[ -s "$RUN_DIR/execution_plan.txt" ]] || die "First round did not produce execution_plan.txt."
        PERF_PLAN_SOURCE="$RUN_DIR/execution_plan.txt"
    fi
}

normal_repeat_entry() {
    local input rounds round_no round_tag run_dir pps valid files op
    PERFORMANCE_MODE=1; EXT_ACTIVE=0; LIC_ACTIVE=0; NAV_BACK=0
    if ! performance_mode_menu; then
        PERFORMANCE_MODE=0
        return 0
    fi

    PERF_CONFIG_DIR="${TMPDIR:-/tmp}/pfcp-normal-repeat-config-$$"
    init_run_state "normal-repeat-config-$$" "$PERF_CONFIG_DIR"
    make_run_dirs
    setup_remote_root
    prompt_config
    if (( NAV_BACK )); then
        NAV_BACK=0; PERFORMANCE_MODE=0
        rm -rf "$PERF_CONFIG_DIR"
        return 0
    fi
    setup_remote_root

    while true; do
        read -rp "Number of rounds (N): " input
        if validate_positive_int "$input"; then rounds=$((10#$input)); break; fi
        warn "Enter a positive integer for the number of rounds."
    done
    NREP_ROUNDS="$rounds"
    PERF_MANUAL_SOURCE=""
    if [[ "$SCENARIO_ID" == "6" ]]; then
        PERF_MANUAL_SOURCE="$WORK_DIR/manual_scenario.txt"
    fi

    print_summary
    echo "Repeated normal test: $NREP_ROUNDS rounds of the standard (non-licensed) test."
    echo "All rounds reuse the execution plan generated by round 1."
    echo "Execution topology: $([[ "$RUN_MODE" == "single" ]] && echo 'single machine' || echo 'two machines')."
    if ! confirm; then
        log "Repeated normal test cancelled."
        PERFORMANCE_MODE=0
        rm -rf "$PERF_CONFIG_DIR"
        return 0
    fi

    mkdir -p "$TEST_RUNS_DIR"
    NREP_SESSION_ID="$(date +%Y%m%d_%H%M%S)_$$"
    NREP_ROOT="$TEST_RUNS_DIR/normal_repeat_$NREP_SESSION_ID"
    mkdir -p "$NREP_ROOT"
    PERF_PLAN_SOURCE=""
    printf 'round\toperation\tpps\tvalid\treports\n' > "$NREP_ROOT/results.tsv"
    printf 'round\trun_dir\n' > "$NREP_ROOT/runs.tsv"

    for ((round_no=1; round_no<=NREP_ROUNDS; round_no++)); do
        printf -v round_tag '%03d' "$round_no"
        log "========== Normal round $round_tag / $NREP_ROUNDS =========="
        normal_repeat_execute_round "$round_no"
        run_dir="$PERF_LAST_RUN_DIR"
        printf '%s\t%s\n' "$round_no" "$run_dir" >> "$NREP_ROOT/runs.tsv"
        for op in establishment modification deletion; do
            IFS=$'\t' read -r pps valid files < <(performance_extract_pps "$run_dir" "$op")
            printf '%s\t%s\t%s\t%s\t%s\n' "$round_no" "$op" "$pps" "$valid" "$files" >> "$NREP_ROOT/results.tsv"
        done
        # Refresh the report after every round so a Ctrl-C still leaves a usable report.
        normal_repeat_generate_html_report || warn "Could not update the report."
    done

    PERF_PLAN_SOURCE=""
    normal_repeat_generate_html_report
    rm -rf "$PERF_CONFIG_DIR"
    PERFORMANCE_MODE=0
    echo; echo "========================================"; echo "REPEATED NORMAL TEST COMPLETED"; echo "========================================"
    echo "Rounds       : $NREP_ROUNDS"
    echo "Mode         : $([[ "$RUN_MODE" == "single" ]] && echo 'Single machine' || echo 'Two machines')"
    echo "Report       : $NREP_ROOT/index.html"
    echo "Raw results  : $NREP_ROOT/results.tsv"
    echo "Run folders  : $NREP_ROOT/round_NNN/"; echo
}


# ======================================================================================
# Option 7: repeat the complete Option 6 SO-mode test N times and report PPS per round.
# The same scenario and execution plan are reused in every round, just like Option 5.
# ======================================================================================

so_repeat_entry() {
    local input rounds round_no round_tag run_dir pps valid files op
    PERFORMANCE_MODE=1; EXT_ACTIVE=0; LIC_ACTIVE=0; SO_ACTIVE=1; NAV_BACK=0
    if ! performance_mode_menu; then
        PERFORMANCE_MODE=0
        SO_ACTIVE=0
        return 0
    fi

    PERF_CONFIG_DIR="${TMPDIR:-/tmp}/pfcp-so-repeat-config-$$"
    init_run_state "so-repeat-config-$$" "$PERF_CONFIG_DIR"
    make_run_dirs
    setup_remote_root
    prompt_config
    if (( NAV_BACK )); then
        NAV_BACK=0; PERFORMANCE_MODE=0; SO_ACTIVE=0
        rm -rf "$PERF_CONFIG_DIR"
        return 0
    fi
    setup_remote_root

    while true; do
        read -rp "Number of rounds (N): " input
        if validate_positive_int "$input"; then rounds=$((10#$input)); break; fi
        warn "Enter a positive integer for the number of rounds."
    done
    NREP_ROUNDS="$rounds"
    PERF_MANUAL_SOURCE=""
    if [[ "$SCENARIO_ID" == "6" ]]; then
        PERF_MANUAL_SOURCE="$WORK_DIR/manual_scenario.txt"
    fi

    print_summary
    echo "Repeated SO test: $NREP_ROUNDS rounds of the complete Option 6 workflow."
    echo "Each round starts libvaselso.so through vasel_loader (C/U), runs hormozu-mock-v2 and executes the selected scenario."
    echo "All rounds reuse the execution plan generated by round 1."
    echo "Execution topology: $([[ "$RUN_MODE" == "single" ]] && echo 'single machine' || echo 'two machines')."
    if ! confirm; then
        log "Repeated SO test cancelled."
        PERFORMANCE_MODE=0; SO_ACTIVE=0
        rm -rf "$PERF_CONFIG_DIR"
        return 0
    fi

    mkdir -p "$TEST_RUNS_DIR"
    NREP_SESSION_ID="$(date +%Y%m%d_%H%M%S)_$$"
    NREP_ROOT="$TEST_RUNS_DIR/so_repeat_$NREP_SESSION_ID"
    NREP_REPORT_TITLE="SO Mode Test"
    mkdir -p "$NREP_ROOT"
    PERF_PLAN_SOURCE=""
    printf 'round\toperation\tpps\tvalid\treports\n' > "$NREP_ROOT/results.tsv"
    printf 'round\trun_dir\n' > "$NREP_ROOT/runs.tsv"

    for ((round_no=1; round_no<=NREP_ROUNDS; round_no++)); do
        printf -v round_tag '%03d' "$round_no"
        log "========== SO round $round_tag / $NREP_ROUNDS =========="
        # normal_repeat_execute_round preserves SO_ACTIVE and runs the same prepared
        # execution path as Option 6, while isolating every round in its own directory.
        normal_repeat_execute_round "$round_no"
        run_dir="$PERF_LAST_RUN_DIR"
        printf '%s\t%s\n' "$round_no" "$run_dir" >> "$NREP_ROOT/runs.tsv"
        for op in establishment modification deletion; do
            IFS=$'\t' read -r pps valid files < <(performance_extract_pps "$run_dir" "$op")
            printf '%s\t%s\t%s\t%s\t%s\n' "$round_no" "$op" "$pps" "$valid" "$files" >> "$NREP_ROOT/results.tsv"
        done
        # Keep a usable partial report if the user interrupts the repetition loop.
        normal_repeat_generate_html_report || warn "Could not update the SO report."
    done

    PERF_PLAN_SOURCE=""
    normal_repeat_generate_html_report
    NREP_REPORT_TITLE=""
    rm -rf "$PERF_CONFIG_DIR"
    PERFORMANCE_MODE=0; SO_ACTIVE=0
    echo; echo "========================================"; echo "REPEATED SO TEST COMPLETED"; echo "========================================"
    echo "Rounds       : $NREP_ROUNDS"
    echo "Mode         : $([[ "$RUN_MODE" == "single" ]] && echo 'Single machine' || echo 'Two machines')"
    echo "Report       : $NREP_ROOT/index.html"
    echo "Raw results  : $NREP_ROOT/results.tsv"
    echo "Run folders  : $NREP_ROOT/round_NNN/"; echo
}


licensed_external_entry() {
    EXT_ACTIVE=1
    LIC_ACTIVE=0
    RUN_MODE="two"
    machine_mode_menu
    EXT_ACTIVE=0
}

licensing_entry() {
    LIC_ACTIVE=1
    while true; do
        if ! lic_prompt_config_path; then
            LIC_ACTIVE=0
            return 0
        fi
        machine_mode_menu
    done
}


so_mode_entry() {
    EXT_ACTIVE=0
    LIC_ACTIVE=0
    SO_ACTIVE=1
    resolve_vasel_so_paths
    echo
    echo "SO mode: runs libvaselso.so through vasel_loader (no License Server)."
    echo "  Local .so     : $VASEL_SO_PATH"
    echo "  Local loader  : $VASEL_SO_LOADER"
    echo "  Override with PFCP_VASEL_SO_PATH / PFCP_VASEL_LOADER"
    echo "  Remote .so    : set PFCP_REMOTE_VASEL_SO_PATH if needed"
    machine_mode_menu
    SO_ACTIVE=0
}

main() {
    local choice
    load_connection_defaults
    while true; do
        echo
        echo "========================================"
        echo "PFCP / VASEL Test Orchestrator"
        echo "========================================"
        echo
        echo "1) Testing with a configuration file (compiler/linker flags sweep)"
        echo "2) Licensed External (manual License Server + client_loader on C/U)"
        echo "3) Test without a config file (standard mode)"
        echo "4) Performance Test (Licensed vs Normal)"
        echo "5) Repeat Normal Test N times (PPS table + average)"
        echo "6) SO mode (libvaselso.so via vasel_loader, no License Server)"
        echo "7) Repeat SO Mode Test N times (PPS table + average)"
        echo "0) Exit"
        echo "========================================"
        read -rp "Select [0-7]: " choice
        case "$choice" in
            1) EXT_ACTIVE=0; SO_ACTIVE=0; licensing_entry ;;
            2) SO_ACTIVE=0; licensed_external_entry ;;
            3) EXT_ACTIVE=0; SO_ACTIVE=0; LIC_ACTIVE=0; machine_mode_menu ;;
            4) SO_ACTIVE=0; performance_entry ;;
            5) SO_ACTIVE=0; normal_repeat_entry ;;
            6) so_mode_entry ;;
            7) so_repeat_entry ;;
            0) exit_program ;;
            *) warn "Invalid selection." ;;
        esac
    done
}

main "$@"
