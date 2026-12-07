#!/bin/bash
# shellcheck disable=SC2155,SC2034,SC2086
# ============================================================================
# TEST RUNNER — Pyramid Strategy
# ============================================================================
# Auto-discovers and runs all test files, organized by testing pyramid level:
#
#   static/       → Level 0: lint, syntax, CRLF, shellcheck
#   unit/         → Level 1: isolated function tests
#   integration/  → Level 3: multi-module interaction tests
#   e2e/          → Level 5: entry-point and full-flow tests
#   security/     → Level 7: password policy, sanitization, hardening
#   powershell/   → PowerShell module tests (Pester)
#   windows/      → Windows wrapper tests (Pester)
#
# Supports multiple test formats:
#   test_*.sh     → Bash tests (run with bash)
#   test_*.py     → Python tests (run with pytest)
#   *.Tests.ps1   → PowerShell tests (run with pwsh -c Invoke-Pester)
#
# Usage:
#   ./run_tests.sh                 # Run all levels in order
#   ./run_tests.sh static/         # Run only static tests
#   ./run_tests.sh unit/           # Run only unit tests
#   ./run_tests.sh -l              # List available tests
#   ./run_tests.sh -h              # Show help
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Pyramid levels in execution order (fastest first)
LEVELS=(static unit integration e2e security powershell windows)

total_passed=0
total_failed=0
total_notrun=0
total_suites=0
declare -A level_results

# --- Python runner resolution (false-green fix) ---
# A suite that never executes is NOT a pass. The runner is resolved
# once, preferring repo-local venvs over whatever happens to be on
# PATH — CI uses .venv, local dev uses .venv-test; both are ignored
# when they lack pytest.
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTEST_CMD=""
RUNNER_MISSING_RC=42

_venv_python() {
    local cand
    for cand in "$REPO_ROOT/.venv-test/bin/python" "$REPO_ROOT/.venv/bin/python"; do
        if [ -x "$cand" ] && "$cand" -m pytest --version &>/dev/null; then
            echo "$cand"
            return 0
        fi
    done
    return 1
}

resolve_pytest_cmd() {
    if [ -n "$PYTEST_CMD" ]; then
        return 0
    fi
    if [ -n "$VRS_TEST_PYTHON" ] && "$VRS_TEST_PYTHON" -m pytest --version &>/dev/null; then
        PYTEST_CMD="$VRS_TEST_PYTHON -m pytest"
        return 0
    fi
    local vp
    if vp=$(_venv_python); then
        PYTEST_CMD="$vp -m pytest"
        return 0
    fi
    if command -v pytest &>/dev/null; then
        PYTEST_CMD="pytest"
        return 0
    fi
    if command -v python3 &>/dev/null && python3 -m pytest --version &>/dev/null; then
        PYTEST_CMD="python3 -m pytest"
        return 0
    fi
    return 1
}

show_help() {
    echo -e "${BLUE}========================================${NC}"
    echo -e "${BLUE}  Test Runner (Pyramid Strategy)${NC}"
    echo -e "${BLUE}========================================${NC}"
    echo ""
    echo "Usage: $0 [options] [level_prefix]"
    echo ""
    echo "Options:"
    echo "  -h, --help           Show this help message"
    echo "  -l, --list           List available tests"
    echo "  level_prefix         Run tests for a specific level:"
    echo "                       static, unit, integration, e2e, security,"
    echo "                       powershell, windows"
    echo ""
    echo "Pyramid levels (run in order):"
    echo "  static/      Level 0: lint, syntax, CRLF, shellcheck"
    echo "  unit/        Level 1: isolated function tests"
    echo "  integration/  Level 3: multi-module interaction"
    echo "  e2e/         Level 5: entry-point and full-flow"
    echo "  security/    Level 7: password policy, sanitization"
    echo "  powershell/  PowerShell module tests (Pester)"
    echo "  windows/     Windows wrapper tests (Pester)"
    echo ""
    echo "Supported test formats:"
    echo "  test_*.sh    Bash tests"
    echo "  test_*.py    Python tests (pytest)"
    echo "  *.Tests.ps1  PowerShell tests (Pester)"
    echo ""
    echo "Examples:"
    echo "  $0                        # Run all levels"
    echo "  $0 static/                # Run only static tests"
    echo "  $0 unit/core/              # Run only core unit tests"
    echo "  $0 -l                     # List all tests"
    echo ""
}

list_tests() {
    echo -e "${BLUE}========================================${NC}"
    echo -e "${BLUE}  Available Tests (by level)${NC}"
    echo -e "${BLUE}========================================${NC}"
    echo ""
    local count=0
    for level in "${LEVELS[@]}"; do
        local level_dir="$SCRIPT_DIR/$level"
        if [[ -d "$level_dir" ]]; then
            echo -e "${BLUE}[$level]${NC}"
            # Bash tests
            while IFS= read -r test_file; do
                local rel="${test_file#"$SCRIPT_DIR"/}"
                echo -e "  ${GREEN}$rel${NC}"
                count=$((count + 1))
            done < <(find "$level_dir" -name "test_*.sh" -type f 2>/dev/null | sort)
            # Python tests
            while IFS= read -r test_file; do
                local rel="${test_file#"$SCRIPT_DIR"/}"
                echo -e "  ${GREEN}$rel${NC}"
                count=$((count + 1))
            done < <(find "$level_dir" -name "test_*.py" -type f 2>/dev/null | sort)
            # PowerShell tests
            while IFS= read -r test_file; do
                local rel="${test_file#"$SCRIPT_DIR"/}"
                echo -e "  ${GREEN}$rel${NC}"
                count=$((count + 1))
            done < <(find "$level_dir" -name "*.Tests.ps1" -type f 2>/dev/null | sort)
            echo ""
        fi
    done
    echo "Total: $count test files"
    echo ""
}

# Discover test files for a given level (or all if empty)
discover_tests() {
    local filter="$1"
    for level in "${LEVELS[@]}"; do
        local level_dir="$SCRIPT_DIR/$level"
        if [[ ! -d "$level_dir" ]]; then
            continue
        fi
        # tests/windows/ llama a `powershell` (Windows PowerShell del
        # wrapper .ps1) — en Linux/macOS el nivel no puede pasar, y el
        # job "Pester Tests (Windows)" ya los cubre en su runner nativo.
        if [[ "$level" == "windows" ]]; then
            case "$(uname -s)" in
                MINGW*|MSYS*|CYGWIN*|Windows_NT) ;;
                *) continue ;;
            esac
        fi
        # If filter starts with a level name, only run that level
        if [[ -n "$filter" ]] && [[ "$filter" != "$level"* ]]; then
            continue
        fi
        # Bash tests (test_*.sh)
        while IFS= read -r f; do
            local rel="${f#"$SCRIPT_DIR"/}"
            if [[ -z "$filter" ]] || [[ "$rel" == "$filter"* ]]; then
                echo "$f"
            fi
        done < <(find "$level_dir" -name "test_*.sh" -type f 2>/dev/null | sort)
        # Python tests (test_*.py)
        while IFS= read -r f; do
            local rel="${f#"$SCRIPT_DIR"/}"
            if [[ -z "$filter" ]] || [[ "$rel" == "$filter"* ]]; then
                echo "$f"
            fi
        done < <(find "$level_dir" -name "test_*.py" -type f 2>/dev/null | sort)
        # PowerShell tests (*.Tests.ps1)
        while IFS= read -r f; do
            local rel="${f#"$SCRIPT_DIR"/}"
            if [[ -z "$filter" ]] || [[ "$rel" == "$filter"* ]]; then
                echo "$f"
            fi
        done < <(find "$level_dir" -name "*.Tests.ps1" -type f 2>/dev/null | sort)
    done
}

# Run a single test file based on its extension
run_test_file() {
    local test_path="$1"
    local ext="${test_path##*.}"

    if [[ "$ext" == "sh" ]]; then
        bash "$test_path"
    elif [[ "$ext" == "py" ]]; then
        # Try pytest, then python3 -m pytest, then Windows Python (python.exe
        # or py.exe) for WSL environments where Linux Python may not have
        # pytest installed. When using Windows Python from WSL, convert paths
        # to Windows format via wslpath.
        # pytest exit 5 = "no tests ran" — p.ej. un módulo que se salta
        # entero por diseño (SOAK_SECONDS opt-in). Eso no es un fallo.
        if resolve_pytest_cmd; then
            $PYTEST_CMD "$test_path" -q; local rc=$?
            if [ $rc -eq 5 ]; then
                echo -e "${YELLOW}[SKIP] nada que ejecutar en $test_path (todo skipped)${NC}"
                return 0
            fi
            return $rc
        elif command -v python.exe &>/dev/null; then
            local win_path="$test_path"
            local win_pythonpath="src"
            if command -v wslpath &>/dev/null; then
                win_path=$(wslpath -w "$test_path")
                win_pythonpath=$(wslpath -w "$PWD/src")
            fi
            PYTHONPATH="$win_pythonpath" python.exe -m pytest "$win_path" -q
        elif command -v py.exe &>/dev/null; then
            local win_path="$test_path"
            local win_pythonpath="src"
            if command -v wslpath &>/dev/null; then
                win_path=$(wslpath -w "$test_path")
                win_pythonpath=$(wslpath -w "$PWD/src")
            fi
            PYTHONPATH="$win_pythonpath" py.exe -3 -m pytest "$win_path" -q
        else
            echo -e "${RED}[NOTRUN] no pytest runner found, $test_path did NOT execute${NC}"
            return $RUNNER_MISSING_RC
        fi
    elif [[ "$ext" == "ps1" ]]; then
        # Git Bash emite rutas POSIX (/c/...) que PowerShell interpreta
        # mal (C:\c\...) — convertir a Windows cuando cygpath existe.
        local ps1_path="$test_path"
        if command -v cygpath &>/dev/null; then
            ps1_path=$(cygpath -w "$test_path")
        elif command -v wslpath &>/dev/null; then
            ps1_path=$(wslpath -w "$test_path")
        fi
        if command -v pwsh &>/dev/null; then
            pwsh -NoProfile -Command "Invoke-Pester '$ps1_path' -Output Detailed"
        elif command -v powershell &>/dev/null; then
            powershell -NoProfile -Command "Invoke-Pester '$ps1_path' -Output Detailed"
        else
            echo -e "${YELLOW}[SKIP] PowerShell not available, skipping $test_path${NC}"
            return 0
        fi
    else
        echo -e "${YELLOW}[SKIP] Unknown test type: $test_path${NC}"
        return 0
    fi
}

# Parse arguments
if [ $# -eq 0 ]; then
    filter=""
elif [ "$1" == "-h" ] || [ "$1" == "--help" ]; then
    show_help
    exit 0
elif [ "$1" == "-l" ] || [ "$1" == "--list" ]; then
    list_tests
    exit 0
else
    filter="$1"
fi

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  Running Test Suite (Pyramid)${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# Check if running as root (needed for some tests)
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}Note: Some tests may require sudo privileges${NC}"
    echo ""
fi

# Collect test files
test_files=()
while IFS= read -r f; do
    test_files+=("$f")
done < <(discover_tests "$filter")

if [ ${#test_files[@]} -eq 0 ]; then
    echo -e "${RED}No test files found matching '$filter'${NC}"
    exit 1
fi

# Run each test file
for test_path in "${test_files[@]}"; do
    rel="${test_path#"$SCRIPT_DIR"/}"
    echo -e "${BLUE}Running: $rel${NC}"
    echo ""

    run_test_file "$test_path"; rc=$?
    if [ $rc -eq 0 ]; then
        echo -e "${GREEN}PASS: $rel${NC}"
        total_passed=$((total_passed + 1))
    elif [ $rc -eq $RUNNER_MISSING_RC ]; then
        echo -e "${RED}NOTRUN: $rel (pytest runner missing — suite did not execute)${NC}"
        total_notrun=$((total_notrun + 1))
    else
        echo -e "${RED}FAIL: $rel${NC}"
        total_failed=$((total_failed + 1))
    fi

    total_suites=$((total_suites + 1))
    echo ""
    echo "---"
    echo ""
done

# Summary
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  Summary${NC}"
echo -e "${BLUE}========================================${NC}"
echo -e "Total suites: $total_suites | ${GREEN}Passed: $total_passed${NC} | ${RED}Failed: $total_failed${NC} | ${RED}Not run: $total_notrun${NC}"
echo ""

if [ "$total_notrun" -gt 0 ]; then
    echo -e "${RED}WARNING: $total_notrun Python suite(s) did NOT execute — no pytest runner found.${NC}"
    echo -e "${RED}A suite that never runs is not a pass. Install the dev environment:${NC}"
    echo -e "  python3 -m venv .venv-test && .venv-test/bin/pip install -e ".[dev]""
    echo -e "or set VRS_TEST_PYTHON, or bypass explicitly with VRS_ALLOW_MISSING_PYTEST=1."
    echo ""
fi

if [ $total_failed -eq 0 ] && { [ "$total_notrun" -eq 0 ] || [ -n "$VRS_ALLOW_MISSING_PYTEST" ]; }; then
    echo -e "${GREEN}All test suites passed!${NC}"
    exit 0
else
    echo -e "${RED}Some test suites failed or did not run.${NC}"
    exit 1
fi
