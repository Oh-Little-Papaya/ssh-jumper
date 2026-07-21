#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BUILD_TYPE="${BUILD_TYPE:-Release}"
INSTALL_PREFIX="${INSTALL_PREFIX:-/usr/local}"
BUILD_DIR="${BUILD_DIR:-${PROJECT_ROOT}/build}"
PARALLEL_JOBS="${PARALLEL_JOBS:-$(nproc)}"
ENABLE_FOLLY="${ENABLE_FOLLY:-OFF}"

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --prefix PATH          Install prefix (default: /usr/local)
  --build-type TYPE      CMake build type (default: Release)
  --build-dir PATH       CMake build directory (default: ${PROJECT_ROOT}/build)
  --enable-folly         Enable Folly support (default: OFF)
  -j, --parallel N       Number of parallel build jobs (default: "$(nproc)")
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            INSTALL_PREFIX="$2"
            shift 2
            ;;
        --build-type)
            BUILD_TYPE="$2"
            shift 2
            ;;
        --build-dir)
            BUILD_DIR="$2"
            shift 2
            ;;
        --enable-folly)
            ENABLE_FOLLY=ON
            shift
            ;;
        -j|--parallel)
            PARALLEL_JOBS="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            usage
            exit 1
            ;;
    esac
done

if [[ "${EUID}" -eq 0 ]]; then
    SUDO=""
else
    SUDO="sudo"
fi

detect_pkg_manager() {
    if command -v apt-get >/dev/null 2>&1; then
        echo "apt-get"
        return 0
    fi
    if command -v dnf >/dev/null 2>&1; then
        echo "dnf"
        return 0
    fi
    if command -v yum >/dev/null 2>&1; then
        echo "yum"
        return 0
    fi
    return 1
}

install_project_dependencies() {
    local pkg_manager="$1"
    case "${pkg_manager}" in
        apt-get)
            $SUDO apt-get update
            $SUDO apt-get install -y libssh-dev
            ;;
        dnf)
            $SUDO dnf install -y libssh-devel
            ;;
        yum)
            $SUDO yum install -y libssh-devel
            ;;
        *)
            echo "[ERROR] Unsupported package manager: ${pkg_manager}" >&2
            return 1
            ;;
    esac
}

PKG_MANAGER="$(detect_pkg_manager || true)"
if [[ -z "${PKG_MANAGER}" ]]; then
    echo "[ERROR] No supported package manager found (apt-get/dnf/yum)" >&2
    exit 1
fi

echo "[INFO] One-click install started"
echo "[INFO] PROJECT_ROOT=${PROJECT_ROOT}"
echo "[INFO] BUILD_TYPE=${BUILD_TYPE}"
echo "[INFO] INSTALL_PREFIX=${INSTALL_PREFIX}"
echo "[INFO] BUILD_DIR=${BUILD_DIR}"
echo "[INFO] ENABLE_FOLLY=${ENABLE_FOLLY}"

if [[ "${ENABLE_FOLLY}" == "ON" || "${ENABLE_FOLLY}" == "AUTO" ]]; then
    echo "[INFO] Installing Folly and its dependencies..."
    FOLLY_PREFIX="${INSTALL_PREFIX}" ENABLE_FOLLY="${ENABLE_FOLLY}" "${SCRIPT_DIR}/install_folly.sh"
else
    echo "[INFO] Folly disabled; skipping Folly installation"
fi

echo "[INFO] Installing project dependencies..."
install_project_dependencies "${PKG_MANAGER}"

if [[ -f /usr/lib/x86_64-linux-gnu/libgflags.so ]] && [[ ! -e /usr/lib/x86_64-linux-gnu/libgflags_shared.so ]]; then
    echo "[INFO] Creating libgflags_shared.so compatibility symlink..."
    $SUDO ln -sf /usr/lib/x86_64-linux-gnu/libgflags.so /usr/lib/x86_64-linux-gnu/libgflags_shared.so
fi

CMAKE_GENERATOR_FLAGS=()
if command -v ninja >/dev/null 2>&1; then
    CMAKE_GENERATOR_FLAGS=(-G Ninja)
fi

echo "[INFO] Configuring project..."
cmake -S "${PROJECT_ROOT}" -B "${BUILD_DIR}" \
  "${CMAKE_GENERATOR_FLAGS[@]}" \
  -DCMAKE_BUILD_TYPE="${BUILD_TYPE}" \
  -DCMAKE_INSTALL_PREFIX="${INSTALL_PREFIX}" \
  -DCMAKE_PREFIX_PATH="${INSTALL_PREFIX}" \
  -DENABLE_FOLLY="${ENABLE_FOLLY}"

echo "[INFO] Building project..."
cmake --build "${BUILD_DIR}" -j"${PARALLEL_JOBS}"

echo "[INFO] Installing binaries..."
if [[ "${INSTALL_PREFIX}" == "/usr" || "${INSTALL_PREFIX}" == "/usr/local" ]]; then
    $SUDO cmake --install "${BUILD_DIR}"
    $SUDO ldconfig
else
    cmake --install "${BUILD_DIR}"
    echo "[INFO] Skipping ldconfig for non-system prefix ${INSTALL_PREFIX}"
fi

echo "[INFO] Running smoke test..."
LD_LIBRARY_PATH="${INSTALL_PREFIX}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
    "${INSTALL_PREFIX}/bin/ssh_jump_server" --version

echo "[OK] Installation completed"
echo "[OK] Binaries:"
echo "  - ${INSTALL_PREFIX}/bin/ssh_jump_server"
echo "  - ${INSTALL_PREFIX}/bin/ssh_jump_agent"
echo "  - ${INSTALL_PREFIX}/bin/ssh_jump_user_tool"
echo "  - ${INSTALL_PREFIX}/bin/ssh_jump_node_tool"
echo "  - ${INSTALL_PREFIX}/bin/ssh_jump_cluster_admin_tool"
