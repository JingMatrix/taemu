#!/bin/bash
# Install the emulator's Python environment on this host, without Docker.
#
# What the Dockerfile builds, made local: Qiling at the pinned commit with
# qiling.diff applied, the requirements, and the one-line pwntools fix, in
# emulator/.venv. The scripts find that environment through env.sh. Replays and
# plain runs need nothing more.
#
# --with-afl adds what fuzzing needs, laid out in .afl/ the way the Dockerfile
# lays it out in /opt/afl: AFL++ at the image's tag with its unicorn_mode, the
# unicornafl Python package overlaid with ../unicornafl.py, and drcov-merge.
# --with-ae adds the artifact evaluation's plotting stack (ae/Dockerfile).
#
# Usage: ./setup.sh [--force] [--with-afl] [--with-ae]
#   --force removes qiling/, .venv/ and .afl/ first.

set -euo pipefail

QILING_REPO=https://github.com/qilingframework/qiling.git
QILING_COMMIT=56dd77b6608698bfe54f4bde01981a40609c9532
# The interpreter the container runs (Ubuntu jammy). The pinned Qiling and the
# pinned pwntools are not tested on newer ones.
PYTHON_VERSION=3.10

cd "$(dirname "$0")"

AFL_TAG=v4.32c                 # the aflplusplus/aflplusplus image the Dockerfile copies
DRCOV_MERGE_REPO=https://github.com/vanhauser-thc/drcov-merge.git

force=0 with_afl=0 with_ae=0
for arg in "$@"; do
    case "$arg" in
        --force) force=1 ;;
        --with-afl) with_afl=1 ;;
        --with-ae) with_ae=1 ;;
        *) echo "unknown option $arg" >&2; exit 2 ;;
    esac
done

if [ "$force" = 1 ]; then
    rm -rf qiling .venv .afl
fi

# A PYTHONPATH naming another interpreter's site-packages would leak into the
# environment being built, as it would into every later run (see env.sh).
unset PYTHONPATH PYTHONHOME

if [ ! -d qiling ]; then
    echo "[*] Cloning Qiling at $QILING_COMMIT"
    git clone -q -b dev "$QILING_REPO" qiling
    git -C qiling checkout -q "$QILING_COMMIT"
    git -C qiling apply ../qiling.diff
    git -C qiling submodule update --init --recursive -q
else
    echo "[*] qiling/ exists, keeping it (--force to start over)"
fi

if [ ! -x .venv/bin/python3 ]; then
    echo "[*] Creating .venv with Python $PYTHON_VERSION"
    if command -v uv >/dev/null 2>&1; then
        uv venv -q -p "$PYTHON_VERSION" .venv
    elif command -v "python$PYTHON_VERSION" >/dev/null 2>&1; then
        "python$PYTHON_VERSION" -m venv .venv
    else
        echo "Need uv, or python$PYTHON_VERSION on PATH, to create the environment." >&2
        exit 1
    fi
fi

pip_install() {
    if command -v uv >/dev/null 2>&1; then
        uv pip install -q -p .venv/bin/python3 "$@"
    else
        .venv/bin/python3 -m pip install -q "$@"
    fi
}

echo "[*] Installing Qiling and the requirements"
# unicorn 2.1 still loads its library through pkg_resources, which setuptools
# dropped in release 81 and which a fresh venv may not carry at all.
pip_install "setuptools<81"
pip_install ./qiling
pip_install -r requirements.txt

echo "[*] Applying the pwntools ELF fix the Dockerfile applies"
pwn_elf=$(.venv/bin/python3 -W ignore -c 'import pwnlib.elf.elf; print(pwnlib.elf.elf.__file__)')
sed -i 's/super(ELF,self).__init__(self.mmap)/super(ELF,self).__init__(self.file)/' "$pwn_elf"

.venv/bin/python3 -W ignore -c 'import qiling, pwn, unicorn; print("[+] Qiling ready, unicorn", unicorn.__version__)'

if [ "$with_ae" = 1 ]; then
    echo "[*] Installing the artifact evaluation's plotting stack"
    pip_install "matplotlib==3.10.8" numpy networkx tqdm aiofiles cachetools \
        loguru tenacity pandas
fi

if [ "$with_afl" = 1 ]; then
    mkdir -p .afl/src .afl/bin
    if [ ! -x .afl/src/AFLplusplus/afl-fuzz ]; then
        echo "[*] Building AFL++ $AFL_TAG"
        rm -rf .afl/src/AFLplusplus
        git clone -q --depth 1 -b "$AFL_TAG" https://github.com/AFLplusplus/AFLplusplus.git \
            .afl/src/AFLplusplus
        # Unicorn mode needs only the fuzzer and its tools; the LLVM compiler
        # wrapper is not built, so a host LLVM newer than this tag supports is
        # not an obstacle.
        make -C .afl/src/AFLplusplus -j"$(nproc)" afl-fuzz afl-showmap afl-tmin \
            afl-gotcpu afl-analyze NO_NYX=1 >/dev/null
    fi
    if [ ! -f .afl/unicornafl/lib/libunicornafl.so ]; then
        echo "[*] Building unicorn_mode"
        # build_unicorn_support.sh installs its own unicorn into the active
        # environment; give it a throwaway one, because the emulator keeps the
        # unicorn Qiling was installed with, as the image does.
        scratch=$(mktemp -d)
        trap 'rm -rf "$scratch"' EXIT
        if command -v uv >/dev/null 2>&1; then
            uv venv -q -p "$PYTHON_VERSION" "$scratch/venv"
            uv pip install -q -p "$scratch/venv/bin/python3" "setuptools<81" wheel pip
        else
            "python$PYTHON_VERSION" -m venv "$scratch/venv"
            "$scratch/venv/bin/python3" -m pip install -q "setuptools<81" wheel
        fi
        # CMake 4 refuses projects declaring compatibility below 3.5, which
        # the unicorn this tag pins still does.
        (cd .afl/src/AFLplusplus/unicorn_mode &&
            CMAKE_POLICY_VERSION_MINIMUM=3.5 VIRTUAL_ENV="$scratch/venv" \
            PATH="$scratch/venv/bin:$PATH" CORES="$(nproc)" \
            ./build_unicorn_support.sh >"$scratch/build.log" 2>&1) || {
                tail -20 "$scratch/build.log" >&2
                exit 1
            }
        rm -rf .afl/unicornafl
        cp -r .afl/src/AFLplusplus/unicorn_mode/unicornafl/bindings/python/unicornafl \
            .afl/unicornafl
        cp ../unicornafl.py .afl/unicornafl/unicornafl.py
    fi
    for tool in afl-fuzz afl-showmap afl-tmin afl-cmin afl-whatsup afl-plot \
                afl-gotcpu afl-analyze; do
        [ -e ".afl/src/AFLplusplus/$tool" ] && ln -sf "../src/AFLplusplus/$tool" ".afl/bin/$tool"
    done
    if [ ! -x .afl/bin/drcov-merge ]; then
        echo "[*] Building drcov-merge"
        rm -rf .afl/src/drcov-merge
        git clone -q --depth 1 "$DRCOV_MERGE_REPO" .afl/src/drcov-merge
        make -s -C .afl/src/drcov-merge
        cp .afl/src/drcov-merge/drcov-merge .afl/bin/drcov-merge
    fi
    PYTHONPATH="$PWD/.afl" .venv/bin/python3 -W ignore -c \
        'import unicornafl; print("[+] unicornafl ready")'
elif ! command -v afl-fuzz >/dev/null 2>&1 && [ ! -x .afl/bin/afl-fuzz ]; then
    echo "[i] No AFL++: replay works; ./setup.sh --with-afl builds what fuzzing needs."
fi
