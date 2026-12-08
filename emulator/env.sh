# Sourced (not executed) by the emulator's scripts. It leaves the shell in the
# emulator directory with a python3 that has Qiling, so every script runs the
# same way in the container and on the host:
#
#   * inside the emulator container (/.dockerenv), the image already provides
#     python3, Qiling and AFL++ under /opt/afl;
#   * on the host, ./setup.sh installs Qiling into emulator/.venv (and, with
#     --with-afl, AFL++ into emulator/.afl), and this puts them first on PATH.
#
# A PYTHONPATH inherited from the host is cleared on the host path: it names
# another interpreter's site-packages, whose compiled modules shadow the
# environment's own and fail to import.

TAEMU_EMULATOR_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

if [ -f /.dockerenv ]; then
    TAEMU_AFL_DIR=${TAEMU_AFL_DIR:-/opt/afl}
elif [ -x "$TAEMU_EMULATOR_DIR/.venv/bin/python3" ]; then
    unset PYTHONPATH PYTHONHOME
    export VIRTUAL_ENV="$TAEMU_EMULATOR_DIR/.venv"
    export PATH="$VIRTUAL_ENV/bin:$PATH"
    # AFL++ is optional on the host: replay and plain runs never start it.
    # setup.sh --with-afl lays it out in .afl/ as the image does in /opt/afl,
    # unicornafl included, which is why that directory goes on PYTHONPATH.
    if [ -x "$TAEMU_EMULATOR_DIR/.afl/bin/afl-fuzz" ]; then
        TAEMU_AFL_DIR="$TAEMU_EMULATOR_DIR/.afl/bin"
        export PATH="$TAEMU_AFL_DIR:$PATH"
        export PYTHONPATH="$TAEMU_EMULATOR_DIR/.afl"
    elif [ -z "${TAEMU_AFL_DIR:-}" ] && command -v afl-fuzz >/dev/null 2>&1; then
        # A system AFL++ runs the fuzzer, but the emulator also needs the
        # unicornafl bindings and drcov-merge, which setup.sh --with-afl builds.
        TAEMU_AFL_DIR=$(dirname "$(command -v afl-fuzz)")
        if [ ! -x "$TAEMU_AFL_DIR/drcov-merge" ] \
            || ! "$VIRTUAL_ENV/bin/python3" -c "import unicornafl" 2>/dev/null; then
            echo "warning: using $TAEMU_AFL_DIR/afl-fuzz without unicornafl or drcov-merge;" >&2
            echo "         run $TAEMU_EMULATOR_DIR/setup.sh --with-afl before fuzzing." >&2
        fi
    fi
else
    echo "No emulator environment: run ./run-docker.sh to use the container," >&2
    echo "or $TAEMU_EMULATOR_DIR/setup.sh to install one on this host." >&2
    exit 1
fi
export TAEMU_AFL_DIR

cd "$TAEMU_EMULATOR_DIR" || exit 1
