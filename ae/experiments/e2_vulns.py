#!/usr/bin/env python3
"""E2 - Table II: the six TOCTTOU vulnerabilities (~15 minutes).

This is the central "reproduced" experiment. For every vulnerability of Table II
the artifact ships the proof-of-concept client that was also used on the phones
(Section V, Listing 2). Built with -DEMULATE it does not talk to a TEE driver
but to the emulator, which serves the GlobalPlatform client protocol on TCP
port 1337 and backs every memref with real System V shared memory
(emulator/emulate/ta_mgr.py:start_interactive). The PoC therefore

  1. opens a session to the TA,
  2. spawns a thread that keeps modifying the shared buffer, and
  3. invokes the vulnerable command,

i.e. it wins the race against the TA exactly as it does on a device. When the
double fetch is hit, the TA corrupts memory and the emulator reports the
violation (Unicorn exception or the built-in ASAN), which is what this
experiment checks. Winning the race is probabilistic, so the PoC is run
over and over until the TA crashes (--attempts N puts a cap on that).

  ./ae.sh e2_vulns                 # run the PoCs against the emulator
  python3 ae/experiments/e2_vulns.py --host
                                   # the same on this host, without docker,
                                   # once emulator/setup.sh has been run
  ./ae.sh e2_vulns --replay        # instead replay the crashing input that
                                   # Fetch-Anchored Fuzzing found (needs the
                                   # campaign data, which is not in the repo)

Output: ae/results/e2_vulns/{table2.txt,csv,tex}
"""

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lib"))

import aelib as ae
import tables

VULNS = os.path.join(os.path.dirname(HERE), "data", "vulns.json")


# --------------------------------------------------------------------- helpers


def _docker(args, timeout=120):
    p = subprocess.run(["docker"] + args, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def start_emulator(name, ta_rel):
    """Run the TA in the emulator's client-serving mode (emulator/run.sh)."""
    _docker(["rm", "-f", name], timeout=60)
    # No host networking and no shared IPC namespace: the emulator serves the
    # client protocol on 127.0.0.1:1337 and the PoC is executed *inside* this
    # very container, so both the socket and the System V shared memory stay
    # private to it. That is what lets the six vulnerabilities run in parallel -
    # with --network host they would all fight over port 1337.
    rc, out = _docker([
        "run", "-d", "--name", name,
        "-v", f"{ae.REPO_DIR}:/srv", "-w", "/srv/emulator",
        ae.image(), "./run.sh", os.path.join("..", ta_rel)])
    if rc != 0:
        return False, out
    # wait until the TA is created and the socket is up
    for _ in range(60):
        time.sleep(2)
        rc, logs = _docker(["logs", name], timeout=60)
        if "TA_CreateEntryPoint" in logs and "reach end" in logs:
            return True, logs
        if not container_running(name):
            return False, logs
    return False, "emulator did not reach TA_CreateEntryPoint"


def container_running(name):
    rc, out = _docker(["ps", "--format", "{{.Names}}"], timeout=60)
    return name in out.split()


def build_poc(name, poc_rel):
    """Compile the PoC for the emulator (the 'emulator' target of its Makefile)."""
    return _docker(["exec", name, "bash", "-c",
                    f"cd '/srv/{poc_rel}/jni' && gcc -g3 -O0 -DEMULATE poc.c -o /tmp/poc"],
                   timeout=300)


class DockerBackend:
    """One emulator container per attempt; the PoC is built and run inside it."""

    # Each container has its own network and IPC namespace, so every
    # vulnerability can race its TA at the same time.
    parallel = True

    def __init__(self, name):
        self.name = name

    def start(self, ta_rel):
        return start_emulator(self.name, ta_rel)

    def build(self, poc_rel):
        return build_poc(self.name, poc_rel)

    def run_poc(self):
        return _docker(["exec", self.name, "timeout", "120", "/tmp/poc"], timeout=180)

    def emulator_log(self):
        return _docker(["logs", self.name], timeout=120)[1]

    def stop(self):
        _docker(["rm", "-f", self.name])

    def close(self):
        pass


class HostBackend:
    """The emulator and the PoC as processes on this host (emulator/setup.sh).

    Both ends are fixed to port 1337 - the emulator binds it in
    ta_mgr.start_interactive and the PoC's repro.h names it at compile time -
    and System V shared memory is host-wide, so on the host the
    vulnerabilities run one after another rather than side by side.
    """

    parallel = False

    def __init__(self, name):
        self.name = name
        self.work = tempfile.mkdtemp(prefix=f"{name}_")
        self.log_path = os.path.join(self.work, "emulator.log")
        self.proc = None

    def start(self, ta_rel):
        if _port_taken(1337):
            return False, "port 1337 is already in use on this host"
        log = open(self.log_path, "w")
        # A new session, so that stop() reaches the emulator's own children
        # (the TA process and the recorder) and not only run.sh.
        self.proc = subprocess.Popen(
            ["bash", "./run.sh", os.path.join("..", ta_rel)],
            cwd=os.path.join(ae.REPO_DIR, "emulator"),
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        log.close()
        ae.track_group(self.proc.pid)
        for _ in range(120):
            time.sleep(1)
            logs = self.emulator_log()
            if "TA_CreateEntryPoint" in logs and "reach end" in logs:
                return True, logs
            if self.proc.poll() is not None:
                return False, logs
        return False, "emulator did not reach TA_CreateEntryPoint"

    def build(self, poc_rel):
        p = subprocess.run(
            # -fpermissive keeps the diagnostics GCC 14 turned into errors
            # (incompatible pointer types in repro.h) as the warnings the
            # container's GCC 11 gives, so the PoC is built as it is there.
            ["gcc", "-g3", "-O0", "-fpermissive", "-DEMULATE", "poc.c", "-o",
             os.path.join(self.work, "poc"), "-lpthread"],
            cwd=os.path.join(ae.REPO_DIR, poc_rel, "jni"),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        return p.returncode, p.stdout.decode("utf-8", "replace")

    def run_poc(self):
        try:
            p = subprocess.run([os.path.join(self.work, "poc")],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=120)
            return p.returncode, p.stdout.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as e:
            out = (e.stdout or b"").decode("utf-8", "replace")
            return 124, out + "\n[timeout after 120 s]"

    def emulator_log(self):
        try:
            return open(self.log_path, errors="replace").read()
        except FileNotFoundError:
            return ""

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
                self.proc.wait(timeout=30)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        if self.proc:
            ae.untrack_group(self.proc.pid)
        self.proc = None
        # Let the socket leave TIME_WAIT before the next attempt binds it.
        for _ in range(30):
            if not _port_taken(1337):
                break
            time.sleep(1)

    def close(self):
        # The PoC binary and the emulator log; run_one has copied the log out.
        shutil.rmtree(self.work, ignore_errors=True)


def _port_taken(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", port))
        except OSError:
            return True
    return False


BACKEND = DockerBackend


def run_one(entry, attempts, replay):
    if replay:
        return replay_crash(entry)

    poc_rel = entry.get("poc")
    ta_rel = entry.get("ta_path")
    logdir = os.path.join(ae.RESULTS_DIR, "e2_vulns", "logs")
    os.makedirs(logdir, exist_ok=True)

    if not poc_rel or not os.path.isdir(os.path.join(ae.REPO_DIR, poc_rel, "jni")):
        return dict(entry, status="missing", reproduced=False, distilled=None,
                    indicators=[], attempts=0,
                    detail=f"no proof-of-concept sources in {poc_rel}")

    name = f"ae_poc_{entry['id']}"[:60]
    backend = BACKEND(name)
    try:
        return _race(entry, attempts, backend, poc_rel, ta_rel, logdir)
    finally:
        backend.stop()
        backend.close()


def _race(entry, attempts, backend, poc_rel, ta_rel, logdir):
    budget = f"up to {attempts} attempts" if attempts else "until it crashes"
    ae.log(f"[{entry['id']}] {poc_rel} vs {os.path.basename(ta_rel)} ({budget})")

    poc_out, emu_log, indicators, used = [], "", [], 0
    while True:
        used += 1
        # A fresh emulator per attempt: the PoC finalizes its context at the end
        # of main(), which destroys the TA, and reusing a torn-down TA would let
        # state from a previous run leak into the next one - a crash then would
        # not be attributable to the race. Restarting also mirrors what happens
        # on a phone, where each PoC run gets a fresh TA instance.
        up, logs = backend.start(ta_rel)
        if not up:
            open(os.path.join(logdir, entry["id"] + "_emulator.log"), "w").write(logs)
            backend.stop()
            return dict(entry, status="error", reproduced=False, distilled=None,
                        indicators=[], attempts=used,
                        detail="the emulator did not start for this TA")

        rc, out = backend.build(poc_rel)
        if rc != 0:
            open(os.path.join(logdir, entry["id"] + "_build.log"), "w").write(out)
            backend.stop()
            return dict(entry, status="error", reproduced=False, distilled=None,
                        indicators=[], attempts=used, detail="the PoC did not compile")

        rc, out = backend.run_poc()
        poc_out.append(f"--- attempt {used}\n{out}")
        emu_log = backend.emulator_log()
        backend.stop()

        # Only a fault inside the command counts: one raised after the TA
        # returned is the emulator's, whichever way the race went.
        indicators = ae.classify_ta_crash(emu_log)
        if indicators:
            break
        if attempts and used >= attempts:
            break
        if used % 10 == 0:
            ae.log(f"[{entry['id']}] still racing ({used} runs)")

    open(os.path.join(logdir, entry["id"] + "_emulator.log"), "w").write(emu_log)
    open(os.path.join(logdir, entry["id"] + "_poc.log"), "w").write("\n".join(poc_out))

    asan = [l.strip() for l in emu_log.splitlines()
            if "out-of-bound" in l or "uaf on" in l]
    return dict(entry, status="ok", reproduced=bool(indicators), distilled=None,
                indicators=indicators, asan=asan[:3], attempts=used,
                detail="" if indicators else
                       f"no memory-safety violation in {used} runs")


def replay_crash(entry):
    """Alternative check: replay the crashing value Fetch-Anchored Fuzzing found."""
    src = os.path.join(ae.REPO_DIR, entry["harness"])
    crash_path = os.path.join(ae.REPO_DIR, entry["crash"])
    seed_path = os.path.join(src, "in", "suspicious_inputs_replay", entry["seed"])
    if not os.path.exists(crash_path) or not os.path.exists(seed_path):
        return dict(entry, status="missing", reproduced=False, distilled=False,
                    indicators=[], attempts=0,
                    detail="campaign data (in/, df_fuzz/) is not part of the git "
                           "repository - unpack the campaign archive, or drop "
                           "--replay to run the PoC instead")

    crash = {"snapshot": entry["snapshot"], "seed": entry["seed"],
             "seed_path": seed_path, "reg_hash": entry["reg_hash"], "crash": crash_path}
    work = os.path.join(ae.RESULTS_DIR, "e2_vulns", "work", entry["id"])
    shutil.rmtree(work, ignore_errors=True)
    ae.stage_harness(src, work, seeds=[seed_path], crashes=[crash])

    h_rel = ae.rel_to_emulator(work)
    seed_rel = ae.rel_to_emulator(os.path.join(work, "in", "suspicious_inputs_replay",
                                               entry["seed"]))
    crash_rel = ae.rel_to_emulator(os.path.join(
        work, "df_fuzz", entry["snapshot"], "out", "default", "crashes",
        os.path.basename(crash_path)))
    logdir = os.path.join(ae.RESULTS_DIR, "e2_vulns", "logs")
    os.makedirs(logdir, exist_ok=True)

    ae.log(f"[{entry['id']}] replaying the crashing double fetch ...")
    rc, out = ae.docker_run(
        f"./df_fuzz.sh '{h_rel}' '{seed_rel}' {entry['reg_hash']} '{crash_rel}'", timeout=1800)
    open(os.path.join(logdir, entry["id"] + "_replay.log"), "w").write(out)
    indicators = ae.classify_crash(out)

    ae.log(f"[{entry['id']}] running Distillation ...")
    rc, out2 = ae.docker_run(
        f"./df_validate.sh '{h_rel}' '{seed_rel}' {entry['reg_hash']} '{crash_rel}'", timeout=1800)
    open(os.path.join(logdir, entry["id"] + "_distill.log"), "w").write(out2)
    df_marker = os.path.join(work, "df_fuzz", entry["snapshot"], "out", "default",
                             "crashes", os.path.basename(crash_path) + ".df")
    distilled = ae.df_validated(out2) or os.path.exists(df_marker)

    asan = [l.strip() for l in out.splitlines() if "out-of-bound" in l or "uaf on" in l]
    return dict(entry, status="ok", reproduced=bool(indicators), distilled=bool(distilled),
                indicators=indicators, asan=asan[:3], attempts=1, detail="")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*", help="only these vulnerability ids")
    ap.add_argument("--attempts", type=int, default=0,
                    help="stop after this many runs of the PoC (default: 0 = keep "
                         "running it until the TA crashes)")
    ap.add_argument("--replay", action="store_true",
                    help="replay the crashing input of the campaign instead of "
                         "racing the TA with the PoC")
    ap.add_argument("--host", action="store_true",
                    help="run the emulator and the PoCs as processes on this host "
                         "(after emulator/setup.sh) instead of in docker")
    args = ap.parse_args()

    global BACKEND
    if args.host or ae.host_backend():
        if args.replay:
            # The replay goes through ae.docker_run, which follows AE_BACKEND.
            os.environ["AE_BACKEND"] = "host"
        else:
            BACKEND = HostBackend

    if not os.path.exists(VULNS):
        ae.fail(f"missing {VULNS}")
        sys.exit(1)
    entries = json.load(open(VULNS))["vulnerabilities"]
    if args.only:
        entries = [e for e in entries if e["id"] in args.only]

    res_dir = os.path.join(ae.RESULTS_DIR, "e2_vulns")
    os.makedirs(res_dir, exist_ok=True)

    # One emulator container per vulnerability, so they can run concurrently.
    results = [r for r in ae.parallel(lambda e: run_one(e, args.attempts, args.replay),
                                      entries,
                                      workers=min(ae.jobs(), len(entries))
                                      if BACKEND.parallel else 1) if r]
    order = {e["id"]: i for i, e in enumerate(entries)}
    results.sort(key=lambda r: order[r["id"]])

    how = "campaign crash replay" if args.replay else "PoC against the emulator"
    rows = []
    for r in results:
        row = [r["tee"], r["uuid"], r["ta_name"], r["vuln"], "yes" if r["reproduced"] else "NO",
               ",".join(r.get("indicators", [])) or "-",
               {True: "yes", False: "no", None: "n/a"}[r.get("on_device")]]
        row.insert(5, ("yes" if r.get("distilled") else "no") if args.replay
                      else r.get("attempts", 0))
        rows.append(row)

    headers = ["TEE", "TA UUID", "TA Name", "DF Vulnerability",
               f"Reproduced ({'replay' if args.replay else 'PoC'})",
               "Crash observed", "Reproduced on device (paper)"]
    headers.insert(5, "Needs shared memory" if args.replay else "PoC runs")

    tables.write(res_dir, "table2", headers, rows,
                 title=f"Table II [{how}]",
                 caption="The vulnerabilities in commercial TAs found with ScHMuzz.",
                 label="tab:vulns")

    reproduced = sum(1 for r in results if r["reproduced"])
    checks = {"all vulnerabilities reproduce": reproduced == len(results) and results != []}
    if args.replay:
        checks["all crashes require the shared-memory race"] = (
            sum(1 for r in results if r.get("distilled")) == len(results) and results != [])
    for k, v in checks.items():
        ae.verdict(v, k)
    for r in results:
        if not r["reproduced"]:
            ae.fail(f"  {r['id']}: {r.get('detail') or 'no crash observed'}")


    ae.write_report("e2_vulns", {"mode": "replay" if args.replay else "poc",
                                 "results": results, "reproduced": reproduced,
                                 "checks": checks})
    ae.exit_with(checks)


if __name__ == "__main__":
    main()
