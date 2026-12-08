import glob
import os
import shutil
import subprocess

import pytest

from common import list_tas, parse_drcov

# The repository the harnesses live in: TAEMU_ROOT when the evaluation sets it,
# otherwise the checkout this file belongs to.
test_path = os.environ.get(
    "TAEMU_ROOT",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")),
)


def _harness_covs():
    return sorted(glob.glob(os.path.join(test_path, "*", "harness", "*", "out", "cov", "*.cov")))


@pytest.mark.skipif(
    os.environ.get("TAEMU_TEST_CLEAN_COV") != "1",
    reason="deletes every harness's coverage; set TAEMU_TEST_CLEAN_COV=1 to run it",
)
def test_clean_cov():
    all_tas: set[str] = list_tas(test_path)
    for ta in all_tas:
        ta_dir_name = os.path.dirname(ta)
        cov_dir = os.path.join(test_path, ta_dir_name, "out", "cov")
        if os.path.exists(cov_dir):
            shutil.rmtree(cov_dir)
        assert not os.path.exists(cov_dir)
        df_fuzz_dir = os.path.join(test_path, ta_dir_name, "df_fuzz")
        if os.path.exists(df_fuzz_dir):
            for df_fuzz_file in os.listdir(df_fuzz_dir):
                df_cov_file = os.path.join(df_fuzz_dir, df_fuzz_file, "out", "cov")
                if os.path.exists(df_cov_file):
                    shutil.rmtree(df_cov_file)

    result = subprocess.run(
        ["find", test_path, "-path", "*/harness/*/out/cov", "-type", "d"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert result.stdout == ""


def test_get_foo_only_queue():
    all_tas: set[str] = list_tas(test_path)
    assert all_tas, f"no harness TA under {test_path}"
    all_foo_only_ta_dirs = []
    for ta in all_tas:
        ta_dir_name = os.path.dirname(ta)
        queue_dir = os.path.join(test_path, ta_dir_name, "out", "default", "queue")
        foo_only_flag = True
        if os.path.exists(queue_dir):
            for file in os.listdir(queue_dir):
                if "foo" not in file and ".state" != file:
                    foo_only_flag = False
                    break
        if foo_only_flag:
            all_foo_only_ta_dirs.append(ta_dir_name)
    print(all_foo_only_ta_dirs)


def test_parse_cov():
    covs = _harness_covs()
    if not covs:
        pytest.skip("no coverage file yet: replay a harness's queue (replay.sh) first")
    cov_path = covs[0]
    tee = os.path.relpath(cov_path, test_path).split(os.sep)[0]
    ta = "ta"

    bbs = parse_drcov(tee, ta, cov_path)
    assert bbs, f"no basic block of the TA in {cov_path}"
    assert all(bb.size > 0 for bb in bbs)
