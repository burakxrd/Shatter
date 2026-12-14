"""tests/test_sessions.py — the list of saved checkpoints behind the Sessions view."""

import os
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
import core.sessions as ss
from core.attack_queue import QueueFile, queue_file_path

MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"


def make_restore(path: Path, argv: list[str], words_cur: int = 0) -> Path:
    head = struct.pack("<I256sIIIQIIQ", 810, b"/hc", 0, 0, 0, words_cur, len(argv), 0, 0)
    path.write_bytes(head + b"".join(a.encode() + b"\n" for a in argv))
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    sd = tmp_path / "s"
    sd.mkdir()
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(hc, "SESSIONS_DIR", sd)
    wl = tmp_path / "rock.txt"
    wl.write_text("".join(f"w{i}\n" for i in range(200)))
    target = tmp_path / "target_job.txt"
    target.write_text(f"{MD5}\n{MD5}\n{MD5}\n")
    return tmp_path, sd, wl, target


def argv_for(tmp, sd, wl, target, session="job", extra=()):
    return ["/usr/bin/hashcat", "-a", "0", "-m", "1000", "-d", "1", "-w", "2", "--status",
            "--status-timer=2", "-O", "--session", session, "--restore-file-path",
            str(sd / f"{session}.restore"), "--outfile", str(tmp / f"cracked_{session}.txt"),
            "--outfile-format", "1,2", "--username", str(target), str(wl),
            "-r", "/r/best64.rule", *extra]


def test_parse_argv(env):
    tmp, sd, wl, target = env
    p = ss.parse_argv(argv_for(tmp, sd, wl, target))
    assert p["m_value"] == "1000" and p["session"] == "job" and p["target"] == str(target)
    assert p["step"] == {"attack_mode": "0", "wordlist": str(wl), "rules": ["/r/best64.rule"]}


def test_parse_argv_mask_and_hybrid():
    p = ss.parse_argv(["hc", "-a", "3", "-m", "0", "-1", "?l?d", "--increment",
                       "--increment-min", "2", "/t.txt", "?1?1?1"])
    assert p["target"] == "/t.txt"
    assert p["step"] == {"attack_mode": "3", "mask": "?1?1?1", "custom_charset_1": "?l?d",
                         "increment": True, "increment_min": "2"}
    p = ss.parse_argv(["hc", "-a", "7", "-m", "0", "/t.txt", "?d?d", "/w.txt"])
    assert p["step"] == {"attack_mode": "7", "mask": "?d?d", "wordlist": "/w.txt"}
    p = ss.parse_argv(["hc", "-a", "1", "-m", "0", "/t.txt", "/l.txt", "/r.txt"])
    assert p["step"] == {"attack_mode": "1", "wordlist": "/l.txt", "wordlist2": "/r.txt"}


def test_single_run_row(env):
    tmp, sd, wl, target = env
    make_restore(sd / "job.restore", argv_for(tmp, sd, wl, target), words_cur=50)
    (row,) = ss.list_sessions()
    assert row["name"] == "job" and row["kind"] == "run" and not row["damaged"]
    assert row["mode"] == "1000"
    assert row["attack"] == "Wordlist rock.txt + best64.rule"
    assert row["target"] == "target_job.txt" and row["hashes"] == 3
    assert row["progress"] == 25.0
    assert row["path"] == str(sd / "job.restore")
    assert row["saved"] > 0


def test_mask_has_no_progress(env):
    tmp, sd, wl, target = env
    argv = ["/hc", "-a", "3", "-m", "0", "--session", "m", str(target), "?a?a?a"]
    make_restore(sd / "m.restore", argv, words_cur=10)
    (row,) = ss.list_sessions()
    assert row["progress"] is None and row["attack"] == "Mask ?a?a?a"


def test_queue_row(env):
    tmp, sd, wl, target = env
    steps = [{"attack_mode": "0", "wordlist": str(wl)}, {"attack_mode": "3", "mask": "?d?d"},
             {"attack_mode": "3", "mask": "?a?a"}]
    QueueFile(session="q1", steps=steps, states=["done", "running", "waiting"],
              cracked=[1, 0, 0], current=1, hash_value=f"{MD5}\n{MD5}", m_value="0",
              settings={"session_name": "q1"}).save(queue_file_path("q1"))
    make_restore(sd / "q1.restore", ["/hc", "-a", "3", "-m", "0", "--session", "q1",
                                     str(tmp / "target_q1.txt"), "?d?d"])
    rows = ss.list_sessions()
    assert len(rows) == 1
    row = rows[0]
    assert row["kind"] == "queue" and row["step"] == 2 and row["steps"] == 3
    assert row["attack"] == "Mask ?d?d" and row["mode"] == "0" and row["hashes"] == 2
    assert row["path"] == str(queue_file_path("q1"))


def test_damaged_files_listed(env):
    tmp, sd, wl, target = env
    (sd / "bad.restore").write_bytes(b"junk")
    (sd / "bq.queue.json").write_text("{not json")
    rows = {r["name"]: r for r in ss.list_sessions()}
    assert rows["bad"]["damaged"] and rows["bq"]["damaged"]


def test_newest_first(env):
    tmp, sd, wl, target = env
    a = make_restore(sd / "old.restore", argv_for(tmp, sd, wl, target, "old"))
    b = make_restore(sd / "new.restore", argv_for(tmp, sd, wl, target, "new"))
    os.utime(a, (time.time() - 100, time.time() - 100))
    assert [r["name"] for r in ss.list_sessions()] == ["new", "old"]


def test_other_files_ignored(env):
    tmp, sd, wl, target = env
    (sd / "q.pot").write_text("x")
    (sd / "notes.txt").write_text("x")
    assert ss.list_sessions() == []


def test_delete_session(env):
    tmp, sd, wl, target = env
    make_restore(sd / "job.restore", argv_for(tmp, sd, wl, target))
    QueueFile(session="job", steps=[{"attack_mode": "3", "mask": "?d"}], states=["running"],
              cracked=[0], current=0, hash_value=MD5, m_value="0", settings={},
              potfile=str(sd / "job.pot")).save(queue_file_path("job"))
    (sd / "job.pot").write_text("x")
    out = tmp / "cracked_job.txt"
    out.write_text("x")
    removed = ss.delete_session("job")
    assert not (sd / "job.restore").exists() and not queue_file_path("job").exists()
    assert not (sd / "job.pot").exists() and not target.exists()
    assert out.exists() and wl.exists()
    assert len(removed) == 4


def test_delete_removes_the_show_list(env):
    # show_<name>.txt is the hash list Shatter gives "hashcat --show"; it
    # belongs to the session like its target (Windows test, finding 71).
    tmp, sd, wl, target = env
    make_restore(sd / "job.restore", argv_for(tmp, sd, wl, target))
    show = tmp / "show_job.txt"
    show.write_text(MD5)
    ss.delete_session("job")
    assert not show.exists()


def test_delete_refuses_bad_names(env):
    with pytest.raises(ValueError):
        ss.delete_session("../x")
    with pytest.raises(ValueError):
        ss.delete_session("nope")


def test_hash_given_on_the_command_line(env):
    tmp, sd, wl, target = env
    make_restore(sd / "cli.restore", ["/hc", "-a", "3", "-m", "0", MD5, "?d?d"])
    (row,) = ss.list_sessions()
    assert row["target"] == "hash on the command line" and row["hashes"] == 1


@pytest.mark.parametrize("body", [
    '{"shatter_queue": 1, "session": "x", "steps": ["oops"], "states": ["waiting"], '
    '"cracked": [0], "current": 0, "hash_value": "a", "m_value": "0", "settings": {}}',
    '{"shatter_queue": 1, "session": "x", "steps": [{"attack_mode": "3", "mask": "?d"}], '
    '"states": ["waiting"], "cracked": [0], "current": 0, "hash_value": 5, "m_value": "0", '
    '"settings": []}',
    '{"shatter_queue": 1, "session": "x", "steps": [], "states": null, "cracked": null, '
    '"current": "a", "hash_value": "", "m_value": "0", "settings": {}}',
])
def test_malformed_queue_is_one_damaged_row(env, body):
    tmp, sd, wl, target = env
    (sd / "x.queue.json").write_text(body)
    make_restore(sd / "good.restore", argv_for(tmp, sd, wl, target, "good"))
    rows = {r["name"]: r for r in ss.list_sessions()}
    assert rows["x"]["damaged"] and not rows["good"]["damaged"]
    ss.delete_session("x")
    assert not (sd / "x.queue.json").exists()


def test_delete_keeps_another_sessions_potfile(env):
    tmp, sd, wl, target = env
    QueueFile(session="orig", steps=[{"attack_mode": "3", "mask": "?d"}], states=["running"],
              cracked=[0], current=0, hash_value=MD5, m_value="0", settings={},
              potfile=str(sd / "orig.pot")).save(sd / "backup.queue.json")
    (sd / "orig.pot").write_text("x")
    ss.delete_session("backup")
    assert (sd / "orig.pot").exists() and not (sd / "backup.queue.json").exists()


def test_missing_target_file_is_a_problem(env):
    tmp, sd, wl, target = env
    make_restore(sd / "gone.restore", ["/hc", "-a", "3", "-m", "0", str(tmp / "moved.txt"), "?d"])
    (row,) = ss.list_sessions()
    assert row["target"] == "moved.txt" and row["hashes"] is None
    assert "missing" in row["problem"] and not row["damaged"]


def test_unusual_file_names_are_listed_but_not_deletable(env):
    tmp, sd, wl, target = env
    make_restore(sd / "my run.restore", argv_for(tmp, sd, wl, target, "x"))
    (row,) = ss.list_sessions()
    assert row["deletable"] is False


def test_big_files_are_estimated_not_read(env, monkeypatch):
    tmp, sd, wl, target = env
    monkeypatch.setattr(ss, "_EXACT_COUNT_LIMIT", 100)
    big = tmp / "big.txt"
    big.write_text("abcdefg\n" * 1000)
    make_restore(sd / "b.restore", ["/hc", "-a", "0", "-m", "0", str(target), str(big)], 500)
    (row,) = ss.list_sessions()
    assert row["progress_approx"] is True and 45 <= row["progress"] <= 55


def test_run_refuses_a_name_with_a_saved_queue(env):
    tmp, sd, wl, target = env
    QueueFile(session="q1", steps=[{"attack_mode": "3", "mask": "?d"}], states=["waiting"],
              cracked=[0], current=0, hash_value=MD5, m_value="0",
              settings={}).save(queue_file_path("q1"))
    eng = hc.HashcatEngine(Path("/hc"), None)
    with pytest.raises(ValueError, match="saved queue"):
        eng._build_hashcat_cmd("0", {"session_name": "q1", "attack_mode": "3", "mask": "?d"}, None)
    # The queue's own steps may use it.
    eng._build_hashcat_cmd("0", {"session_name": "q1", "attack_mode": "3", "mask": "?d",
                                 "outfile_suffix": "_s1"}, None)


def test_default_name_skips_names_with_a_saved_queue(env):
    tmp, sd, wl, target = env
    QueueFile(session="shatter", steps=[{"attack_mode": "3", "mask": "?d"}], states=["waiting"],
              cracked=[0], current=0, hash_value=MD5, m_value="0",
              settings={}).save(queue_file_path("shatter"))
    eng = hc.HashcatEngine(Path("/hc"), None)
    argv = eng._build_hashcat_cmd("0", {"session_name": "shatter", "attack_mode": "3",
                                        "mask": "?d"}, None)
    assert argv[argv.index("--session") + 1] == "shatter1"


def test_queue_with_missing_list_file(env):
    tmp, sd, wl, target = env
    QueueFile(session="q2", steps=[{"attack_mode": "3", "mask": "?d"}], states=["waiting"],
              cracked=[0], current=0, hash_value="", m_value="0",
              settings={"hash_file_path": str(tmp / "moved.txt")}).save(queue_file_path("q2"))
    (row,) = ss.list_sessions()
    assert row["target"] == "moved.txt" and "missing" in row["problem"]


def test_queue_with_bad_list_field_is_damaged(env):
    tmp, sd, wl, target = env
    (sd / "q3.queue.json").write_text(
        '{"shatter_queue": 1, "session": "q3", "steps": [{"attack_mode": "3", "mask": "?d"}], '
        '"states": ["waiting"], "cracked": [0], "current": 0, "hash_value": "", "m_value": "0", '
        '"settings": {"hash_file_path": 5}}')
    (row,) = ss.list_sessions()
    assert row["damaged"]
