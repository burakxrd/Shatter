"""tests/test_results.py — result collector and export."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.hashlist import load_hashlist
from core.results import ResultCollector, export_text, export_csv

NT = "8846f7eaee8fb117ad06bdd830b7586c"
DUMP = (f"admin:500:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n"
        f"bob:1001:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n"
        "eve:1002:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n")


def test_shared_hash_gives_one_row_per_account():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    rows = c.add_outfile_lines([f"{NT}:password"])
    assert sorted(r.account for r in rows) == ["admin", "bob"]


def test_repeated_lines_are_ignored():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    c.add_outfile_lines([f"{NT}:password"])
    assert c.add_outfile_lines([f"{NT}:password"]) == []


def test_empty_password_reported():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    (row,) = c.add_outfile_lines(["31d6cfe0d16ae931b73c59d7e0c089c0:"])
    assert row.password == "" and row.to_dict()["empty"] is True


def test_hex_and_colon_passwords():
    c = ResultCollector(load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99\n", "0"))
    (row,) = c.add_outfile_lines(["5f4dcc3b5aa765d61d8327deb882cf99:$HEX[70613a737320]"])
    assert row.password == "pa:ss "


def test_show_rows_marked_potfile_and_not_doubled():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    c.add_outfile_lines([f"{NT}:password"])
    new = c.add_show_lines([f"admin:{NT}:password", "eve:31d6cfe0d16ae931b73c59d7e0c089c0:"],
                           with_username=True)
    assert [(r.account, r.source) for r in new] == [("eve", "potfile")]
    assert c.summary() == (3, 3) and c.all_cracked


def test_show_without_username():
    c = ResultCollector(load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99\n", "0"))
    (row,) = c.add_show_lines(["5f4dcc3b5aa765d61d8327deb882cf99:password"], with_username=False)
    assert row.password == "password" and row.source == "potfile"


def test_unmatched_hash_row_has_no_account_and_count_capped():
    c = ResultCollector(load_hashlist("WPA*02*aa*bb*cc*dd*ee*ff*01\n", "22000"))
    (row,) = c.add_outfile_lines(["d2f0a1:001122:665544:MyWifi:hunter22"])
    assert row.account is None and row.hash == "d2f0a1:001122:665544:MyWifi"
    assert c.add_show_lines(["d2f0a1:001122:665544:MyWifi:hunter22"], with_username=False) == []
    c.set_recovered(5)
    assert c.summary() == (1, 1) and not c.all_cracked


def test_john_label_maps_to_line():
    c = ResultCollector(load_hashlist("aaa\nbbb\n", "0"))
    (row,) = c.add_john("#2", "secret", "run")
    assert row.hash == "bbb"


def test_john_account_label():
    c = ResultCollector(load_hashlist("alice:5f4dcc3b5aa765d61d8327deb882cf99\n", "0"))
    (row,) = c.add_john("alice", "password", "potfile")
    assert row.account == "alice" and row.source == "potfile"


def test_export_text_and_csv_quotes():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    c.add_outfile_lines([f"{NT}:$HEX[612c62]"])
    assert export_text(c.rows) == "admin:a,b\nbob:a,b\n"
    lines = export_csv(c.rows).splitlines()
    assert lines[0] == "account,hash,password,source"
    assert lines[1] == f'admin,{NT},"a,b",run'


def test_export_text_without_accounts():
    c = ResultCollector(load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99\n", "0"))
    c.add_outfile_lines(["5f4dcc3b5aa765d61d8327deb882cf99:password"])
    assert export_text(c.rows) == "5f4dcc3b5aa765d61d8327deb882cf99:password\n"


def test_unknown_list_counts_rows():
    # Restore whose list file is gone: no entries, rows still counted.
    c = ResultCollector(load_hashlist("", "0"))
    c.add_outfile_lines([f"{NT}:password"])
    assert c.summary() == (1, 0) and not c.all_cracked
