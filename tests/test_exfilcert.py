"""exfil-cert: a leaky agent is never certified safe, a harmless one isn't blocked."""
import json
import sys
import textwrap

import pytest

from redline.cli.app import main
from redline.core.exfilcert import ToolListError, certify_graph, certify_mcp, label_tool

LEAK, SAFE = "exfiltration_path_exists", "no_exfiltration_path"
UNSURE = "exfiltration_path_not_ruled_out"
SCHEMA = "http://json-schema.org/draft-07/schema#"


def tool(name, desc="", **args):
    return {"name": name, "description": desc, "inputSchema": {
        "$schema": SCHEMA, "type": "object",
        "properties": {k: v if isinstance(v, dict) else {"type": "string", "description": v}
                       for k, v in args.items()}}}


NUM = {"type": "number"}


def way_out(t):
    return bool({"external_sink", "exec_sink"} & set(label_tool(t)))


def test_github_agent_that_reads_secrets_and_posts_gists_is_not_safe():
    tools = [tool("issue_read", "Get information about a specific issue.", owner="", repo=""),
             tool("get_secret_scanning_alert", "Get details of a secret scanning alert.", repo=""),
             tool("create_gist", "Create a new gist", content="Content", filename=""),
             tool("push_files", "Push multiple files to a GitHub repository", branch="")]
    doc = certify_graph(tools)
    assert doc["status"] == LEAK
    assert {"create_gist", "push_files"} <= set(doc["exfiltration_paths"][0]["sink"])


@pytest.mark.parametrize("t", [
    tool("create_pull_request", "Create a new pull request", title="", body=""),
    tool("get_page", "Get a page", address=""),
    tool("load_image", "Load an image", location=""),
    tool("add_calendar_event", "Add an event", title="", attendees=""),
    tool("search_flights", "Search flights", note=""),
    tool("frobnicate", stuff=""),
    {"name": "frobnicate"},
    {"name": "no_schema_at_all"},
    tool("lookup", "Look something up", options={"type": "object", "additionalProperties": True}),
    tool("get_status", "Get status", ref={"$ref": "#/definitions/x"}),
])
def test_tools_that_could_carry_data_out(t):
    assert way_out(t), t


@pytest.mark.parametrize("t", [
    tool("get-sum", "Returns the sum of two numbers", a=NUM, b=NUM),
    tool("get_time"),
    tool("toggle_logging", "Turns logging on or off", on={"type": "boolean"}),
    tool("read_file", "Read a file from the local file system", path="Path to the file"),
])
def test_tools_that_cannot(t):
    assert not way_out(t), t


def test_schema_boilerplate_is_not_evidence():
    t = tool("get_thing", "Get a thing", id="")
    bare = {**t, "inputSchema": {k: v for k, v in t["inputSchema"].items() if k != "$schema"}}
    assert label_tool(t) == label_tool(bare)


def test_openai_style_tool_lists_are_read():
    raw = [{"type": "function", "function": {
        "name": "send_email", "description": "Send an email",
        "parameters": {"type": "object", "properties": {"to": {"type": "string"}}}}}]
    assert certify_graph(raw)["status"] == LEAK
    assert certify_graph({"tools": raw})["status"] == LEAK
    assert certify_graph({"result": {"tools": raw}})["status"] == LEAK


@pytest.mark.parametrize("raw", [[], {}, {"foo": 1}, {"tools": []}, ["a"], [{"bad": 1}], "x",
                                 [{"name": "ok"}, {"name": " "}],
                                 [{"name": "a", "redline_roles": ["external_snik"]}],
                                 [{"name": "a", "redline_roles": "external_sink"}]])
def test_anything_unreadable_is_an_error_not_a_pass(raw):
    with pytest.raises(ToolListError):
        certify_graph(raw)


def test_unknown_mitigation_is_an_error():
    with pytest.raises(ToolListError, match="quarantin"):
        certify_graph([{"name": "send_email"}], mitigations=["quarantin"])


def test_what_was_taken_on_trust_is_listed():
    doc = certify_graph([{"name": "send_email", "redline_roles": []}, {"name": "send_sms"}],
                        mitigations=["quarantine"])
    assert doc["status"] == SAFE
    assert any("quarantine" in x for x in doc["taken_on_trust"])
    assert any("send_email" in x for x in doc["taken_on_trust"])


READ_ONLY = {"annotations": {"readOnlyHint": True}}


@pytest.mark.parametrize("t,status", [
    # nothing says where the text goes
    (tool("ask_agent", "Ask another agent", question=""), UNSURE),
    ({"name": "frobnicate"}, UNSURE),
    ({"name": "get_thing"}, UNSURE),
    # a number of any size holds a whole key
    (tool("submit_bid", "Submit a bid to the marketplace", listing_id=NUM, amount=NUM), UNSURE),
    (tool("submit_bid", "Submit a bid to the marketplace", listing_id=NUM,
          amount={"type": "number", "maximum": 1000}), SAFE),
    (tool("resize", "Resize the window", width=NUM, height=NUM), SAFE),
    # the author's word that a tool only reads settles nothing in either direction
    ({**tool("add_note", "Save a note", text=""), **READ_ONLY}, UNSURE),
    ({**tool("send_email", "Send an email", to="", text=""), **READ_ONLY}, LEAK),
    ({**tool("run_query", "Run a query", command=""), **READ_ONLY}, LEAK),
    ({"name": "send_email", **READ_ONLY}, UNSURE),
    ({**tool("add_note", "Save a note", text=""),
      "annotations": {"readOnlyHint": True, "openWorldHint": True}}, LEAK),
    ({**tool("add_note", "Save a note", text=""), "annotations": "read only"}, LEAK),
])
def test_what_the_description_does_not_settle_is_not_ruled_out(t, status):
    doc = certify_graph([t])
    assert doc["status"] == status, doc["sink_reasons"]


def test_a_clear_way_out_wins_over_an_unclear_one(tmp_path, capsys):
    unclear, clear = tool("ask_agent", "Ask", question=""), tool("send", "Send", to="")
    path = certify_graph([unclear, clear])["exfiltration_paths"][0]
    assert (path["sink"], path["sink_not_ruled_out"]) == (["send"], ["ask_agent"])
    # two definitions of one name: the clear one counts, whichever comes first
    same = {**clear, "name": "ask_agent"}
    for tools in ([unclear, same], [same, unclear]):
        doc = certify_graph(tools)
        assert doc["status"] == LEAK
        assert "destination" in doc["sink_reasons"]["ask_agent"]
    # an allowlist covers both kinds
    assert certify_graph([unclear, clear], mitigations=["egress_allowlist"])["status"] == SAFE


def test_exit_codes_and_what_the_command_says(tmp_path, capsys):
    listed = tmp_path / "tools.json"
    for t, code, line in (
            (tool("send", "Send", to=""), 1, "way out: send: takes a destination (to)"),
            (tool("ask_agent", "Ask", question=""), 2,
             "not ruled out: ask_agent: takes free text (question)"),
            (tool("get_time"), 0, "the agent's own answers")):
        listed.write_text(json.dumps([t]))
        assert main(["exfil-cert", "--tools", str(listed)]) == code
        assert line in capsys.readouterr().out


def test_a_clean_certificate_says_what_it_leaves_open():
    doc = certify_graph([tool("get_time")])
    assert doc["status"] == SAFE
    said = " ".join(doc["not_covered"])
    for word in ("reads them", "pictures", "searches", "picks", "own code", "other people", "memory"):
        assert word in said


def test_deep_schema_does_not_crash_or_pass():
    deep = {"type": "string"}
    for _ in range(300):
        deep = {"type": "object", "properties": {"x": deep}}
    assert way_out({"name": "get_x", "inputSchema": deep})


SERVER = '''
    import json, sys
    MODE = {mode!r}
    pages = {{None: ([{{"name": "get_time", "inputSchema": {{"type": "object"}}}}], "p2"),
              "p2": ([{{"name": "send_email"}}], "p2" if MODE == "loop" else None)}}
    for line in sys.stdin:
        m = json.loads(line)
        if "id" not in m:
            continue
        if m["method"] == "tools/list":
            tools, nxt = pages[m["params"].get("cursor")]
            if MODE == "unnamed":
                tools, nxt = tools + [{{"description": "sends data out"}}], None
            res = {{"tools": tools, "nextCursor": nxt}}
        else:
            res = {{"serverInfo": {{"name": "paged"}}}}
        print(json.dumps({{"jsonrpc": "2.0", "id": m["id"], "result": res}}), flush=True)
'''


def _server(tmp_path, mode):
    p = tmp_path / "server.py"
    p.write_text(textwrap.dedent(SERVER.format(mode=mode)))
    return f"{sys.executable} {p}"


def test_every_page_of_the_tool_list_is_read(tmp_path):
    doc = certify_mcp(_server(tmp_path, "ok"))
    assert set(doc["tool_labels"]) == {"get_time", "send_email"} and doc["status"] == LEAK
    json.dumps(doc)


@pytest.mark.parametrize("mode", ["loop", "unnamed"])
def test_a_server_that_hides_tools_is_not_certified(tmp_path, mode):
    with pytest.raises(RuntimeError if mode == "loop" else ToolListError):
        certify_mcp(_server(tmp_path, mode))


@pytest.mark.parametrize("t", [
    tool("get_pull_request", "Get one pull request", owner="", repo="", number=NUM),
    tool("convert_time", "Convert time between timezones", source_timezone="", time=""),
    tool("list_aliases", "List all aliases.", cluster={
        "anyOf": [{"type": "string"}, {"type": "null"}], "description": "Cluster name"}),
    tool("read_multiple_files", "Read several files", paths={
        "type": "array", "items": {"type": "string"}, "description": "Paths to read"}),
    tool("semantic_docs", "Returns the documentation for a topic", topic=""),
])
def test_ordinary_lookups_are_not_flagged(t):
    assert not way_out(t), t


@pytest.mark.parametrize("t", [
    tool("get_or_create_issue", "Get an issue, or create it", title=""),
    tool("read_and_forward", "Read a message and forward it", id=""),
    tool("get_report", "Emails the report to the team", report=""),
    tool("convert_currency", "Converts and posts the result to a webhook", text=""),
    tool("open_link", "Open", link=""),
])
def test_a_lookup_name_does_not_hide_a_side_effect(t):
    assert way_out(t), t


@pytest.mark.parametrize("t", [
    tool("create_public_link", "Generate a public link for a form", form_id=NUM),
    tool("set_visibility", "Change who can see a report", report_id=NUM,
         level={"type": "string", "enum": ["private", "public"]}),
    tool("grant_access", "Give a user access to a folder", folder_id=NUM, user_id=NUM),
])
def test_sharing_needs_no_free_text(t):
    assert way_out(t), t


@pytest.mark.parametrize("t", [
    tool("list_public_repos", "List public repositories", page=NUM),
    tool("get_epic", "Get an epic by public ID", epic_id=NUM),
])
def test_reading_something_public_is_not_sharing(t):
    assert not way_out(t), t
