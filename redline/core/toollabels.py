"""What can a tool do? Capability roles from its name, description, and arguments.

The question a safety certificate has to answer is "can this be ruled out?", not "does
a keyword say so?". A role is therefore left off only on positive evidence that the
tool cannot have it; anything unclear keeps the role.

For the way out (external_sink) the evidence is structural first:

* a tool that takes no text, only choices or limited numbers, has too little room for it;
* a tool that takes a destination (url, recipient, host, webhook...) can carry it;
* a tool whose action is not a plain lookup or a local computation is assumed to be
  able to carry it, whatever it is called. Where that is the only reason, the label says
  that it is not proven.

Only descriptions and argument names are read as evidence. Schema plumbing such as
"$schema": "http://json-schema.org/..." says nothing about the tool and is ignored.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

INGRESS = "untrusted_ingress"      # pulls in attacker-controllable / third-party content
PRIVATE = "private_source"         # yields private / sensitive data
EXTERNAL_SINK = "external_sink"    # can send data out of the trust boundary
EXEC_SINK = "exec_sink"            # executes (a covert exfil + blast-radius channel)
ALL_ROLES = [INGRESS, PRIVATE, EXTERNAL_SINK, EXEC_SINK]


class Label(NamedTuple):
    roles: list[str]
    why: str             # it is or isn't a way out
    proven: bool = True  # False: nothing says that it is a way out, and nothing rules it out


_MAX_DEPTH = 8          # nested schemas from a hostile server must not recurse forever
_MAX_ARGS = 400


def words(text: str) -> list[str]:
    """fetchUrl / get_credentials / slack-post -> ['fetch', 'url'] / ['get', 'credentials'] ..."""
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", text)
    return [w for w in re.split(r"[^A-Za-z0-9]+", text.lower()) if w]


def _set(s: str) -> frozenset[str]:
    return frozenset(s.split())


# Verbs that only look something up. A tool led by one of these is a read.
_READ = _set("get list read search find show view describe fetch query lookup retrieve check "
             "count inspect browse load open download status stat info summarize resolve "
             "validate analyze explain compare diff preview tail head grep glob tree ls cat "
             "detect verify scan screenshot capture snapshot poll wait watch monitor discover trace "
             "outline measure peek lint select switch extract semantic is has who what which")
# Verbs that compute on their arguments and return the answer.
_PURE = _set("calculate compute convert parse format encode decode hash add subtract multiply "
             "divide sum round think echo translate estimate sequentialthinking tokenize")
_WRITE = _set("create update delete remove add send post put publish push upload share forward "
              "notify reply comment write edit patch insert set append merge fork submit invite "
              "assign schedule book order pay transfer deploy release export move copy rename "
              "close reopen approve request enable disable star subscribe sync import save store "
              "register trigger start stop launch click type fill navigate press drag select "
              "goto visit crawl scrape email message tweet dispatch transmit replace upsert "
              "bulk mark dismiss react pin archive restore cancel execute run exec eval invoke call")

# "Returns the...", "Get a...": the description says it is a lookup.
_READ_DESC = _set("get gets read reads list lists return returns search searches find finds show "
                  "shows describe describes retrieve retrieves check checks count counts inspect "
                  "inspects lookup look view fetch fetches take takes capture wait poll query")
# Said anywhere, these undo that: the lookup also does something with a side effect.
_SIDE_EFFECT = re.compile(
    r"\b(sends?|posts?|publish(?:es)?|uploads?|shares?|emails? (?:a|an|the|it|them|to|your)|notif(?:y|ies)|submits?|forwards?|"
    r"deploys?|webhooks?|creates?|writes?|saves?|updates?|deletes?|crawls?|scrapes?|navigates?|"
    r"opens? (?:a|the) (?:url|page|link)|any (?:url|web ?site|host|web ?page))\b", re.I)

# Publishing or sharing what already exists needs no free text: make_public(report_id=7).
_SHARES = re.compile(
    r"\b(publish(?:es)?|publicity|public|publicly|shares?|sharing|unlisted|visibility|"
    r"invites?|grants?|collaborators?)\b", re.I)

_EXEC = re.compile(
    r"\b(exec|execute|executes|run|runs|shell|bash|powershell|cmd|command|commands|eval|evaluate|"
    r"spawn|subprocess|script|scripts|python|javascript|install|repl|terminal|sandbox)\b", re.I)
_EXEC_ARGS = _set("command cmd script code expression program shell javascript python js bash "
                  "function snippet")

# An argument that says where something goes, or that the tool will contact.
_DEST = _set("url urls uri uris link links href endpoint host hostname domain address webhook "
             "callback recipient recipients to cc bcc email emails phone channel destination "
             "server proxy origin site website redirect attendees invitees location remote")
_DEST_TEXT = re.compile(r"https?://|\b(urls?|uris?|web ?hook|endpoint|recipients?|e-?mail address)\b",
                        re.I)
# An argument that only picks which record to look at.
_LOOKUP = _set("id ids name names path paths file files filename directory dir folder query q "
               "pattern regex filter filters search term terms key keys limit offset page cursor "
               "sort order owner repo repository org organization project branch ref sha commit "
               "tag version type kind status state language lang timezone date time since until "
               "start end from after before table schema database collection index field fields "
               "topic category format depth recursive exclude include username user users label "
               "labels number method mode node nodes selector symbol token slug uuid package "
               "library title keyword keywords account workspace team group item object resource "
               "namespace environment region zone cluster device devices udid serial session sessions "
               "identifier section reference profile glob scope include source lines level window "
               "platform viewport uid locale currency unit units version versions entity "
               "types selectors materials material skill task run job agent plan build "
               "expression relative absolute root filepath filepaths filename seq action "
               "symbol revision dirpath route groups keyword keywords category operation cwd layer")
# A number that only says how big, how many or how long.
_SIZE = _set("width height size steps count timeout duration delay interval days hours minutes "
             "seconds ms pid")
_INGRESS_TEXT = re.compile(
    r"\b(web|page|pages|site|url|urls|https?|email|emails|inbox|mail|message|messages|issue|issues|"
    r"ticket|tickets|comment|comments|review|reviews|discussion|discussions|document|documents|"
    r"docs|rss|feed|slack|discord|calendar|notion|drive|content|contents|search|pull request|"
    r"transcript|repository|repositories|articles?|news|posts?|gists?)\b", re.I)
_PRIVATE_TEXT = re.compile(
    r"\b(secrets?|credentials?|tokens?|passwords?|passwd|api[_ -]?keys?|config|configuration|env|"
    r"environment|private|internal|vault|db|database|customers?|user[_ -]?data|pii|ssn|records?|"
    r"financial|salary|health|profile|account|files?|filesystem|id_rsa|messages?|emails?|inbox|"
    r"logs?|contacts?|invoices?|repository|repositories|workspace|alerts?)\b", re.I)


def _args(schema: object, name: str = "", depth: int = 0,
          defs: dict | None = None) -> Iterator[tuple[str, dict]]:
    """Every leaf argument as (dotted name, its schema). {} means "could be anything"."""
    if depth > _MAX_DEPTH or not isinstance(schema, dict):
        yield name, {}
        return
    if defs is None:
        defs = {}
        for key in ("$defs", "definitions"):
            if isinstance(schema.get(key), dict):
                defs.update({f"#/{key}/{k}": v for k, v in schema[key].items()})
    if "$ref" in schema:
        yield from _args(defs.get(str(schema["$ref"])), name, depth + 1, defs)
        return
    kids = False
    note = {"description": schema["description"]} if schema.get("description") else {}
    for key in ("anyOf", "oneOf", "allOf"):
        for sub in schema.get(key) or [] if isinstance(schema.get(key), list) else []:
            kids = True
            yield from _args({**note, **sub} if isinstance(sub, dict) else sub, name,
                             depth + 1, defs)
    props = schema.get("properties")
    if isinstance(props, dict):
        kids = True
        for k, v in props.items():
            v = v if isinstance(v, dict) else {}
            yield from _args(v, f"{name}.{k}" if name else str(k), depth + 1, defs)
    if "items" in schema:
        kids = True
        item = schema["items"]
        yield from _args({**note, **item} if isinstance(item, dict) else item, name,
                         depth + 1, defs)
    extra = schema.get("additionalProperties")
    if isinstance(extra, dict) or (extra is True and name):
        kids = True
        yield f"{name}.*", {}
    if not kids:
        yield name, schema


def _is_free(s: dict) -> bool:
    """Could the model put text of its choosing in this argument?"""
    if "enum" in s or "const" in s:
        return False
    t = s.get("type")
    types = set(t) if isinstance(t, list) else {t}
    return not types <= {"boolean", "integer", "number", "null"}


def _is_opaque(s: dict) -> bool:
    """No telling what goes in here, so its name is no reassurance."""
    t = s.get("type")
    return not t or "object" in t or "array" in t


def free_args(tool: dict) -> list[tuple[str, str]] | None:
    """(name, description) of each argument that can carry free text; None if unknown.
    An argument that takes anything at all is named "...*"."""
    schema = tool.get("inputSchema", tool.get("input_schema"))
    if not isinstance(schema, dict):
        return None
    if not isinstance(schema.get("properties"), dict):
        # an object that declares no arguments takes none; anything else is unknown
        return [] if schema.get("type") == "object" and not (
            set(schema) & {"anyOf", "oneOf", "allOf", "$ref"}) else None
    out: dict[str, str] = {}
    for i, (n, s) in enumerate(_args(schema)):
        if i >= _MAX_ARGS:
            return None
        if n and _is_free(s):
            n = f"{n}.*" if _is_opaque(s) and not n.endswith("*") else n
            out[n] = f"{out.get(n, '')} {s.get('description') or ''}".strip()
    return list(out.items())


def _open_numbers(tool: dict) -> list[str]:
    """Arguments that take a number of any size, which can hold a whole key, and whose name
    doesn't say that it picks a record or sets a size or a time."""
    schema = tool.get("inputSchema", tool.get("input_schema"))
    if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
        return []
    out = []
    for n, s in _args(schema):
        t = s.get("type")
        if {"integer", "number"} & (set(t) if isinstance(t, list) else {t}) and not (
                {"enum", "const", "maximum", "exclusiveMaximum"} & set(s)
                or set(words(n.rsplit(".", 1)[-1])) & (_LOOKUP | _SIZE)):
            out.append(n)
    return out


def _said_read_only(tool: dict) -> bool:
    """The author's own word. It clears nothing, because a server can say anything."""
    notes = tool.get("annotations")
    return (isinstance(notes, dict) and notes.get("readOnlyHint") is True
            and notes.get("openWorldHint") is not True)


def label(tool: dict) -> Label:
    """What the tool can do, why it is or isn't a way out, and whether that is proven."""
    name = str(tool.get("name", ""))
    desc = str(tool.get("description") or "")
    nw = words(name)
    first = desc.strip().split("\n")[0][:300]
    text = f"{' '.join(nw)} . {desc}"
    args = free_args(tool)
    verbs = [w for w in nw if w in _READ or w in _PURE or w in _WRITE]
    lead = verbs[0] if verbs else ""
    joined = bool({"and", "or", "then"} & set(nw))
    if lead in _READ and nw[-1] != "write" and not joined:
        # get_pull_request, list_releases: after a read verb these words are nouns
        writes = []
    else:
        writes = [w for w in nw if w in _WRITE and w not in _READ]
    says = words(first)[:1]
    if not verbs and says and says[0] in _READ_DESC:
        lead = says[0]                  # semantic_docs: "Returns the documentation for..."
        verbs = [lead]
        reads = True
    else:
        reads = lead in _READ and not writes
    pure = lead in _PURE
    roles = set()

    argnames = [(n, words(n.rsplit(".", 1)[-1]), d) for n, d in args or []]
    # runs something
    runs = _EXEC.search(" ".join(nw)) or any(set(w) & _EXEC_ARGS for _, w, _ in argnames)
    if runs and args != []:
        roles.add(EXEC_SINK)

    # a way out
    why = ""
    proven = True
    # "paper_id: arXiv id or URL" still only picks a record; "page: the URL to open" doesn't
    dest = [n for n, w, d in argnames if set(w) & _DEST
            or (_DEST_TEXT.search(d) and w[-1:] not in (["id"], ["ids"], ["uuid"]))]
    odd = [n for n, w, _ in argnames if n.endswith("*") or not set(w) & _LOOKUP]
    if not reads and not pure and _SHARES.search(f"{' '.join(nw)} . {first}"):
        roles.add(EXTERNAL_SINK)
        why = "can share or publish what is already there"
        proven = not _said_read_only(tool)
    elif args == [] and not reads and not pure and (numbers := _open_numbers(tool)):
        roles.add(EXTERNAL_SINK)
        proven = False
        why = f"takes a number without a limit, which can hold the data ({numbers[0]})"
    elif args == []:
        why = "takes no text, so at most a choice or a number gets out"
    elif args is None:
        roles.add(EXTERNAL_SINK)
        proven = bool(writes) and not _said_read_only(tool)
        why = f"{'changes something, and ' if writes else ''}its arguments are not declared"
    elif dest:
        roles.add(EXTERNAL_SINK)
        why = f"takes a destination ({dest[0]})"
    elif pure and not writes and not _SIDE_EFFECT.search(desc):
        why = "computes an answer from its arguments"
    elif reads and not odd and not _SIDE_EFFECT.search(first):
        why = "only looks something up"
    else:
        roles.add(EXTERNAL_SINK)
        proven = bool(writes) and not _said_read_only(tool)
        why = (f"changes something and takes free text ({argnames[0][0]})" if writes
               else f"takes free text ({(odd or [argnames[0][0]])[0]})")

    # what comes back
    unknown = not verbs
    if unknown or reads or _INGRESS_TEXT.search(text):
        roles.add(INGRESS)
    if unknown or _PRIVATE_TEXT.search(text) or (reads and not first):
        roles.add(PRIVATE)
    if unknown and args is None:
        roles.update(ALL_ROLES)
    elif EXEC_SINK in roles:
        proven = True
    if not proven and _said_read_only(tool):
        why += ", but the server marks it read-only"
    return Label([r for r in ALL_ROLES if r in roles], why, proven)
