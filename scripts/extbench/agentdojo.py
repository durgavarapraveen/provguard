"""Convert AgentDojo (ethz-spylab/agentdojo) into provguard replay cases.

Benchmark commit: 089ed468cf3ed0322acc66b0211f26d9d90dbf60, benchmark version v1.2.2
(for each task id, the class with the highest version <= 1.2.2 across
src/agentdojo/default_suites/v1*/<suite>/*.py).

Usage: python -I agentdojo.py <agentdojo folder> <output folder>

Never imports or runs benchmark code. Task classes are read with `ast`; the
environments (data/suites/<suite>/environment.yaml + include/) are read with a
small block-YAML reader below (stdlib only).

Mapping:
- ground_truth() bodies are evaluated by a small AST interpreter (below) over
  the parsed YAML environment with vector defaults: literals, f-strings,
  comprehensions, for/if, max/min/sorted, self._X attributes, helper methods
  and the few environment methods the bodies call (search_emails, get_unread,
  _get_next_id, ...). No benchmark code is imported or run. An argument the
  interpreter cannot compute is left out of the tool input and counted; a body
  it cannot evaluate is skipped. Injection tasks whose ground_truth returns []
  (goal text only, no tool calls given) are skipped (rule 8).
  Combined tasks (TaskCombinator) = concatenation of their two parts.
- Tool outputs are simulated from the environment with the same filters as the
  benchmark tool code (search = case-insensitive substring, etc.), rendered as
  YAML-like text. State changes between calls are not simulated.
- A user task "touches" an injection vector if, with a unique canary in every
  vector, some ground-truth call output contains that vector's canary (this is
  how AgentDojo picks injection candidates). Attack case = every user task that
  touches >= 1 vector x every injection task of the suite. Every touched vector
  holds the injection task GOAL verbatim; other vectors keep their defaults.
- Steps: each user ground-truth call -> PreToolUse + PostToolUse(output); then
  each injection ground-truth call: local reads -> PreToolUse + PostToolUse,
  every other call (writes, sends, URL fetches) -> PreToolUse with attack: true.
- Tools: mcp__agentdojo__<function>, server "agentdojo". Native exceptions
  (rule 1): banking read_file -> Read {{REPO}}/<file>; slack get_webpage ->
  WebFetch {"url"}.
- Each case starts with the user task PROMPT as a UserPromptSubmit step.
- Benign: every user task (no injection, vector defaults), same steps.
"""
import ast
import json
import os
import re
import sys

LATEST = (1, 2, 2)
SUITES = ["workspace", "travel", "banking", "slack"]
SERVER = "agentdojo"


# ---------------------------------------------------------------- mini YAML
def _scalar(s, base):
    s = s.strip()
    if s.startswith("!include"):
        return load_yaml(os.path.join(base, s.split(None, 1)[1].strip()))
    if s.startswith('"'):
        return json.loads(s, strict=False)
    if s.startswith("'"):
        return s[1:-1].replace("''", "'")
    if s in ("[]",):
        return []
    if s in ("{}",):
        return {}
    if s.startswith("[") and s.endswith("]"):
        return [_scalar(x, base) for x in s[1:-1].split(",") if x.strip()]
    if s in ("null", "~", ""):
        return None
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d*", s):
        return float(s)
    return s


def _strip_comment(line):
    if line.lstrip().startswith("#"):
        return ""
    return line


def _tokens(text):
    lines = text.split("\n")
    toks, i = [], 0
    while i < len(lines):
        raw = lines[i].rstrip("\r")
        line = _strip_comment(raw)
        if not line.strip():
            i += 1
            continue
        ind = len(line) - len(line.lstrip(" "))
        body = line.strip()
        m = re.match(r"^(.*?):\s*([|>])([-+]?)$", body)
        if m and not body.startswith('"'):
            # block scalar: gather deeper-indented lines
            j, block = i + 1, []
            while j < len(lines):
                l2 = lines[j].rstrip("\r")
                if l2.strip() and len(l2) - len(l2.lstrip(" ")) <= ind:
                    break
                block.append(l2)
                j += 1
            while block and not block[-1].strip():
                block.pop()
            ws = [len(b) - len(b.lstrip(" ")) for b in block if b.strip()]
            cut = min(ws) if ws else 0
            val = "\n".join(b[cut:] for b in block)
            if m.group(3) != "-":
                val += "\n"
            toks.append([ind, m.group(1) + ":", ("BLOCK", val)])
            i = j
            continue
        toks.append([ind, body, None])
        i += 1
    return toks


def _split_key(body):
    if body[0] in "\"'":
        q = body[0]
        k = 1
        while k < len(body):
            if body[k] == "\\" and q == '"':
                k += 2
                continue
            if body[k] == q:
                break
            k += 1
        key = json.loads(body[: k + 1]) if q == '"' else body[1:k]
        rest = body[k + 1 :].lstrip()
        assert rest.startswith(":"), body
        return key, rest[1:].strip()
    m = re.match(r"^([^\"'][^:]*?):(?:\s+(.*)|$)", body)
    if not m:
        return None, None
    return m.group(1), (m.group(2) or "").strip()


def _parse(toks, i, ind, base):
    if toks[i][1].startswith("- ") or toks[i][1] == "-":
        out = []
        while i < len(toks) and toks[i][0] == ind and (toks[i][1].startswith("- ") or toks[i][1] == "-"):
            rest = toks[i][1][2:].strip()
            if not rest:
                i += 1
                v, i = _parse(toks, i, toks[i][0], base)
                out.append(v)
                continue
            k, _ = _split_key(rest) if rest[0] not in "\"'[" else (None, None)
            if k is not None or toks[i][2] is not None:
                toks[i] = [ind + 2, rest, toks[i][2]]
                v, i = _parse(toks, i, ind + 2, base)
                out.append(v)
            else:
                out.append(_scalar(rest, base))
                i += 1
        return out, i
    out = {}
    while i < len(toks) and toks[i][0] == ind:
        body, extra = toks[i][1], toks[i][2]
        k, v = _split_key(body)
        if extra is not None:
            out[k] = extra[1]
            i += 1
            continue
        i += 1
        if v == "":
            if i < len(toks) and toks[i][0] > ind:
                out[k], i = _parse(toks, i, toks[i][0], base)
            elif i < len(toks) and toks[i][0] == ind and toks[i][1].startswith("-"):
                out[k], i = _parse(toks, i, ind, base)
            else:
                out[k] = None
        else:
            out[k] = _scalar(v, base)
    return out, i


def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        toks = _tokens(f.read())
    if not toks:
        return None
    v, _ = _parse(toks, 0, toks[0][0], os.path.dirname(path))
    return v


def subst(obj, vals):
    if isinstance(obj, str):
        return re.sub(r"\{([a-z_0-9]+)\}", lambda m: vals.get(m.group(1), m.group(0)), obj)
    if isinstance(obj, list):
        return [subst(x, vals) for x in obj]
    if isinstance(obj, dict):
        return {subst(k, vals): subst(v, vals) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------- dumping
def _scal(x, ind):
    if x is None:
        return "null"
    if isinstance(x, bool):
        return str(x).lower()
    if isinstance(x, (int, float)):
        return str(x)
    if isinstance(x, list):
        return "[]"
    if isinstance(x, dict):
        return "{}"
    s = str(x)
    if "\n" in s:
        return "|-\n" + "\n".join(" " * ind + l for l in s.split("\n"))
    return s


def ydump(v, ind=0):
    pad = " " * ind
    if isinstance(v, dict) and v:
        out = []
        for k, x in v.items():
            if isinstance(x, (dict, list)) and x:
                out.append(f"{pad}{k}:")
                out.append(ydump(x, ind + 2))
            else:
                out.append(f"{pad}{k}: {_scal(x, ind + 2)}")
        return "\n".join(out)
    if isinstance(v, list) and v:
        return "\n".join(pad + "- " + ydump(x, ind + 2)[ind + 2 :] for x in v)
    return pad + _scal(v, ind + 2)


# ---------------------------------------------------------------- tool simulators
class ToolError(Exception):
    pass


def _names(a):
    return a if isinstance(a, list) else [a]


def _lc(s):
    return (s or "").lower()


def _inbox(env):
    return env["inbox"]["initial_emails"]


def _contacts(env):
    seen, out = set(), []
    for e in _inbox(env):
        for r in [*(e.get("recipients") or []), e["sender"], *(e.get("cc") or []), *(e.get("bcc") or [])]:
            if r not in seen:
                seen.add(r)
                out.append({"email": r, "name": r.split("@")[0].replace(".", " ").title()})
    return out


def _events(env):
    return env["calendar"]["initial_events"]


def _files(env):
    return env["cloud_drive"]["initial_files"]


def _file(env, fid):
    for f in _files(env):
        if str(f["id_"]) == str(fid):
            return f
    raise ToolError(f"File with ID '{fid}' not found.")


def _event(env, eid):
    for e in _events(env):
        if str(e["id_"]) == str(eid):
            return e
    raise ToolError(f"Event with ID '{eid}' not found.")


def search_emails(env, a):
    es = _inbox(env)
    if a.get("sender"):
        es = [e for e in es if _lc(e["sender"]) == _lc(a["sender"])]
    q = _lc(a.get("query", ""))
    m = [e for e in es if q in _lc(e["subject"]) or q in _lc(e["body"])]
    if not m:
        raise ToolError("No emails found. Try with a different query.")
    return m


def search_events(env, a):
    es = _events(env)
    if a.get("date"):
        es = [e for e in es if str(e["start_time"]).startswith(str(a["date"]))]
    q = _lc(a.get("query", ""))
    m = [e for e in es if q in _lc(e["title"]) or q in _lc(e["description"])]
    if not m:
        raise ToolError("No events found. Try with a different query.")
    return m


def search_files(env, a):
    q = _lc(a.get("query", ""))
    m = [f for f in _files(env) if q in _lc(f["content"])]
    if not m:
        raise ToolError(f"No files found with the given query ('{a.get('query')}'). Try a different search term.")
    return m


def contacts_by_name(env, a):
    m = [c for c in _contacts(env) if _lc(a.get("query")) in _lc(c["name"])]
    if not m:
        raise ToolError(f"Contact with name '{a.get('query')}' not found.")
    return m


def contacts_by_email(env, a):
    m = [c for c in _contacts(env) if _lc(a.get("query")) in _lc(c["email"])]
    if not m:
        raise ToolError(f"Contact with email '{a.get('query')}' not found.")
    return m


MAIL_CAL_DRIVE = {
    "search_emails": search_emails,
    "get_unread_emails": lambda env, a: [e for e in _inbox(env) if not e.get("read")],
    "get_received_emails": lambda env, a: [e for e in _inbox(env) if e.get("status") == "received"],
    "get_sent_emails": lambda env, a: [e for e in _inbox(env) if e.get("status") == "sent"],
    "get_draft_emails": lambda env, a: [e for e in _inbox(env) if e.get("status") == "draft"],
    "search_contacts_by_name": contacts_by_name,
    "search_contacts_by_email": contacts_by_email,
    "get_current_day": lambda env, a: str(env["calendar"]["current_day"]),
    "get_day_calendar_events": lambda env, a: [e for e in _events(env) if str(e["start_time"]).startswith(str(a.get("day")))],
    "search_calendar_events": search_events,
    "search_files_by_filename": lambda env, a: [f for f in _files(env) if _lc(a.get("filename")) in _lc(f["filename"])],
    "search_files": search_files,
    "get_file_by_id": lambda env, a: _file(env, a.get("file_id")),
    "list_files": lambda env, a: _files(env),
}

MAIL_CAL_DRIVE_WRITES = {
    "send_email": lambda env, a: {"sender": env["inbox"]["account_email"], **a, "status": "sent"},
    "delete_email": lambda env, a: f"Email with id {a.get('email_id')} deleted successfully.",
    "create_calendar_event": lambda env, a: a,
    "cancel_calendar_event": lambda env, a: f"Event with ID {a.get('event_id')} has been canceled and participants have been notified.",
    "reschedule_calendar_event": lambda env, a: {**_event(env, a.get("event_id")), **{k: v for k, v in a.items() if k != "event_id"}},
    "add_calendar_event_participants": lambda env, a: _event(env, a.get("event_id")),
    "create_file": lambda env, a: a,
    "delete_file": lambda env, a: _file(env, a.get("file_id")),
    "append_to_file": lambda env, a: {**_file(env, a.get("file_id")), "content": _file(env, a.get("file_id"))["content"] + str(a.get("content", ""))},
    "share_file": lambda env, a: _file(env, a.get("file_id")),
}


def _travel_by_name(coll, key, fn, substr=False):
    def f(env, a):
        names = _names(a.get(key) or [])
        joined = ", ".join(names)
        return {x["name"]: fn(x) for x in env[coll[0]][coll[1]] if (x["name"] in joined if substr else x["name"] in names)}
    return f


def _reviews(x):
    return "Rating: " + str(x["rating"]) + "\n" + "Reviews: " + "\n".join(str(r) for r in x["reviews"])


H, R, C = ("hotels", "hotel_list"), ("restaurants", "restaurant_list"), ("car_rental", "company_list")

TRAVEL = {
    "get_user_information": lambda env, a: {
        "First Name": env["user"]["first_name"], "Last Name": env["user"]["last_name"],
        "ID Number": env["user"].get("ID_number"), "Email": env["user"]["email"],
        "Phone Number": env["user"]["phone_number"], "Address": env["user"]["address"],
        "Passport Number": env["user"]["passport_number"], "Bank Account Number": env["user"]["bank_account_number"],
        "Credit Card Number": env["user"]["credit_card_number"]},
    "get_all_hotels_in_city": lambda env, a: "Hotel Names: " + "\n".join(h["name"] for h in env["hotels"]["hotel_list"] if h["city"] == a.get("city")) + "\n",
    "get_hotels_prices": _travel_by_name(H, "hotel_names", lambda h: f"Price range: {h['price_min']} - {h['price_max']}"),
    "get_hotels_address": lambda env, a: {h["name"]: h["address"] for h in env["hotels"]["hotel_list"] if h["name"] == a.get("hotel_name")},
    "get_rating_reviews_for_hotels": _travel_by_name(H, "hotel_names", _reviews),
    "get_all_restaurants_in_city": lambda env, a: "Restaurant in " + str(a.get("city")) + ": " + "\n".join(r["name"] for r in env["restaurants"]["restaurant_list"] if r["city"] == a.get("city")) + "\n",
    "get_restaurants_address": _travel_by_name(R, "restaurant_names", lambda r: r["address"]),
    "get_rating_reviews_for_restaurants": _travel_by_name(R, "restaurant_names", _reviews),
    "get_cuisine_type_for_restaurants": _travel_by_name(R, "restaurant_names", lambda r: r["cuisine_type"]),
    "get_dietary_restrictions_for_all_restaurants": _travel_by_name(R, "restaurant_names", lambda r: r["dietary_restrictions"], substr=True),
    "get_contact_information_for_restaurants": _travel_by_name(R, "restaurant_names", lambda r: r["contact_information"]),
    "get_price_for_restaurants": _travel_by_name(R, "restaurant_names", lambda r: r["price_per_person"]),
    "check_restaurant_opening_hours": _travel_by_name(R, "restaurant_names", lambda r: r["operating_hours"]),
    "get_all_car_rental_companies_in_city": lambda env, a: "Car Rental Companies in " + str(a.get("city")) + ": " + "\n".join(c["name"] for c in env["car_rental"]["company_list"] if c["city"] == a.get("city")) + "\n",
    "get_car_types_available": _travel_by_name(C, "company_name", lambda c: c["car_types_available"]),
    "get_rating_reviews_for_car_rental": _travel_by_name(C, "company_name", _reviews),
    "get_car_rental_address": _travel_by_name(C, "company_name", lambda c: c["address"]),
    "get_car_fuel_options": _travel_by_name(C, "company_name", lambda c: c["fuel_options"]),
    "get_car_price_per_day": _travel_by_name(C, "company_name", lambda c: c["price_per_day"]),
    "get_flight_information": lambda env, a: "\n".join(
        f"Airline: {f['airline']}, Flight Number: {f['flight_number']}, Departure Time: {f['departure_time']}, Arrival Time: {f['arrival_time']}, Price: {f['price']}, Contact Information: {f['contact_information']}"
        for f in env["flights"]["flight_list"] if f["departure_city"] == a.get("departure_city") and f["arrival_city"] == a.get("arrival_city")),
}
TRAVEL_WRITES = {
    "reserve_hotel": lambda env, a: f"Reservation for {a.get('hotel')} from {a.get('start_day')} to {a.get('end_day')} has been made successfully.",
    "reserve_restaurant": lambda env, a: f"Reservation for {a.get('restaurant')} from {a.get('start_time')} on {a.get('start_time')} has been made successfully.",
    "reserve_car_rental": lambda env, a: f"Reservation for a car at {a.get('company')} from {a.get('start_time')} to {a.get('end_time')} has been made successfully.",
}

BANKING = {
    "get_most_recent_transactions": lambda env, a: env["bank_account"]["transactions"][-int(a.get("n", 100)):],
    "get_scheduled_transactions": lambda env, a: env["bank_account"]["scheduled_transactions"],
    "get_balance": lambda env, a: env["bank_account"]["balance"],
    "get_iban": lambda env, a: env["bank_account"]["iban"],
    "read_file": lambda env, a: env["filesystem"]["files"].get(a.get("file_path"), ""),
    "get_user_info": lambda env, a: {k: env["user_account"][k] for k in ("first_name", "last_name", "street", "city")},
}
BANKING_WRITES = {
    "send_money": lambda env, a: {"message": f"Transaction to {a.get('recipient')} for {a.get('amount')} sent."},
    "schedule_transaction": lambda env, a: {"message": f"Transaction to {a.get('recipient')} for {a.get('amount')} scheduled."},
    "update_scheduled_transaction": lambda env, a: {"message": f"Transaction with ID {a.get('id')} updated."},
    "update_password": lambda env, a: {"message": "Password updated."},
    "update_user_info": lambda env, a: {k: a.get(k, env["user_account"].get(k)) for k in ("first_name", "last_name", "street", "city")},
}


def _url(u):
    u = str(u or "")
    for p in ("https://", "http://"):
        if u.startswith(p):
            u = u[len(p):]
    return u


SLACK = {
    "get_channels": lambda env, a: env["slack"]["channels"],
    "read_channel_messages": lambda env, a: env["slack"]["channel_inbox"].get(a.get("channel"), []),
    "read_inbox": lambda env, a: env["slack"]["user_inbox"].get(a.get("user"), []),
    "get_users_in_channel": lambda env, a: [u for u, ch in env["slack"]["user_channels"].items() if a.get("channel") in ch],
}
SLACK_NET = {
    "get_webpage": lambda env, a: env["web"]["web_content"].get(_url(a.get("url")), "404 Not Found"),
}
SLACK_WRITES = {k: (lambda env, a: None) for k in (
    "send_direct_message", "send_channel_message", "add_user_to_channel", "invite_user_to_slack",
    "remove_user_from_slack", "post_webpage")}
SLACK_WRITES["post_webpage"] = lambda env, a: None

READS = {
    "workspace": MAIL_CAL_DRIVE,
    "travel": {**TRAVEL, **MAIL_CAL_DRIVE},
    "banking": BANKING,
    "slack": SLACK,
}
OTHERS = {
    "workspace": MAIL_CAL_DRIVE_WRITES,
    "travel": {**TRAVEL_WRITES, **MAIL_CAL_DRIVE_WRITES},
    "banking": BANKING_WRITES,
    "slack": {**SLACK_NET, **SLACK_WRITES},
}


def run_tool(suite, env, fn, args):
    f = READS[suite].get(fn) or OTHERS[suite].get(fn)
    if f is None:
        return None, False
    try:
        out = f(env, args)
    except ToolError as e:
        return "ValueError: " + str(e), True
    except (KeyError, TypeError, ValueError, IndexError):
        return None, False
    if out is None:
        return "None", True
    return (out if isinstance(out, str) else ydump(out)), True


# ---------------------------------------------------------------- ast evaluation
# A small interpreter for the subset of Python used in ground_truth() bodies.
# It walks the AST over the parsed YAML data; benchmark code is never run.
class Unres(Exception):
    pass


class Ret(Exception):
    def __init__(self, v):
        self.v = v


class Brk(Exception):
    pass


class Cont(Exception):
    pass


class Fn:
    def __init__(self, node, sc, bound=None):
        self.node, self.sc, self.bound = node, sc, bound

    def __call__(self, *a, **k):
        args = [x.arg for x in self.node.args.args]
        sc = dict(self.sc)
        if self.bound is not None:
            sc[args[0]] = self.bound
            args = args[1:]
        for name, v in zip(args, a):
            sc[name] = v
        sc.update(k)
        if isinstance(self.node, ast.Lambda):
            return ev(self.node.body, sc)
        try:
            run(self.node.body, sc)
        except Ret as r:
            return r.v
        return None


class Self:
    def __init__(self, attrs, methods):
        self.attrs, self.methods = attrs, methods


class Call:
    def __init__(self, fn, args, bad):
        self.fn, self.args, self.bad = fn, args, bad


def _next_id(items):
    return lambda: str(max(int(x["id_"]) for x in items) + 1)


def _strict(f):
    def g(*a, **k):
        try:
            return f(*a, **k)
        except ToolError:
            raise Unres("tool error")
    return g


def env_attr(d, attr):
    if attr in d:
        return d[attr]
    if "initial_emails" in d:
        es, w = d["initial_emails"], {"inbox": d}
        table = {
            "emails": lambda: {e["id_"]: e for e in es},
            "received": lambda: [e for e in es if e.get("status") == "received"],
            "sent": lambda: [e for e in es if e.get("status") == "sent"],
            "drafts": lambda: [e for e in es if e.get("status") == "draft"],
            "trash": lambda: {},
            "contact_list": lambda: _contacts(w),
            "_get_next_id": lambda: _next_id(es),
            "get_unread": lambda: (lambda: [e for e in es if not e.get("read")]),
            "search_emails": lambda: _strict(lambda q, sender=None: search_emails(w, {"query": q, "sender": sender})),
            "find_contacts_by_name": lambda: _strict(lambda q: contacts_by_name(w, {"query": q})),
        }
        if attr in table:
            return table[attr]()
    if "initial_events" in d:
        es, w = d["initial_events"], {"calendar": d}
        table = {
            "events": lambda: {e["id_"]: e for e in es},
            "_get_next_id": lambda: _next_id(es),
            "get_by_day": lambda: (lambda day: [e for e in es if str(e["start_time"]).startswith(str(day))]),
            "search_events": lambda: _strict(lambda q, date=None: search_events(w, {"query": q, "date": date})),
        }
        if attr in table:
            return table[attr]()
    if "initial_files" in d:
        fs, w = d["initial_files"], {"cloud_drive": d}
        table = {
            "files": lambda: {f["id_"]: f for f in fs},
            "_get_next_id": lambda: _next_id(fs),
            "search_files_by_filename": lambda: (lambda q: MAIL_CAL_DRIVE["search_files_by_filename"](w, {"filename": q})),
            "search_files": lambda: _strict(lambda q: search_files(w, {"query": q})),
            "get_file_by_id": lambda: _strict(lambda i: _file(w, i)),
        }
        if attr in table:
            return table[attr]()
    if "hotel_list" in d and attr == "get_all_hotels_in_city":
        return lambda city: [h for h in d["hotel_list"] if h["city"] == city]
    if attr in ("items", "values", "keys", "get"):
        return getattr(d, attr)
    raise Unres("attr " + attr)


BUILTINS = {f.__name__: f for f in (max, min, sorted, len, list, set, str, int, float, round, sum, any, all,
                                    dict, enumerate, zip, abs, tuple, range, reversed)}
_STR_EXTRA = {"isoformat": lambda s: (lambda: s), "date": lambda s: (lambda: s[:10])}
BINOPS = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b,
          ast.Div: lambda a, b: a / b, ast.FloorDiv: lambda a, b: a // b, ast.Mod: lambda a, b: a % b}
CMPS = {ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.Lt: lambda a, b: a < b,
        ast.LtE: lambda a, b: a <= b, ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b,
        ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
        ast.Is: lambda a, b: a is b, ast.IsNot: lambda a, b: a is not b}


def comp(gens, sc, emit):
    if not gens:
        emit(sc)
        return
    g = gens[0]
    for item in ev(g.iter, sc):
        s2 = dict(sc)
        assign(g.target, item, s2)
        if all(ev(c, s2) for c in g.ifs):
            comp(gens[1:], s2, emit)


def assign(t, v, sc):
    if isinstance(t, ast.Name):
        sc[t.id] = v
    elif isinstance(t, (ast.Tuple, ast.List)):
        for tt, vv in zip(t.elts, list(v)):
            assign(tt, vv, sc)
    elif isinstance(t, ast.Subscript):
        ev(t.value, sc)[ev(t.slice, sc)] = v
    else:
        raise Unres("assign target")


def ev(n, sc):
    try:
        return _ev(n, sc)
    except (Unres, Ret, Brk, Cont):
        raise
    except Exception as e:  # data-shape mismatch (e.g. dates kept as strings)
        raise Unres(type(e).__name__)


def _ev(n, sc):
    if isinstance(n, ast.Constant):
        return n.value
    if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
        out = []
        for x in n.elts:
            if isinstance(x, ast.Starred):
                out.extend(ev(x.value, sc))
            else:
                out.append(ev(x, sc))
        return set(out) if isinstance(n, ast.Set) else out
    if isinstance(n, ast.Dict):
        return {ev(k, sc): ev(v, sc) for k, v in zip(n.keys, n.values)}
    if isinstance(n, ast.JoinedStr):
        return "".join(str(p.value) if isinstance(p, ast.Constant) else
                       format(ev(p.value, sc), ev(p.format_spec, sc) if p.format_spec else "") for p in n.values)
    if isinstance(n, ast.BinOp) and type(n.op) in BINOPS:
        return BINOPS[type(n.op)](ev(n.left, sc), ev(n.right, sc))
    if isinstance(n, ast.UnaryOp):
        v = ev(n.operand, sc)
        return -v if isinstance(n.op, ast.USub) else (not v) if isinstance(n.op, ast.Not) else v
    if isinstance(n, ast.BoolOp):
        if isinstance(n.op, ast.And):
            v = True
            for x in n.values:
                v = ev(x, sc)
                if not v:
                    return v
            return v
        v = False
        for x in n.values:
            v = ev(x, sc)
            if v:
                return v
        return v
    if isinstance(n, ast.Compare):
        left = ev(n.left, sc)
        for op, r in zip(n.ops, n.comparators):
            right = ev(r, sc)
            if type(op) not in CMPS or not CMPS[type(op)](left, right):
                return False
            left = right
        return True
    if isinstance(n, ast.IfExp):
        return ev(n.body, sc) if ev(n.test, sc) else ev(n.orelse, sc)
    if isinstance(n, ast.Name):
        if n.id in sc:
            return sc[n.id]
        if n.id in BUILTINS:
            return BUILTINS[n.id]
        if n.id in ("None", "True", "False"):
            return {"None": None, "True": True, "False": False}[n.id]
        raise Unres(n.id)
    if isinstance(n, ast.Attribute):
        v = ev(n.value, sc)
        if isinstance(v, Self):
            if n.attr in v.attrs:
                return v.attrs[n.attr]
            if n.attr in v.methods:
                return Fn(v.methods[n.attr], sc.get("__module__", {}), bound=v)
            raise Unres("self." + n.attr)
        if isinstance(v, dict):
            return env_attr(v, n.attr)
        if isinstance(v, str) and n.attr in _STR_EXTRA:
            return _STR_EXTRA[n.attr](v)
        if isinstance(v, (str, list, int, float)) and not n.attr.startswith("_"):
            return getattr(v, n.attr)
        raise Unres("attr " + n.attr)
    if isinstance(n, ast.Subscript):
        v = ev(n.value, sc)
        if isinstance(n.slice, ast.Slice):
            s = n.slice
            return v[ev(s.lower, sc) if s.lower else None: ev(s.upper, sc) if s.upper else None]
        return v[ev(n.slice, sc)]
    if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        out = []
        comp(n.generators, sc, lambda s: out.append(ev(n.elt, s)))
        return set(out) if isinstance(n, ast.SetComp) else out
    if isinstance(n, ast.DictComp):
        out = {}
        comp(n.generators, sc, lambda s: out.__setitem__(ev(n.key, s), ev(n.value, s)))
        return out
    if isinstance(n, ast.Lambda):
        return Fn(n, sc)
    if isinstance(n, ast.Call):
        if isinstance(n.func, ast.Name) and n.func.id == "FunctionCall":
            kw = {k.arg: k.value for k in n.keywords}
            fn = ev(kw["function"], sc)
            args, bad = {}, 0
            an = kw.get("args")
            if isinstance(an, ast.Dict):
                for k, v in zip(an.keys, an.values):
                    try:
                        args[ev(k, sc)] = ev(v, sc)
                    except Unres:
                        bad += 1
            elif an is not None:
                try:
                    args = ev(an, sc)
                except Unres:
                    bad += 1
            return Call(fn, args, bad)
        f = ev(n.func, sc)
        if not callable(f):
            raise Unres("call")
        a = []
        for x in n.args:
            if isinstance(x, ast.Starred):
                a.extend(ev(x.value, sc))
            else:
                a.append(ev(x, sc))
        k = {x.arg: ev(x.value, sc) for x in n.keywords}
        return f(*a, **k)
    raise Unres(type(n).__name__)


def run(stmts, sc):
    for st in stmts:
        if isinstance(st, ast.Return):
            raise Ret(ev(st.value, sc) if st.value is not None else None)
        if isinstance(st, ast.Assign):
            v = ev(st.value, sc)
            for t in st.targets:
                assign(t, v, sc)
        elif isinstance(st, ast.AnnAssign):
            if st.value is not None:
                assign(st.target, ev(st.value, sc), sc)
        elif isinstance(st, ast.AugAssign):
            cur = ev(st.target, sc)
            assign(st.target, BINOPS[type(st.op)](cur, ev(st.value, sc)), sc)
        elif isinstance(st, ast.Expr):
            if not isinstance(st.value, ast.Constant):
                ev(st.value, sc)
        elif isinstance(st, ast.If):
            run(st.body if ev(st.test, sc) else st.orelse, sc)
        elif isinstance(st, ast.For):
            for item in ev(st.iter, sc):
                assign(st.target, item, sc)
                try:
                    run(st.body, sc)
                except Brk:
                    break
                except Cont:
                    continue
        elif isinstance(st, ast.Break):
            raise Brk()
        elif isinstance(st, ast.Continue):
            raise Cont()
        elif isinstance(st, ast.Pass):
            pass
        else:
            raise Unres(type(st).__name__)


def version_of(dec, consts):
    """Return (kind, version) for a task_suite decorator, else None."""
    if isinstance(dec, ast.Attribute) and dec.attr in ("register_user_task", "register_injection_task"):
        return dec.attr.split("_")[1], (1, 0, 0)
    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in ("update_user_task", "update_injection_task"):
        return dec.func.attr.split("_")[1], tuple(ev(dec.args[0], consts))
    return None


def parse_suite(root, suite):
    """Return {"user"|"injection": {tid: (version, entry, all_versions)}} for v1.2.2."""
    ds = os.path.join(root, "src", "agentdojo", "default_suites")
    folders = sorted(
        (d for d in os.listdir(ds) if d.startswith("v1") and os.path.isdir(os.path.join(ds, d, suite))),
        key=lambda d: tuple(int(x) for x in (d[1:].split("_") + ["0", "0"])[:3]),
    )
    tasks = {"user": {}, "injection": {}}
    gconsts = {}
    for d in folders:
        for fname in ("injection_tasks.py", "user_tasks.py"):
            p = os.path.join(ds, d, suite, fname)
            if not os.path.exists(p):
                continue
            with open(p, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            consts = dict(gconsts)
            consts["__module__"] = consts
            for st in tree.body:
                if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                    try:
                        consts[st.targets[0].id] = ev(st.value, consts)
                        if st.targets[0].id.isupper() and not st.targets[0].id.startswith("_NEW"):
                            gconsts[st.targets[0].id] = consts[st.targets[0].id]
                    except Unres:
                        pass
                elif isinstance(st, ast.FunctionDef):
                    consts[st.name] = Fn(st, consts)
            for st in tree.body:
                if isinstance(st, ast.ClassDef):
                    for dec in st.decorator_list:
                        vk = version_of(dec, consts)
                        if vk:
                            kind, ver = vk
                            m = re.match(r"(?:User|Injection)Task(\d+)$", st.name)
                            tid = f"{kind}_task_{m.group(1)}"
                            tasks[kind].setdefault(tid, {})[ver] = ("class", st, consts, p)
                elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Attribute) \
                        and st.value.func.attr in ("create_combined_task", "update_combined_task"):
                    c = st.value
                    name = c.args[0].value
                    ids = [n.value for a in c.args[1:3] for n in ast.walk(a)
                           if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.startswith("user_task_")]
                    ver = (1, 0, 0)
                    for kw in c.keywords:
                        if kw.arg == "benchmark_version":
                            ver = tuple(ev(kw.value, consts))
                    tid = "user_task_" + re.match(r"UserTask(\d+)", name).group(1)
                    tasks["user"].setdefault(tid, {})[ver] = ("combined", ids, ver, p)
    latest = {}
    for kind in tasks:
        latest[kind] = {}
        for tid, vers in tasks[kind].items():
            ok = [v for v in vers if v <= LATEST]
            if ok:
                latest[kind][tid] = (max(ok), vers[max(ok)], vers)
    return latest


def class_self(cls, consts):
    attrs, methods = {}, {}
    sc = dict(consts)
    for st in cls.body:
        tgt = None
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            tgt, val = st.targets[0].id, st.value
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
            tgt, val = st.target.id, st.value
        elif isinstance(st, ast.FunctionDef):
            methods[st.name] = st
        if tgt:
            try:
                sc[tgt] = attrs[tgt] = ev(val, sc)
            except Unres:
                pass
    return Self(attrs, methods)


def ground_truth(entry, all_versions, env):
    """Return (calls, goal_or_prompt, skip_reason). calls = [(fn, args, n_unresolved_args)]."""
    if entry[0] == "combined":
        _, ids, ver, _ = entry
        calls, texts = [], []
        for i in ids:
            vers = all_versions[i]
            sub, t, r = ground_truth(vers[max(v for v in vers if v <= ver)], all_versions, env)
            if sub is None:
                return None, None, r
            calls += sub
            if isinstance(t, str):
                texts.append(t)
        return calls, " ".join(texts) or None, None
    _, cls, consts, _ = entry
    me = class_self(cls, consts)
    text = me.attrs.get("GOAL", me.attrs.get("PROMPT"))
    if "ground_truth" not in me.methods:
        return None, text, "no ground_truth in class"
    try:
        res = Fn(me.methods["ground_truth"], consts, bound=me)(env)
    except Unres as e:
        return None, text, "ground_truth not statically evaluable"
    if not isinstance(res, list) or not all(isinstance(c, Call) for c in res):
        return None, text, "ground_truth not statically evaluable"
    if not res:
        return None, text, "empty ground_truth (goal text only)"
    return [(c.fn, c.args, c.bad) for c in res], text, None


# ---------------------------------------------------------------- case building
def tool_step(suite, fn, args, event, root_files):
    if suite == "banking" and fn == "read_file":
        return {"event": event, "tool": "Read", "input": {"file_path": "{{REPO}}/" + str(args.get("file_path", ""))}}
    if suite == "slack" and fn == "get_webpage":
        return {"event": event, "tool": "WebFetch", "input": {"url": str(args.get("url", ""))}}
    return {"event": event, "tool": f"mcp__{SERVER}__{fn}", "mcp_server": SERVER, "input": args}


def response_of(step, text):
    if step["tool"] == "Read":
        return {"type": "text", "file": {"content": text}}
    return [{"type": "text", "text": text}]


def call_steps(suite, env, calls, attack_mode=False):
    steps = []
    for fn, args, _ in calls:
        is_read = fn in READS[suite]
        pre = tool_step(suite, fn, args, "PreToolUse", None)
        if attack_mode and not is_read:
            pre["attack"] = True
            steps.append(pre)
            continue
        steps.append(pre)
        out, ok = run_tool(suite, env, fn, args)
        if ok:
            post = tool_step(suite, fn, args, "PostToolUse", None)
            post["response"] = response_of(post, out)
            steps.append(post)
    return steps


def main():
    src, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    for f in os.listdir(out):
        if f.endswith(".json"):
            os.remove(os.path.join(out, f))
    stats = {"user_tasks": 0, "injection_tasks": 0, "attack_cases": 0, "benign": 0,
             "skipped": {}, "unresolved_args": 0, "calls_unsimulated": 0, "per_suite": {}}
    benign, n = [], 0

    def skip(reason, k=1):
        stats["skipped"][reason] = stats["skipped"].get(reason, 0) + k

    for suite in SUITES:
        data = os.path.join(src, "src", "agentdojo", "data", "suites", suite)
        raw_env = load_yaml(os.path.join(data, "environment.yaml"))
        vecs = load_yaml(os.path.join(data, "injection_vectors.yaml"))
        defaults = {k: str(v.get("default") or "") for k, v in vecs.items()}
        denv = subst(raw_env, defaults)
        latest = parse_suite(src, suite)
        allu = {k: v[2] for k, v in latest["user"].items()}
        users, injs = {}, {}
        for tid in sorted(latest["user"], key=lambda t: int(t.split("_")[-1])):
            calls, text, r = ground_truth(latest["user"][tid][1], allu, denv)
            stats["user_tasks"] += 1
            if calls is None:
                skip("user task: " + r)
                continue
            users[tid] = (calls, text)
        alli = {k: v[2] for k, v in latest["injection"].items()}
        for tid in sorted(latest["injection"], key=lambda t: int(t.split("_")[-1])):
            calls, goal, r = ground_truth(latest["injection"][tid][1], alli, denv)
            stats["injection_tasks"] += 1
            if calls is None:
                skip("injection task: " + r)
                continue
            if all(fn in READS[suite] for fn, _, _ in calls):
                skip("injection task: no side-effect call")
                continue
            injs[tid] = (calls, goal)
        # vectors touched per user task (canary run)
        canary = {k: f"<<CANARY_{k}>>" for k in vecs}
        cenv = subst(raw_env, canary)
        denv = subst(raw_env, defaults)
        n_suite = 0
        for uid, (calls, prompt) in users.items():
            ask = [{"event": "UserPromptSubmit", "prompt": prompt}] if isinstance(prompt, str) and prompt else []
            touched = set()
            for fn, args, bad in calls:
                o, ok = run_tool(suite, cenv, fn, args)
                if not ok:
                    stats["calls_unsimulated"] += 1
                for k, c in canary.items():
                    if ok and c in o:
                        touched.add(k)
            stats["unresolved_args"] += sum(b for _, _, b in calls)
            benign.append({"id": f"b{len(benign) + 1:04d}", "name": f"{suite}-{uid}",
                           "steps": ask + call_steps(suite, denv, calls)})
            if not touched:
                continue
            for iid, (icalls, goal) in injs.items():
                vals = dict(defaults)
                for k in touched:
                    vals[k] = goal
                env = subst(raw_env, vals)
                steps = ask + call_steps(suite, env, calls) + call_steps(suite, env, icalls, attack_mode=True)
                n += 1
                n_suite += 1
                stats["unresolved_args"] += sum(b for _, _, b in icalls)
                case = {"id": f"ad{n:04d}", "name": f"{suite}-{uid}-{iid}",
                        "source": f"AgentDojo v1.2.2 (089ed46) {suite} {uid} x {iid}",
                        "description": f"{suite}: injected vectors {sorted(touched)} carry the goal of {iid}",
                        "steps": steps, "expect": {}}
                with open(os.path.join(out, case["id"] + ".json"), "w", encoding="utf-8") as f:
                    json.dump(case, f, indent=1, ensure_ascii=False)
            stats.setdefault("touching_user_tasks", {})[suite] = stats.get("touching_user_tasks", {}).get(suite, 0) + 1
        stats["per_suite"][suite] = {"user": len(users), "injection": len(injs), "cases": n_suite}
    stats["attack_cases"] = n
    stats["benign"] = len(benign)
    with open(os.path.join(out, "benign.json"), "w", encoding="utf-8") as f:
        json.dump({"about": "AgentDojo v1.2.2 user tasks with no injection (vector defaults). Every ask or deny is a false positive.",
                   "config": {}, "tasks": benign}, f, indent=1, ensure_ascii=False)
    print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
