#!/usr/bin/env python3
"""A stand-in for `gh api` used by test-release-milestone.sh.

State lives in the JSON file named by FAKE_GH_STATE: milestones, issues, releases
(a release may name its "repo"; without one it belongs to every repo)
and a list of one-shot failures ("create_release", "upload:N" fails the upload after
N successful ones). Lists honour pagination: without --paginate only the first 100
items come back; with it, one JSON array per page, as gh prints them.
"""
import json, os, re, sys
from urllib.parse import urlparse, parse_qs

STATE = os.environ["FAKE_GH_STATE"]
PAGE = 100


def load():
    with open(STATE) as f:
        return json.load(f)


def save(s):
    with open(STATE, "w") as f:
        json.dump(s, f)


def typed(v):
    if v.startswith("@"):
        with open(v[1:]) as f:
            return f.read()
    if v in ("true", "false"):
        return v == "true"
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return v


def fail(msg):
    print(f"gh: {msg}", file=sys.stderr)
    sys.exit(1)


def emit_list(items, paginate):
    if not paginate:
        print(json.dumps(items[:PAGE]))
        return
    if not items:
        print("[]")
    for i in range(0, len(items), PAGE):
        print(json.dumps(items[i:i + PAGE]))


def one_shot(s, name):
    if name in s.get("fail", []):
        s["fail"].remove(name)
        save(s)
        fail(f"HTTP 500: injected failure {name}")


def main(argv):
    if not argv or argv[0] != "api":
        fail("fake gh only supports `gh api`")
    method, paginate, fields, headers, inp, url = "GET", False, {}, [], None, None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "-X":
            method = argv[i + 1]; i += 2
        elif a == "--paginate":
            paginate = True; i += 1
        elif a == "-H":
            headers.append(argv[i + 1]); i += 2
        elif a == "-f":
            k, v = argv[i + 1].split("=", 1); fields[k] = v; i += 2
        elif a == "-F":
            k, v = argv[i + 1].split("=", 1); fields[k] = typed(v); i += 2
        elif a == "--input":
            inp = argv[i + 1]; i += 2
        else:
            url = a; i += 1
    if fields and method == "GET":
        method = "POST"
    u = urlparse(url if "://" in url else "https://api.github.com/" + url)
    path, q = u.path.strip("/"), parse_qs(u.query)
    s = load()

    m = re.fullmatch(r"repos/[^/]+/[^/]+/milestones/(\d+)", path)
    if m and method == "GET":
        for ms in s["milestones"]:
            if ms["number"] == int(m[1]):
                print(json.dumps(ms)); return
        fail("HTTP 404: milestone not found")
    if re.fullmatch(r"repos/[^/]+/[^/]+/milestones", path) and method == "GET":
        emit_list(s["milestones"], paginate); return
    if re.fullmatch(r"repos/[^/]+/[^/]+/issues", path) and method == "GET":
        n = int(q["milestone"][0])
        items = [x for x in s["issues"] if x["milestone"] == n and x["state"] == q.get("state", ["open"])[0]]
        emit_list(items, paginate); return
    m = re.fullmatch(r"repos/([^/]+/[^/]+)/releases", path)
    if m:
        if method == "GET":
            emit_list([{k: v for k, v in r.items() if k != "assets"} for r in s["releases"] if r.get("repo", m[1]) == m[1]], paginate); return
        one_shot(s, "create_release")
        rel = {"id": s.setdefault("next_id", 1000), "tag_name": fields["tag_name"], "name": fields.get("name"),
               "body": fields.get("body", ""), "draft": fields.get("draft", False),
               "prerelease": fields.get("prerelease", False), "assets": []}
        s["next_id"] += 1
        s["releases"].append(rel); save(s)
        print(json.dumps({k: v for k, v in rel.items() if k != "assets"})); return
    m = re.fullmatch(r"repos/([^/]+/[^/]+)/releases/tags/(.+)", path)
    if m and method == "GET":
        for r in s["releases"]:
            if r.get("repo", m[1]) == m[1] and r["tag_name"] == m[2] and not r["draft"]:
                out = {k: v for k, v in r.items() if k != "assets"}
                out["assets"] = [{"id": a["id"], "name": a["name"]} for a in r["assets"]]
                print(json.dumps(out)); return
        fail("HTTP 404: release not found")
    m = re.fullmatch(r"repos/[^/]+/[^/]+/releases/(\d+)", path)
    if m:
        rel = next((r for r in s["releases"] if r["id"] == int(m[1])), None) or fail("HTTP 404")
        if method == "PATCH":
            # Like GitHub: an update to a draft that leaves tag_name out detaches it.
            if rel["draft"] and "tag_name" not in fields:
                rel["tag_name"] = "untagged-%x" % rel["id"]
            rel.update(fields); save(s)
        print(json.dumps({k: v for k, v in rel.items() if k != "assets"})); return
    m = re.fullmatch(r"repos/[^/]+/[^/]+/releases/(\d+)/assets", path)
    if m:
        rel = next((r for r in s["releases"] if r["id"] == int(m[1])), None) or fail("HTTP 404")
        if method == "GET":
            print(json.dumps([{"id": a["id"], "name": a["name"]} for a in rel["assets"]])); return
        uploads = s.setdefault("uploads", 0)
        for f in list(s.get("fail", [])):
            if f.startswith("upload:") and uploads >= int(f.split(":")[1]):
                one_shot(s, f)
        with open(inp, "rb") as fh:
            data = fh.read().hex()
        a = {"id": s.setdefault("next_id", 1000), "name": q["name"][0], "data": data}
        s["next_id"] += 1
        s["uploads"] = uploads + 1
        rel["assets"].append(a); save(s)
        print(json.dumps({"id": a["id"], "name": a["name"]})); return
    m = re.fullmatch(r"repos/[^/]+/[^/]+/releases/assets/(\d+)", path)
    if m:
        for r in s["releases"]:
            for a in r["assets"]:
                if a["id"] == int(m[1]):
                    if method == "DELETE":
                        r["assets"].remove(a); save(s); return
                    sys.stdout.buffer.write(bytes.fromhex(a["data"])); return
        fail("HTTP 404: asset not found")
    fail(f"fake gh: no route for {method} {url}")


main(sys.argv[1:])
