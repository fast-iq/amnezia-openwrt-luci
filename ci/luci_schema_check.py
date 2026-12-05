#!/usr/bin/env python3
"""Schema + cross-reference gates for luci-proto-amneziawg files.

Guards the class of bug where a menu.d action used an unknown key ("view"
instead of "path"): LuCI's dispatcher silently ignores it and the browser
gets a 404 on /luci-static/resources/view/.js. Validates the real LuCI
dispatcher schema, rpcd acl shape, rpc.declare <-> acl <-> ucode method
cross-refs, and syntax-checks JS (node) and ucode modules when available.

Run from repo root:  python3 ci/luci_schema_check.py [pkgdir]
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    ROOT, "protocols", "luci-proto-amneziawg")
FAILS, CHECKS = [], 0


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(("PASS " if ok else "FAIL ") + name + ((" — " + detail) if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


MENU_KEYS = {"title", "description", "order", "depends", "action", "auth", "cors",
             "css", "wildcard", "firstchild_ineligible", "setuser", "setgroup"}
ACTION_KEYS = {
    "view": ({"type", "path"}, {"path"}),
    "call": ({"type", "module", "function", "parameters"}, {"module", "function"}),
    "template": ({"type", "path"}, {"path"}),
    "cbi": ({"type", "path", "config"}, {"path", "config"}),
    "form": ({"type", "path"}, {"path"}),
    "firstchild": ({"type"}, set()),
    "alias": ({"type", "path"}, {"path"}),
    "rewrite": ({"type", "path", "remove"}, {"path"}),
}
DEPENDS_KEYS = {"uci", "uacl", "acl", "fs"}
ACL_TOP = {"description", "groups", "users", "data", "read", "write", "ro", "rw"}
ACL_SUB = {"ubus", "uci", "file", "rpcd", "login", "menu"}


def walk_views():
    roots = []
    for dirpath, _dirnames, _filenames in os.walk(PKG):
        if dirpath.endswith(os.path.join("luci-static", "resources")):
            roots.append(dirpath)
    return roots


def check_menus(acl_methods):
    menu_acls = set()
    for dirpath, _dirnames, filenames in os.walk(PKG):
        if os.path.basename(dirpath) != "menu.d":
            continue
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            try:
                data = json.load(open(p, encoding="utf-8"))
            except Exception as e:  # noqa: BLE001
                check(f"menu {fn} parses", False, str(e))
                continue
            check(f"menu {fn} parses", True)
            for node, spec in data.items():
                if not re.match(r"^(admin|admin-status|[a-z][a-z0-9_\-]*)(/[a-zA-Z0-9_.\-]+)+$", node):
                    check(f"menu {fn}: node '{node}' path shape", False)
                bad = set(spec) - MENU_KEYS
                check(f"menu {fn}: node '{node}' keys known", not bad, f"unknown {bad}")
                dep = spec.get("depends", {})
                if dep:
                    bad = set(dep) - DEPENDS_KEYS
                    check(f"menu {fn}: node '{node}' depends keys known", not bad, f"unknown {bad}")
                    menu_acls.update(g for g in dep.get("acl", []) if isinstance(g, str))
                act = spec.get("action")
                if act is None:
                    continue
                atype = act.get("type") if isinstance(act, dict) else None
                if atype not in ACTION_KEYS:
                    check(f"menu {fn}: node '{node}' action.type valid", False, repr(atype))
                    continue
                allowed, required = ACTION_KEYS[atype]
                bad = set(act) - allowed
                check(f"menu {fn}: node '{node}' action[{atype}] keys known",
                      not bad, f"unknown {bad} (dispatcher ignores them!)")
                miss = {k for k in required if not act.get(k)}
                check(f"menu {fn}: node '{node}' action[{atype}] required keys",
                      not miss, f"missing {miss}")
                if atype == "view" and act.get("path"):
                    rel = os.path.join("view", act["path"] + ".js")
                    hits = [r for r in walk_views()
                            if os.path.isfile(os.path.join(r, rel))]
                    check(f"menu {fn}: view '{act['path']}' JS exists", bool(hits))
                if atype == "call":
                    svc = act["module"]
                    check(f"menu {fn}: call '{svc}.{act['function']}' acl-granted",
                          act["function"] in acl_methods.get(svc, set()))
    return menu_acls


def load_acls():
    methods, ids = {}, set()
    for dirpath, _dirnames, filenames in os.walk(PKG):
        if os.path.basename(dirpath) != "acl.d":
            continue
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            try:
                data = json.load(open(p, encoding="utf-8"))
            except Exception as e:  # noqa: BLE001
                check(f"acl {fn} parses", False, str(e))
                continue
            check(f"acl {fn} parses", True)
            for gid, spec in data.items():
                ids.add(gid)
                bad = set(spec) - ACL_TOP
                check(f"acl {gid}: top keys known", not bad, f"unknown {bad}")
                for side in ("read", "write", "ro", "rw"):
                    sub = spec.get(side)
                    if not isinstance(sub, dict):
                        continue
                    bad = set(sub) - ACL_SUB
                    check(f"acl {gid}: {side} keys known", not bad, f"unknown {bad}")
                    for svc, meths in sub.get("ubus", {}).items():
                        if isinstance(meths, list):
                            methods.setdefault(svc, set()).update(meths)
    return methods, ids


def ucode_methods():
    out = {}
    for dirpath, _dirnames, filenames in os.walk(PKG):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if not re.match(r"luci\.\w+", fn):
                continue
            src = open(p, encoding="utf-8").read()
            m = re.search(r"return \{ '([\w.]+)': (\w+) \};", src)
            if not m:
                continue
            svc, var = m.group(1), m.group(2)
            mm = re.search(rf"(const|let) {var} = \{{(.*?)\n\}};", src, re.S)
            if mm:
                out[svc] = set(re.findall(r"^\t(\w+):", mm.group(2), re.M))
            # syntax gate
            ucode = os.environ.get("UCODE")
            import shutil
            ucode = ucode or shutil.which("ucode")
            if ucode:
                moddir = "/usr/lib/ucode" if os.path.isdir("/usr/lib/ucode") else os.path.dirname(ucode)
                r = subprocess.run([ucode, "-c", "-L", moddir, "-o", "/dev/null", p],
                                   capture_output=True, text=True)
                ok = r.returncode == 0 or "Unable to resolve path for module" in r.stderr
                check(f"ucode syntax {fn}", ok, r.stderr.strip()[:200])
    return out


def check_js(acl_methods):
    ucode_declared = ucode_methods()
    for svc, meths in ucode_declared.items():
        declared = acl_methods.get(svc, set())
        check(f"acl covers all ucode methods for {svc}", meths <= declared,
              f"ucode-only {sorted(meths - declared)}")
    for dirpath, _dirnames, filenames in os.walk(PKG):
        for fn in filenames:
            if not fn.endswith(".js"):
                continue
            p = os.path.join(dirpath, fn)
            r = subprocess.run(["node", "--check", p], capture_output=True, text=True)
            check(f"node --check {fn}", r.returncode == 0, r.stderr.strip()[:300])
            src = open(p, encoding="utf-8").read()
            calls = {(svc, meth) for svc, meth in re.findall(
                r"object:\s*'([\w.]+)',\s*\n?\s*method:\s*'(\w+)'", src)}
            for svc, meth in calls:
                if svc in acl_methods:
                    check(f"{fn}: rpc.declare {svc}.{meth} acl-granted",
                          meth in acl_methods[svc])


def main():
    if not os.path.isdir(PKG):
        print(f"no such package dir: {PKG}")
        return 2
    acl_methods, ids = load_acls()
    menu_acls = check_menus(acl_methods)
    for gid in menu_acls:
        check(f"menu acl group '{gid}' defined", gid in ids)
    check_js(acl_methods)
    print(f"\n{CHECKS - len(FAILS)}/{CHECKS} checks passed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
