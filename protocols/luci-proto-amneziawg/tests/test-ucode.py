#!/usr/bin/env python3
"""Build a runnable test module from luci.amneziawg (stubbing uci/fs imports) and exercise it with ucode."""
import subprocess, sys, tempfile

import os
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', 'root', 'usr', 'share', 'rpcd', 'ucode', 'luci.amneziawg')
src = open(SRC).read()

assert "import { cursor } from 'uci';" in src
assert "import { popen } from 'fs';" in src

src = src.replace("import { cursor } from 'uci';", """
let uciSections = [];
let cursor = function() {
\treturn {
\t\tload: function() {},
\t\tforeach: function(s, t, fn) {
\t\t\tfor (let i = 0; i < length(uciSections); i++) fn(uciSections[i]);
\t\t\treturn length(uciSections);
\t\t}
\t};
};
""")

src = src.replace("import { popen } from 'fs';", """
let popenCalls = [];
let popenOutputs = {};
let popen = function(cmd) {
\tpush(popenCalls, cmd);
\tlet lines = popenOutputs[cmd] !== null ? popenOutputs[cmd] : [];
\treturn {
\t\ti: 0,
\t\tread: function(mode) {
\t\t\tif (mode == 'all') return join("\\n", lines);
\t\t\tif (this.i < length(lines)) { let l = lines[this.i]; this.i++; return l; }
\t\t\treturn null;
\t\t},
\t\tclose: function() {}
\t};
};
""")

src = src.replace("return { 'luci.amneziawg': methods };", """
let mod = { 'luci.amneziawg': methods };

// --- fixtures -------------------------------------------------------------
popenOutputs["awg show all dump 2>/dev/null"] = [
\t"wg0\\tprivKEY\\tPUBSERVER\\t51820\\t(0x0)\\n",
\t"wg0\\tPUBA\\t(none)\\t93.184.216.34:51820\\t0.0.0.0/0,::/0\\t1700000000\\t111\\t222\\t25\\n",
\t"wg0\\tPUBB\\tPSK\\t93.184.216.34:51820\\t10.0.0.0/24\\t1700000001\\t333\\t444\\t0\\n"
];
popenOutputs["resolveip 'ddns.example' 2>/dev/null"] = ["93.184.216.34\\n"];

uciSections = [
\t{ description: "peer-a", public_key: "PUBA", endpoint_host: "93.184.216.34", endpoint_port: "51820" },
\t{ description: "peer-b", public_key: "PUBB", endpoint_host: "ddns.example", endpoint_port: "51820" }
];

// --- run ------------------------------------------------------------------
let res = mod['luci.amneziawg'].getAwgInstances.call({});
let ok = true;
function check(name, cond) {
\tprint(name, cond ? "PASS" : "FAIL", "\\n");
\tif (!cond) ok = false;
}

let wg0 = res.wg0;
check("device parsed", wg0 !== null && wg0.public_key == "PUBSERVER" && wg0.listen_port == "51820");
check("two peers", wg0 !== null && length(wg0.peers) == 2);
check("peer-a named (IP endpoint, no resolveip)", wg0 !== null && wg0.peers[0].name == "peer-a");
check("peer-b named via DNS", wg0 !== null && wg0.peers[1].name == "peer-b");
check("allowed_ips split", wg0.peers[0].allowed_ips[0] == "0.0.0.0/0" && length(wg0.peers[0].allowed_ips) == 2);
check("handshake/rx/tx", wg0.peers[0].latest_handshake == "1700000000" && wg0.peers[0].transfer_rx == 111 && wg0.peers[0].transfer_tx == 222);

let dnsCalls = filter(popenCalls, (c) => index(c, "resolveip") >= 0);
printf("dns calls: %.J\n", [dnsCalls]);
check("resolveip called exactly once (dedup+IP-skip)", length(dnsCalls) == 1 && dnsCalls[0] == "resolveip 'ddns.example' 2>/dev/null");

check("no private key leak", match(sprintf("%.J", res), "privKEY") === null);

popenOutputs["awg genpsk 2>/dev/null"] = ["GENERATEDPSK\\n"];
let psk = mod['luci.amneziawg'].generatePsk.call({});
printf("psk=%.J\n", [psk]); check("generatePsk", psk.psk == "GENERATEDPSK");

popenOutputs["echo 'abc' | awg pubkey 2>/dev/null"] = ["PUBOUT\\n"];
let keys = mod['luci.amneziawg'].getPublicAndPrivateKeyFromPrivate.call({ args: { privkey: "abc" } });
printf("keys=%.J\n", [keys]); printf("calls=%.J\n", [popenCalls]); check("priv->pub, shellquoted", keys.keys.pub == "PUBOUT" && keys.keys.priv == "abc");
let inj = "a'; rm -rf /; echo '";
let injcmd = "echo " + shellquote(inj) + " | awg pubkey 2>/dev/null";
popenOutputs[injcmd] = ["QUOTED-OK\\n"];
let keys2 = mod['luci.amneziawg'].getPublicAndPrivateKeyFromPrivate.call({ args: { privkey: inj } });
check("injection attempt stays quoted", keys2.keys.pub == "QUOTED-OK" && shellquote(inj) != inj);

exit(ok ? 0 : 1);
print(ok ? "ALL PASS\\n" : "FAILURES\\n");
""")

open(os.path.join(tempfile.gettempdir(), 'luci_amneziawg_test_module.uc'), 'w').write(src)
r = subprocess.run([os.environ.get('UCODE', 'ucode'), os.path.join(tempfile.gettempdir(), 'luci_amneziawg_test_module.uc')],
                   capture_output=True, text=True, timeout=30)
print(r.stdout, end='')
print(r.stderr, end='', file=sys.stderr)
sys.exit(r.returncode)
