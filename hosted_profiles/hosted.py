# SPDX-License-Identifier: Apache-2.0
"""Stateless, read-only HTTP verification wrapper — the *same* library, hosted.

This is a thin wrapper so someone can verify a SCITT statement / receipt without
installing anything. It is deliberately minimal and carries these properties by
construction:

* **Read-only utility, NOT a Transparency Service.** It verifies and returns a
  verdict. It never registers, never issues a receipt, never anchors, never holds
  trust. Operating a log is a separate, commercial concern — explicitly out of
  scope (see ``docs/hosted-verifier-design.md``).
* **Stateless.** No database, no queue, no persistence. Each request is verified
  in memory and the inputs are discarded when the handler returns.
* **Safe for the submitter.** The endpoint logs only an anonymous request count
  and the boolean verdict — never the submitted statement, payload, or keys. A
  submitter does not have to trust the operator with their data. For the receipt
  path, verification needs only the *leaf digest* + proof, never the payload.
* **Identical logic to the local library.** It calls the exact same
  :func:`scitt_cose.statement.parse_signed_statement` and
  :func:`scitt_cose.receipt.verify_receipt`. ``tests/test_hosted_parity.py``
  asserts hosted verdict == local verdict on a fixture set, so "the hosted
  endpoint runs the identical verified library" is a checked claim, not a promise.

Dependencies: the ``scitt-cose`` library (``cbor2`` + ``cryptography``) plus
stdlib (``http.server``, ``json``, ``base64``). No web framework is required
for the stdlib path; ``make_asgi_app`` needs an ASGI host (e.g. uvicorn) to run.

This module lives in ``hosted_profiles/`` — a sibling of the ``scitt_cose``
package, deliberately excluded from the published wheel (see
``[tool.setuptools] packages`` in ``pyproject.toml``). The neutral, pip-
installable ``scitt-cose`` package carries no application-profile awareness and
no hosted-surface code; this file, and the AAC/MachineMandate renderers beside
it, exist only in a full repo checkout (the deployed hosted verify surface —
see the Dockerfile, which ``COPY . /app`` then runs this module directly). It
imports the neutral verifier through ``scitt_cose``'s public API, exactly as
any other downstream consumer would.
"""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any

from scitt_cose._status import DRAFT_TRACKING_NOTICE
from scitt_cose.cose_sign1 import CoseError
from scitt_cose.receipt import TreeHead, verify_receipt
from scitt_cose.statement import parse_signed_statement

from .mldsa_backend import ml_dsa_not_checked

# machine_mandate.py is this module's sibling in hosted_profiles/; the
# try/except keeps this file degrading gracefully (stub renderer) if that
# sibling is ever absent, rather than failing the whole hosted surface.
try:
    from .machine_mandate import MM_RENDER_JS as _MM_RENDER_JS
except ImportError:
    _MM_RENDER_JS = (
        'function renderMachineMandate(data){'
        'var el=document.getElementById("graphContent");if(!el)return;'
        'el.innerHTML="<div style=\'color:var(--muted)\'>'
        'MachineMandate renderer not available in this deployment.</div>";'
        'document.getElementById("graphSection").style.display="block";'
        '}'
    )

#: One sentence, the whole offering. Served on the page and in the JSON.
SUMMARY = (
    "A free, stateless verification endpoint for SCITT receipts and signed "
    "statements (RFC9162_SHA256 vds=1 or CCF ccf.v1 vds=2). It verifies; it "
    "stores nothing; it issues nothing."
)

#: The open-source home of the verifier this endpoint runs. The ONLY external
#: link the landing page carries (plain <a href>, no fetched assets). Provisional
#: name; the launch checklist's name-claim step updates this in the same pass.
REPO_URL = "https://github.com/action-state-group/scitt-cose"

#: The privacy posture, stated as data so the page and the API can never
#: drift. For a verification service the privacy statement IS the product spec.
PRIVACY = [
    "stateless — nothing persists across requests; no database, no queue",
    "retains nothing — no statement, payload, key, or header is stored",
    "payload-opaque — payload bytes are never parsed for semantics and never "
    "echoed back (the response reports only payload_len)",
    "no accounts, no authentication, no cookies, no analytics",
    "operational logging only: HTTP method + status code + an anonymous "
    "request count — never bodies, query strings, or keys",
]

#: Attribution — a named operator is required for trust; marketing chrome is
#: not. This is the footer, in full.
ATTRIBUTION = {
    "operated_by": "Action State Group",
    "license": "Apache-2.0",
    "source": REPO_URL,
    "foundation_intent": (
        "we intend to contribute this project to an appropriate "
        "open-source foundation"
    ),
}

#: The load-bearing boundary, as data: this service vs. a Transparency Service.
#: Rendered ON the landing page itself (HTML for browsers, JSON for clients) —
#: not buried in docs — so the distinction is unmissable at the URL.
BOUNDARY_TABLE = {
    "this_service": "hosted SCITT-only verifier (read-only, stateless)",
    "is_not": "a SCITT Transparency Service",
    "rows": [
        {
            "dimension": "Operation",
            "verifier": "verify only",
            "transparency_service": "register statements, issue receipts, anchor",
        },
        {
            "dimension": "State",
            "verifier": "none (stateless)",
            "transparency_service": "a durable, append-only log",
        },
        {
            "dimension": "Trust commitment",
            "verifier": "none — verify it yourself",
            "transparency_service": "uptime, integrity, non-equivocation, witnessing",
        },
        {
            "dimension": "Risk class",
            "verifier": "low (read-only utility)",
            "transparency_service": "high (operational trust infrastructure)",
        },
        {
            "dimension": "Who must trust whom",
            "verifier": "nobody trusts the operator",
            "transparency_service": "the ecosystem trusts the log operator",
        },
    ],
}

#: What this endpoint will and will not do — surfaced at the root path and here
#: so the neutrality / not-a-transparency-service stance is unmissable.
CAPABILITIES = {
    "summary": SUMMARY,
    "does": [
        "verify a SCITT COSE_Sign1 Signed Statement signature (if a key is given)",
        "report the statement's issuer / subject / content-type / alg (payload-opaque)",
        "verify a COSE Receipt inclusion proof + log signature "
        "(RFC 9162 SHA-256 vds=1, or CCF ccf.v1 vds=2)",
    ],
    "does_not": [
        "operate a Transparency Service (register / issue receipts / anchor)",
        "store, log, or retain submitted statements, payloads, or keys",
        "validate any application profile's payload semantics (payload is opaque)",
        "require authentication or an account (public read-only utility)",
    ],
    "retention": "nothing retained; only an anonymous request count and the verdict",
    "privacy": PRIVACY,
    "boundary": BOUNDARY_TABLE,
    "attribution": ATTRIBUTION,
    "draft_tracking": DRAFT_TRACKING_NOTICE,
}


#: Security headers on every response, both wrappers. JS is externalized to
#: /static/verify.js (script-src 'self'); the interactive form POSTs same-origin
#: only (connect-src 'self', form-action 'self'). No unsafe-inline scripts,
#: no external resources, no framing. Inline CSS is the only relaxation.
SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; connect-src 'self'; "
        "style-src 'unsafe-inline'; img-src 'none'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    ),
    ("Referrer-Policy", "no-referrer"),
)


# ---------------------------------------------------------------------------
# Page assets — separated from the f-string template so CSS braces don't need
# escaping (Python reads these as plain string values, not format slots).
# ---------------------------------------------------------------------------

#: Interactive widget CSS — stored as a plain string so the f-string template
#: can inject it with {_PAGE_CSS} without doubling every CSS brace.
_PAGE_CSS = """
  :root{
    --ink:#0B0E14; --ink-2:#161B25; --paper:#FCFCFA; --paper-2:#F4F4F0;
    --line:#E3E3DC; --line-2:#2A313F;
    --muted:#5C6573; --muted-2:#9AA3B2;
    --accent:#3A5BD9; --accent-soft:#EAEEFC;
    --pass:#127A52; --pass-soft:#E6F2EC;
    --fail:#B3261E; --fail-soft:#FBEAE8;
    --mono:'IBM Plex Mono',ui-monospace,SFMono-Regular,Menlo,monospace;
  }
  *{margin:0;padding:0;box-sizing:border-box}
  body{font-family:system-ui,sans-serif;background:var(--paper);color:var(--ink);line-height:1.6;-webkit-font-smoothing:antialiased}
  a{color:inherit}
  .wrap{max-width:980px;margin:0 auto;padding:0 32px}
  .mono{font-family:var(--mono)}

  nav{position:sticky;top:0;z-index:50;background:rgba(252,252,250,0.9);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
  .nav-in{max-width:980px;margin:0 auto;padding:14px 32px;display:flex;align-items:center;justify-content:space-between;gap:18px}
  .brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px;letter-spacing:-0.2px;text-decoration:none;color:var(--ink)}
  .brand .glyph{width:22px;height:22px;border:1.5px solid var(--ink);border-radius:5px;position:relative;flex-shrink:0}
  .brand .glyph::after{content:'';position:absolute;inset:4px;border-left:1.5px solid var(--accent);border-bottom:1.5px solid var(--accent);transform:rotate(-45deg) translate(1px,-1px)}
  .brand .svc{font-family:var(--mono);font-size:11px;font-weight:500;letter-spacing:1px;text-transform:uppercase;color:var(--muted);border-left:1px solid var(--line);padding-left:10px;margin-left:2px}
  .nav-links{display:flex;gap:22px;align-items:center}
  .nav-links a{font-size:13.5px;color:var(--muted);text-decoration:none;transition:color .15s;white-space:nowrap}
  .nav-links a:hover{color:var(--ink)}
  .nav-links a.active{color:var(--ink);font-weight:600}
  .nav-ghost{font-family:var(--mono);font-size:13px;border:1px solid var(--line);padding:7px 14px;border-radius:7px;color:var(--ink)!important}
  .nav-ghost:hover{border-color:var(--ink)}

  .hero{padding:46px 0 26px}
  .pill{display:inline-flex;align-items:center;gap:8px;font-family:var(--mono);font-size:12px;letter-spacing:.5px;text-transform:uppercase;color:var(--pass);background:var(--pass-soft);padding:6px 13px;border-radius:100px;margin-bottom:18px}
  .hero h1{font-size:clamp(26px,3.6vw,38px);letter-spacing:-1px;font-weight:700;line-height:1.12;max-width:22ch;margin-bottom:14px}
  .hero p{font-size:16.5px;color:var(--muted);max-width:64ch}

  .tool{border:1px solid var(--line);border-radius:16px;background:#fff;overflow:hidden;margin:28px 0 8px;box-shadow:0 2px 18px rgba(11,14,20,.04)}
  .tool-head{display:flex;border-bottom:1px solid var(--line)}
  .tab{flex:1;padding:14px 18px;font-size:13.5px;font-weight:500;color:var(--muted);background:var(--paper-2);border:none;cursor:pointer;border-right:1px solid var(--line);font-family:inherit;transition:all .15s}
  .tab:last-child{border-right:none}
  .tab.active{background:#fff;color:var(--ink);box-shadow:inset 0 -2px 0 var(--accent)}
  .tool-body{padding:24px}
  .panel{display:none;flex-direction:column;gap:16px}
  .panel.active{display:flex}
  .field label{display:block;font-size:13px;font-weight:600;margin-bottom:6px}
  .field label .opt{font-weight:400;color:var(--muted-2);font-family:var(--mono);font-size:11px;margin-left:6px}
  .field .hint{font-size:12px;color:var(--muted);margin-top:5px}
  textarea{width:100%;min-height:84px;resize:vertical;font-family:var(--mono);font-size:12.5px;line-height:1.5;color:var(--ink);background:var(--paper);border:1px solid var(--line);border-radius:9px;padding:11px 13px;outline:none;transition:border-color .15s}
  textarea:focus{border-color:var(--accent)}
  textarea::placeholder{color:var(--muted-2)}
  .filerow{display:flex;align-items:center;gap:10px;margin-top:7px}
  .fbtn{font-family:var(--mono);font-size:12px;border:1px solid var(--line);background:#fff;border-radius:7px;padding:6px 12px;cursor:pointer;color:var(--ink)}
  .fbtn:hover{border-color:var(--ink)}
  .fname{font-family:var(--mono);font-size:12px;color:var(--muted)}
  .actions{display:flex;align-items:center;gap:14px;margin-top:4px}
  .verify-btn{display:inline-flex;align-items:center;gap:9px;background:var(--ink);color:var(--paper);border:none;font-size:14.5px;font-weight:600;font-family:inherit;padding:13px 26px;border-radius:10px;cursor:pointer;transition:background .15s}
  .verify-btn:hover{background:var(--accent)}
  .verify-btn:disabled{opacity:.55;cursor:default}
  .clear-btn{font-size:13px;color:var(--muted);background:none;border:none;cursor:pointer;font-family:inherit;text-decoration:underline;text-underline-offset:2px}

  .verdict{display:none;margin-top:20px;border-radius:14px;overflow:hidden;border:1px solid var(--line)}
  .verdict.show{display:block}
  .vhead{padding:18px 22px;display:flex;flex-wrap:wrap;align-items:center;gap:14px}
  .vhead .badge{font-family:var(--mono);font-weight:600;font-size:13px;letter-spacing:.5px;padding:7px 15px;border-radius:8px;white-space:nowrap}
  .vhead .vtext{font-size:15px;font-weight:600}
  .verdict.ok .vhead{background:var(--pass-soft)} .verdict.ok .badge{background:var(--pass);color:#fff} .verdict.ok .vtext{color:var(--pass)}
  .verdict.no .vhead{background:var(--fail-soft)} .verdict.no .badge{background:var(--fail);color:#fff} .verdict.no .vtext{color:var(--fail)}
  .verdict.err .vhead{background:var(--paper-2)} .verdict.err .badge{background:var(--muted);color:#fff} .verdict.err .vtext{color:var(--muted)}
  .vbody{padding:8px 22px 20px;background:#fff}
  .vcard{border-top:1px solid var(--line);padding:16px 0}
  .vcard:first-child{border-top:none}
  .vcard h4{font-family:var(--mono);font-size:11px;letter-spacing:1px;text-transform:uppercase;color:var(--muted);margin-bottom:10px}
  .kv{display:grid;grid-template-columns:150px 1fr;gap:6px 14px;font-size:13px}
  .kv dt{color:var(--muted);font-family:var(--mono);font-size:12px}
  .kv dd{font-family:var(--mono);font-size:12.5px;word-break:break-all}
  .kv dd.t{color:var(--pass);font-weight:600} .kv dd.f{color:var(--fail);font-weight:600}
  .reasons{list-style:none;display:flex;flex-direction:column;gap:7px}
  .reasons li{font-size:13px;color:var(--ink);padding-left:18px;position:relative;font-family:var(--mono)}
  .reasons li::before{content:'!';position:absolute;left:0;color:var(--fail);font-weight:700}
  .verdict.ok .reasons li::before{content:'✓';color:var(--pass)}
  .verdict.err .reasons li::before{color:var(--muted)}

  section.band{padding:48px 0;border-top:1px solid var(--line)}
  .sec-eyebrow{font-family:var(--mono);font-size:12px;font-weight:500;letter-spacing:1.5px;text-transform:uppercase;color:var(--accent);margin-bottom:12px}
  .sec-title{font-size:21px;font-weight:700;letter-spacing:-0.4px;margin-bottom:18px}
  table.boundary{border-collapse:collapse;width:100%;font-size:13.5px;border:1px solid var(--line);border-radius:10px;overflow:hidden}
  table.boundary th,table.boundary td{padding:11px 14px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}
  table.boundary thead th{font-family:var(--mono);font-size:10.5px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);background:var(--paper-2)}
  table.boundary tbody th{font-weight:600;white-space:nowrap;width:160px}
  table.boundary tbody td{font-family:var(--mono);font-size:12.5px;color:var(--muted)}
  table.boundary tr:last-child th,table.boundary tr:last-child td{border-bottom:none}
  @media(max-width:600px){
    table.boundary{font-size:12.5px}
    table.boundary tbody th{white-space:normal;width:auto}
    table.boundary th,table.boundary td{padding:9px 8px;overflow-wrap:break-word}
    table.boundary tbody td{font-size:11.5px}
  }
  .twocol{display:grid;grid-template-columns:1fr 1fr;gap:24px;margin-top:6px}
  .lst h5{font-size:13px;font-weight:600;margin-bottom:10px}
  .lst ul{list-style:none;display:flex;flex-direction:column;gap:8px}
  .lst li{font-size:13.5px;color:var(--muted);padding-left:18px;position:relative}
  .lst.does li::before{content:'+';position:absolute;left:0;color:var(--pass);font-weight:700}
  .lst.dont li::before{content:'–';position:absolute;left:0;color:var(--muted-2);font-weight:700}
  .note{background:var(--paper-2);border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:8px;padding:14px 18px;font-size:14px;color:var(--ink);margin-top:6px}
  .note code{font-family:var(--mono);font-size:12.5px;background:#fff;border:1px solid var(--line);border-radius:5px;padding:1px 6px}
  .privacy-lst{list-style:none;display:flex;flex-direction:column;gap:8px;margin-top:10px}
  .privacy-lst li{font-size:13px;color:var(--muted);padding-left:18px;position:relative;font-family:var(--mono)}
  .privacy-lst li::before{content:'+';position:absolute;left:0;color:var(--pass);font-weight:700}

  footer{padding:48px 0 56px}
  .foot-in{display:flex;justify-content:space-between;gap:24px;flex-wrap:wrap;align-items:flex-start}
  .foot-brand{max-width:38ch}
  .foot-brand p{font-size:13px;color:var(--muted);margin-top:12px}
  .foot-cols{display:flex;gap:48px;flex-wrap:wrap}
  .foot-col h5{font-family:var(--mono);font-size:11px;letter-spacing:1px;text-transform:uppercase;color:var(--muted-2);margin-bottom:14px}
  .foot-col a{display:block;font-size:13.5px;color:var(--muted);text-decoration:none;margin-bottom:9px}
  .foot-col a:hover{color:var(--ink)}
  .foot-note{margin-top:40px;padding-top:24px;border-top:1px solid var(--line);font-size:12.5px;color:var(--muted-2);font-family:var(--mono)}

  @media(max-width:780px){
    .twocol{grid-template-columns:1fr}
    .kv{grid-template-columns:1fr}
    .kv dt{margin-top:6px}
    .nav-in{gap:12px}
    .nav-links{gap:16px;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none}
    .nav-links::-webkit-scrollbar{display:none}
  }
"""

#: The interactive widget JavaScript — externalized so script-src 'self' holds
#: without unsafe-inline. Served at GET /static/verify.js.
VERIFY_JS = """\
(function(){
  "use strict";
  var ENDPOINT = "/verify";

  function $(id){ return document.getElementById(id); }

  var tabs = document.querySelectorAll(".tab");
  tabs.forEach(function(t){
    t.addEventListener("click", function(){
      tabs.forEach(function(x){ x.classList.remove("active"); });
      document.querySelectorAll(".panel").forEach(function(p){ p.classList.remove("active"); });
      t.classList.add("active");
      $(t.getAttribute("data-panel")).classList.add("active");
    });
  });

  document.querySelectorAll(".fbtn").forEach(function(btn){
    btn.addEventListener("click", function(){
      var target = btn.getAttribute("data-target");
      var input = document.createElement("input");
      input.type = "file";
      input.accept = ".cose,.cbor,application/cose,application/octet-stream";
      input.addEventListener("change", function(){
        var file = input.files && input.files[0];
        if(!file) return;
        var reader = new FileReader();
        reader.onload = function(){
          var bytes = new Uint8Array(reader.result);
          var bin = "";
          for(var i=0;i<bytes.length;i++){ bin += String.fromCharCode(bytes[i]); }
          $(target).value = btoa(bin);
          $("fn-"+target).textContent = file.name + " (" + bytes.length + " bytes)";
        };
        reader.readAsArrayBuffer(file);
      });
      input.click();
    });
  });

  function val(id){ var el=$(id); return el && el.value.trim() ? el.value.trim() : null; }

  function row(dt, dd, cls){
    var safe = (dd===null||dd===undefined) ? "\\u2014" : String(dd);
    return "<dt>"+dt+"</dt><dd"+(cls?(' class="'+cls+'"'):"")+">"+
      safe.replace(/&/g,"&amp;").replace(/</g,"&lt;")+"</dd>";
  }

  function render(v){
    var verdict=$("verdict"), badge=$("vbadge"), text=$("vtext"), body=$("vbody");
    verdict.classList.remove("ok","no","err");
    var html = "";
    if(v.__transport){
      verdict.classList.add("err"); badge.textContent="ERROR"; text.textContent=v.__transport;
      body.innerHTML="<div class='vcard'><p style='font-size:13px;color:var(--muted)'>The verifier could not be reached. Locally, serve the page from the verifier or run <code class='mono'>scitt-cose</code> directly.</p></div>";
      verdict.classList.add("show"); return;
    }
    /* INVALID only for a part that failed, by the same test as its row below;
     * a part that was not checked is never reported as a failure (#183). */
    var failed=(v.statement&&v.statement.signature_verified===false)
      ||(v.receipt&&v.receipt.ok!==true&&!v.receipt.not_checked);
    if(v.valid){verdict.classList.add("ok");badge.textContent="VALID";text.textContent="Everything submitted verified.";}
    else if(failed){verdict.classList.add("no");badge.textContent="INVALID";text.textContent="Did not verify \\u2014 see reasons below.";}
    else if(v.statement||v.receipt){verdict.classList.add("err");badge.textContent="NOT CHECKED";text.textContent="Not everything was checked \\u2014 see reasons below.";}
    else{verdict.classList.add("err");badge.textContent="ERROR";text.textContent="Nothing was verified \\u2014 see reasons below.";}
    if(v.statement){
      var s=v.statement, sv=s.signature_verified;
      html+="<div class='vcard'><h4>Signed statement</h4><dl class='kv'>"
        +row("issuer",s.issuer)+row("subject",s.subject)
        +row("content_type",s.content_type)+row("alg",s.alg)
        +row("signature",sv===true?"verified":(sv===false?"NOT verified":"not checked"),sv===true?"t":(sv===false?"f":""))
        +row("payload_len",s.payload_len)+"</dl></div>";
    }
    if(v.receipt){
      var r=v.receipt;
      html+="<div class='vcard'><h4>Receipt \\u00b7 inclusion proof</h4><dl class='kv'>"
        +row("inclusion",r.ok===true?"verified":(r.not_checked?"not checked":"NOT verified"),r.ok===true?"t":(r.not_checked?"":"f"))
        +row("root",r.root)
        +row(r.position_authenticated===true?"tree_size":"tree_size (unauthenticated)",r.tree_size)
        +row(r.position_authenticated===true?"leaf_index":"leaf_index (unauthenticated)",r.leaf_index)
        +"</dl></div>";
    }
    var reasons=(v.reasons||[]);
    if(reasons.length){
      html+="<div class='vcard'><h4>"+(v.valid?"Notes":"Reasons")+"</h4><ul class='reasons'>"
        +reasons.map(function(x){return "<li>"+String(x).replace(/&/g,"&amp;").replace(/</g,"&lt;")+"</li>";}).join("")
        +"</ul></div>";
    }
    body.innerHTML=html||"<div class='vcard'><p style='font-size:13px;color:var(--muted)'>No detail returned.</p></div>";
    verdict.classList.add("show");
  }

  $("verifyBtn").addEventListener("click", function(){
    var payload={};
    [["statement_b64","statement_b64"],["statement_pubkey_pem","statement_pubkey_pem"],
     ["receipt_b64","receipt_b64"],["log_pubkey_pem","log_pubkey_pem"],
     ["leaf_entry_hex","leaf_entry_hex"]].forEach(function(p){
       var v=val(p[1]); if(v!==null) payload[p[0]]=v;
     });
    if(!payload.statement_b64 && !payload.receipt_b64){
      render({valid:false,reasons:["Supply at least one of: a signed statement, or a receipt."]});
      return;
    }
    var btn=$("verifyBtn"); btn.disabled=true; var old=btn.innerHTML; btn.innerHTML="Verifying\\u2026";
    fetch(ENDPOINT,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)})
      .then(function(res){return res.json();})
      .then(function(v){render(v);})
      .catch(function(){render({__transport:"Could not reach the verifier."});})
      .finally(function(){btn.disabled=false;btn.innerHTML=old;});
  });

  $("clearBtn").addEventListener("click", function(){
    ["statement_b64","statement_pubkey_pem","receipt_b64","log_pubkey_pem","leaf_entry_hex"].forEach(function(id){$(id).value="";});
    document.querySelectorAll(".fname").forEach(function(f){f.textContent="";});
    $("verdict").classList.remove("show");
  });

  /* A report page or an Evidence Bundle dropped here is read in this browser
   * and handed to the bundle verifier in sessionStorage (same origin, this
   * tab only); it is never uploaded, and nothing here POSTs it. */
  var DROPPED_MAX_BYTES = 16*1024*1024, DROPPED_KEY = "aac.droppedFile";
  function rootErr(text){ var e=$("rootBundleErr"); if(e)e.textContent=text; }
  function handOver(file){
    if(!file)return;
    if(file.size>DROPPED_MAX_BYTES){ rootErr("Larger than 16 MiB; not read."); return; }
    var reader=new FileReader();
    reader.onload=function(){
      try{ sessionStorage.setItem(DROPPED_KEY, String(reader.result)); }
      catch(e){ rootErr("This browser could not hold the file for the bundle verifier; open /bundle and drop it there."); return; }
      location.assign("/bundle");
    };
    reader.onerror=function(){ rootErr("The file could not be read."); };
    reader.readAsText(file);
  }
  var drop=$("rootBundleDrop"), pick=$("rootBundleFile");
  if(drop&&pick){
    drop.addEventListener("click", function(){ pick.click(); });
    drop.addEventListener("dragover", function(e){ e.preventDefault(); });
    drop.addEventListener("drop", function(e){
      e.preventDefault();
      if(e.dataTransfer&&e.dataTransfer.files&&e.dataTransfer.files.length)handOver(e.dataTransfer.files[0]);
    });
    pick.addEventListener("change", function(e){ handOver(e.target.files&&e.target.files[0]); });
  }
})();
"""


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ---------------------------------------------------------------------------
# AAC Capsule Verification Surface — P1
# ---------------------------------------------------------------------------

#: Live transparency service this surface queries for inclusion proofs (API
#: calls only). Page links use the canonical witness.agentactioncapsule.org; the
#: legacy anchor.* name is kept here so this change moves no API traffic.
_ANCHOR_BASE = "https://anchor.agentactioncapsule.org"

#: Same vocabulary as agent_action_capsule.history's inclusion-proof visibility
#: mapping. An inclusion response with no (or an unrecognised) visibility hint
#: is NOT covered here on purpose — the caller defaults that case to
#: "publicly-anchored" because _ANCHOR_BASE is itself a public transparency
#: service, unlike the library which has no such single-anchor context and so
#: defaults conservatively to "local-anchored" instead. See docs/ledger-grade.md §4.
_VISIBILITY_TO_RUNG = {
    "local": "local-anchored",
    "counterparty": "counterparty-visible",
    "public": "publicly-anchored",
}

#: Privacy-safe aggregate instrumentation — no content retention.
#: Counter is list so closure mutation works without ``nonlocal``.
_CAPSULE_VIEW_COUNTER: list[int] = [0]   # total capsule-page views
_REFERRER_COUNTER: dict[str, int] = {}   # eTLD+1 → view count

#: Publishable instrumentation policy stub (surfaced at /instrumentation-policy).
INSTRUMENTATION_POLICY = {
    "what_we_count": [
        "total capsule-page views (integer counter, resets on restart)",
        "distinct referrer eTLD+1 domain counts (e.g. 'github.com': 3)",
    ],
    "what_we_do_not_store": [
        "capsule content, digests, or payload",
        "IP addresses or user identifiers",
        "referrer paths or query strings — domain only",
    ],
    "retention": "in-memory only; resets on process restart; not persisted",
    "publishable": True,
}

# The day the record pages were corrected, and the notice about it.
_FIXED_DATE = "30 December 2026"
_NOTICE_ID = "GHSA-3jcq-h78w-x4j2"


def _fixed_note() -> str:
    return (
        f'<p class="note">Fixed on {_FIXED_DATE}: before that, this page could show a stronger '
        'result than it had checked. If you relied on it, check the file again. '
        f'Details: <a href="{REPO_URL}/security/advisories/{_NOTICE_ID}">{_NOTICE_ID}</a></p>'
    )


#: Additional CSS for the capsule verification page (graph + privilege-log).
_CAPSULE_CSS = """
.anchor-banner{padding:12px 18px;border-radius:10px;font-size:13.5px;margin-bottom:20px;border:1px solid var(--line)}
.anchor-banner.anchor-ok{background:var(--pass-soft);border-color:var(--pass);color:var(--pass)}
.anchor-banner.anchor-none{background:var(--paper-2);color:var(--muted)}
.anchor-banner.anchor-offline{background:var(--paper-2);color:var(--muted);border-style:dashed}
.anchor-banner.anchor-loading{color:var(--muted);background:var(--paper-2)}
.anchor-banner.anchor-fail{background:var(--fail-soft);border-color:var(--fail);border-width:2px;color:var(--fail);font-weight:700}
.anchor-banner.rung-standalone{background:var(--paper-2);color:var(--muted)}
.anchor-banner.rung-countersigned{background:var(--paper-2);color:var(--muted)}
.anchor-banner.rung-local-anchored{background:var(--pass-soft);border-color:var(--pass);color:var(--pass)}
.anchor-banner.rung-counterparty-visible{background:var(--pass-soft);border-color:var(--pass);color:var(--pass)}
.anchor-banner.rung-publicly-anchored{background:var(--pass-soft);border-color:var(--pass);color:var(--pass)}
.anchor-ok{color:var(--pass);font-weight:700}
.anchor-offline{color:var(--muted);font-weight:600}
.anchor-none{color:var(--muted)}
.anchor-fail{color:var(--fail);font-weight:700}
.anchor-fail-detail{font-family:var(--mono);font-size:11.5px;color:var(--fail);margin-top:6px;word-break:break-all;font-weight:400}
.ritual-stages{border:1px solid var(--line);border-radius:12px;overflow:hidden}
.ritual-stage{display:flex;align-items:baseline;gap:10px;padding:10px 16px;border-bottom:1px solid var(--line);font-size:13px}
.ritual-stage:last-child{border-bottom:none}
.ritual-mark{width:16px;height:16px;border-radius:4px;display:inline-flex;align-items:center;justify-content:center;font-size:10px;font-weight:700;flex-shrink:0}
.ritual-pass .ritual-mark{background:var(--pass);color:#fff}
.ritual-fail .ritual-mark{background:var(--fail);color:#fff}
.ritual-skip .ritual-mark{background:transparent;border:1.5px solid var(--line);color:var(--muted-2)}
.ritual-name{font-weight:600;width:110px;flex-shrink:0}
.ritual-detail{color:var(--muted);font-weight:400}
.ritual-fail .ritual-detail{color:var(--fail)}
.finding-panel{margin-top:16px;border-radius:12px;padding:14px 18px;border:1px solid var(--line)}
.finding-panel.finding-fail{background:var(--fail-soft);border-color:var(--fail)}
.finding-panel.finding-gap{background:var(--fail-soft);border-color:var(--fail)}
.finding-panel.finding-summary{background:transparent;border-color:var(--line)}
.finding-summary .finding-label{color:var(--muted)}
.finding-label{font-family:var(--mono);font-size:11px;font-weight:600;letter-spacing:1px;text-transform:uppercase;color:var(--fail);margin-bottom:6px}
.finding-text{font-size:13.5px;color:var(--ink);margin-bottom:6px}
.finding-meta{font-family:var(--mono);font-size:11.5px;color:var(--muted)}
.records-table{border-collapse:collapse;width:100%;font-size:12.5px}
.records-table th,.records-table td{padding:8px 10px;border:1px solid var(--line);text-align:left}
.records-table th{background:var(--paper-2);font-family:var(--mono);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.rec-row.rec-altered{background:var(--fail-soft)}
.rec-row.rec-flagged{background:rgba(179,38,30,0.03)}
.rec-row.rec-gap{background:var(--fail-soft);font-style:italic;color:var(--muted)}
.g-nodes{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:20px}
.gn{border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:200px;max-width:340px;background:#fff}
.gn-capsule{border-color:var(--accent);background:var(--accent-soft)}
.gn-offer_terms{border-color:var(--pass);background:var(--pass-soft)}
.gn-wicket_manifest{border-color:#f59e0b;background:#fffbeb}
.gn-opaque{border-style:dashed;opacity:.85}
.gn-type{display:block;font-family:var(--mono);font-size:11px;font-weight:600;letter-spacing:.5px;text-transform:uppercase;color:var(--muted);margin-bottom:6px}
.gn-digest{display:block;font-size:11px;word-break:break-all;color:var(--ink)}
.opaque-badge{font-size:10px;font-weight:700;letter-spacing:.5px;background:var(--muted);color:#fff;padding:1px 6px;border-radius:4px;vertical-align:middle}
.opaque-note{font-size:12px;color:var(--muted);margin-top:6px;font-style:normal}
.g-edges{margin-top:4px}
.etable{border-collapse:collapse;width:100%;font-size:12.5px;margin-bottom:20px}
.etable th,.etable td{padding:6px 10px;border:1px solid var(--line);text-align:left}
.etable th{background:var(--paper-2);font-family:var(--mono);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.etype{font-family:var(--mono);font-weight:600}
.etype-attests_over{color:var(--pass)}
.etype-chains_to{color:var(--accent)}
.etype-commits_to{color:#f59e0b}
.etype-effect_response{color:var(--muted)}
.pltable{border-collapse:collapse;width:100%;font-size:12.5px}
.pltable th,.pltable td{padding:7px 10px;border:1px solid var(--line);text-align:left;vertical-align:top}
.pltable th{background:var(--paper-2);font-family:var(--mono);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.pl-withheld{color:#f59e0b;font-weight:700;font-family:var(--mono);font-size:12px}
.pl-revealed{color:var(--pass);font-weight:600;font-family:var(--mono);font-size:12px}
.pl-match{color:var(--pass);font-weight:700;font-family:var(--mono);font-size:12px}
.pl-mismatch{color:var(--fail);font-weight:700;font-family:var(--mono);font-size:12px}
.pl-ctx{color:var(--muted);font-family:var(--mono);font-size:11px}
.pl-payload{max-width:340px}
.pl-payload-details summary{cursor:pointer;color:var(--muted);font-family:var(--mono);font-size:11.5px}
.pl-payload-details summary code{color:var(--ink)}
.pl-payload-full{margin-top:6px}
.pl-payload-full pre{white-space:pre-wrap;word-break:break-word;background:var(--paper-2);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font-size:11.5px;max-height:280px;overflow:auto;margin:0}
.pl-payload-truncated{color:#f59e0b;font-size:11px;margin:6px 0 0}
.pl-payload-digests{display:flex;flex-direction:column;gap:2px;margin-top:6px;font-size:11px;color:var(--muted);font-family:var(--mono)}
.pl-payload-digests code{color:var(--ink)}
.chain-table{border-collapse:collapse;width:100%;font-size:13px;margin-bottom:16px}
.chain-table th,.chain-table td{padding:8px 12px;border:1px solid var(--line);text-align:left;vertical-align:middle}
.chain-table th{background:var(--paper-2);font-family:var(--mono);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.chain-table tr.chain-row{cursor:pointer}
.chain-table tr.chain-active td{background:var(--accent-soft);font-weight:600}
.chain-table tr.chain-row:hover td{background:var(--paper-2)}
.chain-nav-btns{display:flex;align-items:center;gap:16px;margin-top:12px}
.chain-pos{font-size:13px;color:var(--muted);flex:1;text-align:center}
.gn-capsule-prev .gn-digest{color:var(--accent);text-decoration:underline;cursor:pointer}
.reg-panel{margin:24px 0;border:1px solid var(--line);border-radius:12px;overflow:hidden}
.reg-panel summary{padding:14px 18px;cursor:pointer;font-size:14px;font-weight:600;background:var(--paper-2);list-style:none;display:flex;align-items:center;gap:10px;user-select:none}
.reg-panel summary::-webkit-details-marker{display:none}
.reg-panel summary::before{content:'▶';font-size:10px;color:var(--muted);transition:transform .15s;flex-shrink:0}
.reg-panel[open] summary::before{transform:rotate(90deg)}
.reg-panel-body{padding:16px 18px}
.reg-disclaimer{font-size:12.5px;color:var(--muted);font-style:italic;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid var(--line)}
.reg-table{border-collapse:collapse;width:100%;font-size:12.5px}
.reg-table th,.reg-table td{padding:8px 10px;border:1px solid var(--line);text-align:left;vertical-align:top}
.reg-table th{background:var(--paper-2);font-family:var(--mono);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.reg-prop{font-family:var(--mono);font-size:11px;background:var(--paper-2);border:1px solid var(--line);border-radius:4px;padding:1px 5px;white-space:nowrap;display:inline-block;margin-bottom:2px}
"""

#: Browser bundle built from the AAC release pinned in viewer/package.json.
#: It is loaded before either presentation controller so their crypto calls
#: share the canonical TypeScript implementation.
AAC_CRYPTO_JS = (Path(__file__).resolve().parent.parent / "viewer" / "dist" / "aac-crypto.js").read_text(
    encoding="utf-8"
)

#: Witness checks for the bundle page (viewer/src/witness.js, built on its
#: own from aac-crypto.js: it needs only cborg and the agent-action-capsule
#: receipt decoder). Exposes ``WitnessCheck``.
WITNESS_CHECK_JS = (Path(__file__).resolve().parent.parent / "viewer" / "dist" / "witness-check.js").read_text(
    encoding="utf-8"
)

#: A published witness list the bundle page offers its reader, never applies
#: on its own: a verbatim copy of capsule-emit's witnesses.json (the source
#: and commit below), shipped with the page because the page fetches nothing.
#: The reader may use it, or a list of their own, or none.
PUBLISHED_WITNESS_LIST_SOURCE = {
    "url": "https://github.com/action-state-group/capsule-emit/blob/main/witnesses.json",
    "commit": "3a5696f27d3cb3b03d6a6213c8849f7602964a15",
    "date": "2026-10-03",
}
_PUBLISHED_WITNESS_LIST = json.loads(
    (Path(__file__).resolve().parent / "published-witnesses.json").read_text(encoding="utf-8")
)
WITNESS_LIST_JS = (
    "globalThis.PUBLISHED_WITNESS_LIST="
    + json.dumps({"source": PUBLISHED_WITNESS_LIST_SOURCE, "list": _PUBLISHED_WITNESS_LIST}, sort_keys=True)
    .replace("<", "\\u003c")
    .replace(">", "\\u003e")
    .replace("&", "\\u0026")
    + ";\n"
)

#: Which records a producer signed, and what the pages say about the rest.
#: Spliced into CAPSULE_JS and BUNDLE_JS so the two pages share one copy.
SIGNATURE_JS = r"""/* ---------- producer signatures ----------
 * A record its producer did not sign is never counted as evidence. The verdict
 * per record is the AAC library's (verifyRecordSignature), recomputed from the
 * record's own content; this page only presents it. One of "signed",
 * "unsigned", "invalid" or "unchecked" per record, by position. */
async function gradeProducerSignatures(records){
  var canCheck=false;
  try{ canCheck=await AacCrypto.probeEd25519(); }catch(ex){}
  var digestFailed={};
  var grades=await Promise.all(records.map(async function(record,i){
    var c=unwrapEnvelope(record);
    var r;
    /* the library rejects when a digest could not be computed and nothing else
     * proves the envelope invalid; an "invalid" it returns is believed */
    try{ r=await AacCrypto.verifyRecordSignature(c); }
    catch(ex){ if(AacCrypto.isComputationFailure(ex))digestFailed[i]=true; return "unchecked"; }
    if(r.verdict==="unclaimed")return "unsigned";
    /* the library's verdict is about format "4" content */
    if(unsupportedFormat(c)!==null)return "unchecked";
    /* the library verifies the parsed value, which shows 1.0 as 1 */
    if(holdsDisallowedNumber(c))return "unchecked";
    if(r.verdict==="authored")return "signed";
    /* "invalid" says nothing about the signature when this page could not
     * check it: no Ed25519 here, or no key for the record (ML-DSA). */
    if(r.verdict==="invalid"&&canCheck&&!r.messages.some(function(m){return m.indexOf("(envelope_key_unresolved)")>=0;}))
      return "invalid";
    return "unchecked";
  }));
  /* which records were left unchecked because a digest failed, not for another reason */
  grades.digestFailed=digestFailed;
  return grades;
}

/* ---------- what this page can check ----------
 * Only a format_version "4" body can be compared with its capsule_id here. A
 * record naming another format is not checked: never a match, never a
 * mismatch. */
var SUPPORTED_FORMAT="4";
function unsupportedFormat(c){
  return c&&typeof c.format_version==="string"&&c.format_version!==SUPPORTED_FORMAT?c.format_version:null;
}
/* A record of another format may put any type in any field, so the page draws
 * only these, and only when they are strings. */
function displayable(item){
  if(item&&item.buyer_capsule&&item.seller_capsule){
    var buyer=displayable(item.buyer_capsule),seller=displayable(item.seller_capsule);
    if(buyer===item.buyer_capsule&&seller===item.seller_capsule)return item;
    return Object.assign({},item,{buyer_capsule:buyer,seller_capsule:seller});
  }
  var c=item&&unwrapEnvelope(item);
  if(!c||unsupportedFormat(c)===null)return item;
  var strings=function(o,keys){var out={};keys.forEach(function(k){if(o&&typeof o[k]==="string")out[k]=o[k];});return out;};
  var r=strings(c,["capsule_id","format_version","action_type","timestamp","signature","key_id"]);
  r.chain=strings(c.chain,["parent_capsule_id"]);
  r.model_attestation={compute_attestation:strings((c.model_attestation||{}).compute_attestation,["agent_input_digest","agent_output_digest"])};
  if(c===item){r.signed_statement=item.signed_statement;return r;}
  return{capsule:r,disclosures:item.disclosures,signed_statement:item.signed_statement};
}
/* A record may put any JSON in any field. What the drawing code reads from it:
 * each field below with the type named, or absent. Every check reads the record
 * as given, never this copy: dropping a field would change its digest. */
var DRAWN_FIELDS={capsule_id:"string",action_type:"string",timestamp:"string",operator:"string",
  chain:{parent_capsule_id:"string"},
  disposition:{decision:"string",verdict_class:"string",approver:"string",human_disposed:"boolean"},
  assurance:{attestation_mode:"string",effect_mode:"string"},
  model_attestation:{compute_attestation:{agent_input_digest:"string",agent_output_digest:"string"}},
  references:[{type:"string",digest:"string"}]};
function typed(value,shape){
  if(typeof shape==="string")return typeof value===shape?value:undefined;
  if(Array.isArray(shape))return Array.isArray(value)?value.map(function(x){return typed(x,shape[0])||{};}):undefined;
  if(!value||typeof value!=="object"||Array.isArray(value))return undefined;
  var out={};
  Object.keys(shape).forEach(function(k){var t=typed(value[k],shape[k]);if(t!==undefined)out[k]=t;});
  return out;
}
function drawn(record){return typed(record&&unwrapEnvelope(record),DRAWN_FIELDS)||{};}
/* A bilateral binding states no capsule_id of its own: its integrity is that
 * of its two sides. The worst of the two results stands for it. */
function isBinding(c){return!!c&&carriesNoCapsuleId(c)&&!!c.buyer_capsule&&!!c.seller_capsule;}
var ID_ONLY_DETAIL="not checked — a side of this two-party record carries only its capsule_id, so there is no body to compare";
function idOnlySide(side){
  return Object.keys(side).length===1?{ok:null,stated:side.capsule_id,recomputed:null,unchecked:true,idOnly:true}:null;
}
function bindingResult(sides){
  var worst=sides.filter(bodyDiffers)[0]
    ||sides.filter(function(r){return r.ok===false;})[0]
    ||sides.filter(function(r){return r.unsupported!=null;})[0]
    ||sides.filter(function(r){return r.ok!==true;})[0]
    ||sides[0];
  return Object.assign({binding:true},worst);
}
function formatDetail(versions){
  var n=versions.length,named=versions.filter(function(v,i){return versions.indexOf(v)===i;});
  return "not checked — "+n+" record"+(n===1?" uses":"s use")+" a format this page does not support (format_version "
    +named.map(function(v){return '"'+v+'"';}).join(", ")+")";
}
var UNCHECKED_DETAIL="not checked — this browser cannot compute the digest";
/* A format "4" record that is invalid, which is not the same as altered. */
function invalidDetail(idr){
  return 'record is not a valid format_version "4" record: '+idr.invalid+". "+
    (idr.recomputed?"Its body matches its capsule_id":"Its capsule_id could not be recomputed")+", but the record is invalid.";
}
/* Whether the body was compared and differs. */
function bodyDiffers(idr){return!!idr&&idr.ok===false&&!idr.invalid;}
var MISMATCH_NOTE="✕ digest_mismatch, not verified evidence";
var FORMAT_NOTE="– unsupported format, not checked";
var UNCHECKED_NOTE="– capsule_id not checked, not verified evidence";
var INVALID_NOTE="✕ not a valid record, not verified evidence";
/* The records-table note an integrity result calls for, or null. */
function integrityNote(idr){
  if(idr&&idr.differs)return "✕ "+faultOf(idr.differs).code+", not verified evidence";
  if(!idr||idr.ok===true)return null;
  if(idr.unsupported!=null)return FORMAT_NOTE;
  if(idr.unchecked)return UNCHECKED_NOTE;
  return idr.invalid?INVALID_NOTE:MISMATCH_NOTE;
}
/* The Integrity row when nothing failed but not every record was compared. */
function checkedGaps(gaps,integrity){
  return gaps.filter(function(g){var r=integrity&&integrity[g.afterIdx];return!r||(r.unsupported==null&&!r.unchecked);});
}
function notComparedStage(integrity){
  var results=integrity||[];
  var versions=results.filter(function(r){return r&&r.unsupported!=null;}).map(function(r){return r.unsupported;});
  if(versions.length)return{name:"Integrity",status:"skip",detail:formatDetail(versions)};
  var unchecked=results.filter(function(r){return r&&r.unchecked;});
  if(unchecked.length)return{name:"Integrity",status:"skip",detail:unchecked.every(function(r){return r.idOnly;})?ID_ONLY_DETAIL:UNCHECKED_DETAIL};
  return null;
}

/* ---------- authoritative digest verification (async — crypto.subtle) ----------
 * parseAac's privlog entries carry matchOk:null until a REVEALED field's
 * payload is actually hashed and compared against its committed digest.
 * This is the single, awaited source of truth for that comparison — both
 * the displayed privilege log (buildBundlePrivlog) and the verdict logic
 * (crossCheckSelfReport, evaluateBundleRitual's Integrity stage) call this
 * rather than each re-deriving (or worse, silently skipping) it. A prior
 * version of this file computed the digest only inside the DOM-rendering
 * path — after the ritual/cross-check verdicts had already been decided —
 * so a genuine digest mismatch could never flip either verdict. Fixed here:
 * a verification check that can't reject anything isn't a check. */
/* Total: input the library throws on is "not checked", never a match, never a
 * mismatch, and never takes the rest of the page with it. */
async function verifyCapsuleDigests(cap,disclosures){
  try{
    return await compareRecord(cap,disclosures);
  }catch(ex){
    console.error("record check failed",ex);
    return{privlog:[],failed:true};
  }
}
/* Whether any part of a record's check could not be run. */
function notRun(g){return!!g.failed||g.privlog.some(function(e){return e.uncomputed;});}
async function compareRecord(cap,disclosures){
  if(isBinding(cap)){
    /* each side's disclosure is compared with that side; the terms are the binding's own */
    var own=cap.disclosures||{};
    var terms=await compareDisclosed(parseAac({buyer_capsule:{capsule_id:cap.buyer_capsule.capsule_id},
      seller_capsule:{capsule_id:cap.seller_capsule.capsule_id},sealed_terms_hash:cap.sealed_terms_hash,terms:cap.terms}),cap,null);
    var buyer=await verifyCapsuleDigests(cap.buyer_capsule,own.buyer);
    var seller=await verifyCapsuleDigests(cap.seller_capsule,own.seller);
    return{privlog:terms.privlog.concat(buyer.privlog,seller.privlog),failed:!!(terms.failed||buyer.failed||seller.failed),
      uncommitted:(cap.terms!=null&&!isH64(cap.sealed_terms_hash)?1:0)+(buyer.uncommitted||0)+(seller.uncommitted||0),
      unknownForm:(buyer.unknownForm||0)+(seller.unknownForm||0)};
  }
  return compareDisclosed(parseAac(disclosures?{capsule:cap,disclosures:disclosures}:cap),cap,disclosures);
}
async function compareDisclosed(g,cap,disclosures){
  if(typeof crypto==="undefined"||!crypto.subtle)return g;  // no WebCrypto: leave matchOk null (skip, not a fabricated pass)
  var de3=null;
  try{
    var envelope=await AacCrypto.verifyDisclosureEnvelope({capsule:cap,disclosures:disclosures||{}});
    de3=Object.create(null);
    envelope.disclosureFindings.forEach(function(f){de3[f.member]=f.code;});
    /* a disclosed value the record commits no digest for is never compared */
    var codes=unsupportedFormat(cap)!==null?[]:Object.keys(de3).map(function(m){return de3[m];});
    /* committed in a form the library does not know: no digest here speaks for it */
    g.unknownForm=codes.filter(function(code){return code==="disclosure_unchecked";}).length;
    g.uncommitted=codes.filter(function(code){
      return["disclosure_match","disclosure_mismatch","disclosure_unchecked"].indexOf(code)<0;}).length;
  }catch(ex){
    /* a digest that could not be computed is not a finding about the record */
    if(AacCrypto.isComputationFailure(ex))g.failed=true;
    console.error("disclosure check failed",ex);
  }
  for(var i=0;i<g.privlog.length;i++){
    var e=g.privlog[i];
    var member=e.id==="agent input"?"agent_input":e.id==="agent output"?"agent_output":null;
    if(e.withheld||e.unsupported||(!member&&e._revPayload==null))continue;
    if(member){
      if(!de3){e.uncomputed=true;continue;}
      if(de3[member]==="disclosure_unchecked"){e.unknownForm=true;continue;}
      if(de3[member]==="disclosure_match"){e.matchOk=true;e._recomputedDigest=e.digest;continue;}
      /* the library's mismatch stands: the digest differs, or the value is not in
       * the form the record names for it. Which of the two, for a record that
       * names a form, only a digest computed here can say */
      if(de3[member]==="disclosure_mismatch"){
        e.matchOk=false;
        try{e._recomputedDigest=await AacCrypto.jsonDigest(e._revPayload);}catch(ex){}
        var names=((cap.model_attestation||{}).compute_attestation||{})[member+"_commitment"]!==undefined;
        /* no digest here: the value has none, or this record's mismatch may be
         * about the form alone; with no form named, the library compared digests */
        e.fault=e._recomputedDigest===e.digest?"form":e._recomputedDigest!==undefined?"digest":
          !hasCanonicalForm(e._revPayload)?"noDigest":names?"unknown":"digest";
        continue;
      }
    }
    try{
      var hex=await AacCrypto.jsonDigest(e._revPayload);
      e.matchOk=(hex===e.digest);
      e._recomputedDigest=hex;
    }catch(ex){
      /* a disclosed member with no canonical form (a float, which no sealed
       * field can hold) is not the sealed value; any other failure is ours */
      if(member&&!hasCanonicalForm(e._revPayload)){e.matchOk=false;e.fault="noDigest";continue;}
      e.uncomputed=true;console.error("digest not computed",ex);
    }
  }
  /* the context says what was done with a carried payload, from what came of it */
  g.privlog.forEach(function(e){
    if(e.withheld||e.matchOk===null||(e.type!=="agent_input"&&e.type!=="agent_output"))return;
    e.ctx="payload carried in fragment; "+(faultOf(e).context||"recomputed against committed digest");
  });
  return g;
}
function hasCanonicalForm(value){
  try{AacCrypto.canonicalPayloadText(value);return true;}catch(ex){return false;}
}

/* One record against everything disclosed for it: the bundle's table and the
 * record's own Disclosure Envelope are each compared, so neither hides what the
 * other says. */
async function checkRecordDisclosures(item,table){
  var c=unwrapEnvelope(item),id=idOf(c),sources=[];
  if(table&&Object.prototype.hasOwnProperty.call(table,id))sources.push(table[id]);
  if(c!==item&&item.disclosures!==undefined)sources.push(item.disclosures);
  var checks=[];
  for(var i=0;i<(sources.length||1);i++)checks.push(await verifyCapsuleDigests(c,sources[i]));
  if(checks.length===1)return checks[0];
  var shown={};
  checks.forEach(function(g){g.privlog.forEach(function(e){if(!e.withheld)shown[e.id]=true;});});
  /* two sources: each row says which one it came from */
  var from=function(rows,source){return rows.map(function(e){return e.withheld?e:Object.assign({},e,{ctx:e.ctx+" · from "+source});});};
  return{
    privlog:from(checks[0].privlog.filter(function(e){return!e.withheld||!shown[e.id];}),"the bundle's disclosure table")
      .concat(from(checks[1].privlog.filter(function(e){return!e.withheld;}),"the record's own envelope")),
    failed:checks.some(function(g){return g.failed;}),
    uncommitted:checks.reduce(function(n,g){return n+(g.uncommitted||0);},0),
    unknownForm:checks.reduce(function(n,g){return n+(g.unknownForm||0);},0)};
}
/* Compares each record's disclosed values once and adds what came of it to its
 * integrity result: "differs" (the first value that is not the one committed),
 * "uncommitted" (how many values have no committed digest, so were never compared),
 * "unknownForm" (how many are committed in a form this page does not know) and
 * "matched" (by type, the values that matched, a salted pair without its salt). The body's own verdict stands
 * beside it. */
async function compareDisclosures(records,integrity,table){
  for(var i=0;i<records.length;i++){
    var g=await checkRecordDisclosures(records[i],table);
    var idr=integrity[i],body=idr.ok;
    if(notRun(g)&&idr.ok!==false)idr={ok:null,stated:idr.stated,recomputed:null,unchecked:true,binding:idr.binding};
    var matched={};
    var committed=((unwrapEnvelope(records[i]).model_attestation||{}).compute_attestation)||{};
    g.privlog.forEach(function(e){
      if(e.matchOk===true)matched[e.type]={value:committed[e.type+"_commitment"]==="salted-pair/1"?e._revPayload.value:e._revPayload};
    });
    integrity[i]=Object.assign({},idr,{body:body,differs:g.privlog.filter(function(e){return e.matchOk===false;})[0]||null,
      uncommitted:g.uncommitted||0,unknownForm:g.unknownForm||0,matched:matched});
  }
}
function uncommittedDetail(n){
  return "not checked — "+(n===1?"a disclosed value has no committed digest in its record, so it was not compared":
    n+" disclosed values have no committed digest in their records, so they were not compared");
}
function unknownFormDetail(n){
  return "not checked — "+(n===1?"a disclosed value is committed in a form this page does not know, so it was not compared":
    n+" disclosed values are committed in a form this page does not know, so they were not compared");
}
/* Why a disclosed value failed, and what each place of the page says of it. */
var DISCLOSURE_FAULTS={
  digest:{code:"digest_mismatch",row:"no longer matches its fingerprint",text:"is not the value that was sealed.",status:"MISMATCH",
    banner:"DISCLOSED VALUE MISMATCH</span> — a value disclosed for this record is not the one it committed to"},
  noDigest:{code:"digest_mismatch",context:"it has no canonical form, so no digest",row:"— it is not the value that was sealed",
    text:"has no canonical form, so it is not the value that was sealed.",status:"MISMATCH",
    banner:"DISCLOSED VALUE MISMATCH</span> — a value disclosed for this record is not the one it committed to"},
  form:{code:"disclosure_wrong_form",row:"matches its fingerprint but is not in the form the record names for it",
    text:"hashes to the committed digest, but it is not in the form the record names for this value.",status:"not in the form the record names",
    banner:"DISCLOSED VALUE NOT VALID</span> — a value disclosed for this record is not in the form the record names for it"},
  unknown:{code:"disclosure_invalid",context:"its digest could not be computed here",row:"does not verify against the record's commitment",
    text:"does not verify against the record's commitment. Its digest could not be computed here, so this page cannot say why.",status:"does not verify",
    banner:"DISCLOSED VALUE NOT VALID</span> — a value disclosed for this record does not verify against the record's commitment"}
};
function faultOf(e){return DISCLOSURE_FAULTS[e.fault||"digest"];}
/* What the Integrity row and the finding say of a disclosed value that failed. */
function disclosureFailure(e){
  var fault=faultOf(e);
  return{code:fault.code,detail:"record fails at stage "+fault.code+" — "+e.ctx+" "+fault.row,
    text:e.id+" ("+e.ctx+") "+fault.text,
    meta:"failed stage: "+fault.code+" · field group: "+e.ctx+" · digest "+e.digest.slice(0,8)+"…"};
}
/* The privacy log's status for a disclosed value. */
function revealedStatusHtml(e){
  return e.matchOk===true?"<span class='pl-match'>REVEALED · ✓ match</span>":
    e.matchOk===false?"<span class='pl-mismatch'>REVEALED · ✗ "+faultOf(e).status+"</span>":
    "<span class='pl-revealed'>REVEALED"+(e.unsupported?" · not checked: unsupported record format":
      e.unknownForm?" · not checked: unknown commitment form":e.uncomputed?" · not checked":"")+"</span>";
}
/* The Integrity row when nothing failed: a pass only when everything was compared. */
function unfailedIntegrityStage(records,integrity){
  if(!records.length)return{name:"Integrity",status:"skip",detail:"not checked — there are no records to compare"};
  var gap=notComparedStage(integrity);
  if(gap)return gap;
  var bare=records.filter(function(r){var c=unwrapEnvelope(r);return carriesNoCapsuleId(c)&&!isBinding(c);}).length;
  if(bare)return{name:"Integrity",status:"skip",detail:"not checked — "+bare+" record"+(bare===1?" carries":"s carry")+
    " no capsule_id, so there is no fingerprint to compare"};
  var uncommitted=integrity.reduce(function(n,r){return n+(r.uncommitted||0);},0);
  if(uncommitted)return{name:"Integrity",status:"skip",detail:uncommittedDetail(uncommitted)};
  var unknownForm=integrity.reduce(function(n,r){return n+(r.unknownForm||0);},0);
  if(unknownForm)return{name:"Integrity",status:"skip",detail:unknownFormDetail(unknownForm)};
  return{name:"Integrity",status:"pass",detail:"every record matches its fingerprint"};
}

/* The body's own verdict, whatever its disclosures came to. */
function bodyVerdict(r){return r.body!==undefined?r.body:r.ok;}
var SIGNATURE_ROW={
  unsigned:"– unsigned, not verified evidence",
  invalid:"✕ producer signature does not verify, not verified evidence",
  unchecked:"– producer signature not checked, not verified evidence"
};
function rowNote(grade,citesAltered){
  return (grade==="signed"?"✓ verifies":SIGNATURE_ROW[grade])+(citesAltered?" · cites an altered record":"");
}
/* A capsule_id is page input: only a string is safe to slice or use as a key. */
function idOf(c){return typeof c.capsule_id==="string"?c.capsule_id:"";}
/* A bilateral binding or MachineMandate carries no capsule_id by design. An
 * input that has the field at all is a record. */
function carriesNoCapsuleId(c){
  if(!c||typeof c!=="object"||"capsule_id" in c)return false;
  /* each side the graph draws as a capsule: parseAac asks the same of its id */
  var held=function(x){return!!x&&isH64(x.capsule_id);};
  return(held(c.buyer_capsule)&&held(c.seller_capsule))||isMachineMandate(c);
}
function lacksUsableId(c){return!!c&&!carriesNoCapsuleId(c)&&!isH64(c.capsule_id);}
var NO_ID_NOTE="✕ no usable capsule_id, not verified evidence";
/* A record with no 64-hex capsule_id has no fingerprint to match, so Integrity
 * fails and names it by position. "" when every record has one. */
function unusableIdDetail(records){
  var bad=[];
  records.forEach(function(record,i){
    var c=unwrapEnvelope(record);
    if(!c||lacksUsableId(c))bad.push(i+1);
  });
  if(!bad.length)return "";
  return "record"+(bad.length===1?" ":"s ")+bad.join(", ")+": capsule_id is missing or not 64 hex characters, so "+
    (bad.length===1?"its fingerprint":"their fingerprints")+" cannot be checked";
}
/* [one record, several records] */
var NOT_COUNTED={
  unsigned:["carries no producer signature","carry no producer signature"],
  invalid:["has a producer signature that does not verify","have a producer signature that does not verify"],
  unchecked:["has a producer signature this page could not check","have a producer signature this page could not check"],
  mismatch:["does not match its capsule_id","do not match their capsule_id"],
  disclosure:null, /* worded in summarizeBundle */
  wrong_form:["discloses a value that is not in the form the record names","disclose values that are not in the form their records name"],
  unverified_value:["discloses a value that does not verify against its commitment","disclose values that do not verify against their commitments"],
  format:["uses a format this page does not support","use a format this page does not support"],
  invalid_record:["is not a valid record","are not valid records"],
  uncompared:["could not be compared with its capsule_id","could not be compared with their capsule_id"],
  no_id:["has no usable capsule_id","have no usable capsule_id"]
};

/* The plain-language summary of the signed records only, then one sentence per
 * group of records left out, naming each. */
function summarizeBundle(records,grades,integrity){
  var counted=[],left={};
  records.forEach(function(record,i){
    var idr=integrity&&integrity[i];
    var group=idr&&idr.unsupported!=null?"format":grades[i]!=="signed"?grades[i]:(idr&&idr.ok!==true)?
      (lacksUsableId(unwrapEnvelope(record))?"no_id":idr.unchecked?"uncompared":idr.invalid?"invalid_record":"mismatch"):
      idr&&idr.differs?{form:"wrong_form",unknown:"unverified_value"}[idr.differs.fault]||"disclosure":null;
    if(!group){counted.push(record);return;}
    var id=unwrapEnvelope(record).capsule_id;
    (left[group]=left[group]||[]).push(isH64(id)?id.slice(0,16):"record "+(i+1));
  });
  var lines=Object.keys(NOT_COUNTED).filter(function(g){return left[g];}).map(function(g){
    var n=left[g].length;
    if(g==="disclosure")return n+(n===1?" record discloses a value that does not match its committed digest and is":
      " records disclose values that do not match their committed digests and are")+
      " left out of "+(counted.length?"the counts above":"this summary's counts")+": "+left[g].join(", ")+".";
    return n+" record"+(n===1?" "+NOT_COUNTED[g][0]+" and is":"s "+NOT_COUNTED[g][1]+" and are")+
      " not counted: "+left[g].join(", ")+".";
  });
  var summary=describeBundle(counted,lines.length>0);
  if(!lines.length)return summary;
  var unverified=grades.indexOf("signed")<0&&!(left.format&&left.format.length===records.length);
  if(!summary)summary={code:"summary",label:"What these records say",
    text:!unverified?(records.length===1?"This record is not counted.":"No record here is counted."):
      records.length===1?"This record has no verified producer signature, so it is not counted.":
      "No record here has a verified producer signature, so none is counted.",
    meta:"plain-language summary of the fields carried; it adds no check of its own"};
  summary.text=summary.text+" "+lines.join(" ");
  return summary;
}

/* The producer-signature check row. Never green: a signature that verifies
 * under a key the record itself names says nothing about who signed (the
 * capsule page's rule and words). */
function signatureStage(grades){
  var name="Producer signatures";
  var total=grades.length;
  var count=function(g){return grades.filter(function(x){return x===g;}).length;};
  var invalid=count("invalid"),unchecked=count("unchecked"),unsigned=count("unsigned");
  var bits=[];
  var of=function(n,one,many){return n+" of "+total+" record"+(total===1?"":"s")+" "+(n===1?one:many);};
  if(invalid)bits.push(of(invalid,"has a producer signature that does not verify","have a producer signature that does not verify"));
  if(unchecked)bits.push(of(unchecked,"has a producer signature this page could not check","have a producer signature this page could not check"));
  if(unsigned)bits.push(of(unsigned,"has no producer signature","have no producer signature"));
  if(invalid)return{name:name,status:"fail",detail:bits.join("; ")};
  if(unchecked)return{name:name,status:"skip",detail:"not checked — "+bits.join("; ")};
  if(unsigned||!total)return{name:name,status:"skip",detail:bits.join("; ")||"no records"};
  return{name:name,status:"skip",
    detail:"signature verifies against a key supplied with the record — this shows the bytes are unaltered since signing, not who signed them"};
}

"""

#: JS for the capsule verification page (served at /static/capsule.js).
MANDATE_JS = r"""/* The pinned AEP and EARs are recognised by the whole file, as Python's
 * is_machine_mandate does: SHA-256 of its canonical JSON (sorted keys, compact).
 * Generic eat_profile/action_hash shapes are NOT claimed (neutrality boundary:
 * those patterns would attribute third-party payloads to MachineMandate without
 * the profile owner's consent).
 * Source: tyche-institute/machine-mandate@524e6a3 */
var _MM_PINNED_DIGESTS=[
  "63bc7577d7929da79db0d6b045dd1cbdd2e9fb0a708618e3a5093869b8c2bdce", /* demo.aep.json */
  "8cd9e0588b83416891ff1c4480767daeeaa2d82324dc01bda4114f6c2e98c2b3", /* ear-A_good_fresh.json */
  "4ac69f7b8524a7084be503196d3b0a3aaedac99b42422ae6fe5be198ffb3b2a2"  /* ear-B_outcome_swapped.json */
];

/* JSON.parse rounds an integer beyond 2^53 (the EARs carry one) and reads 1.0
 * as 1, so every object the page parses keeps a twin holding the source text:
 * each string prefixed "s", each number a string prefixed "n". */
var _jsonTwins=new WeakMap();
/* Whether some object in the text names one key twice, so that which value a
 * reader takes depends on the reader. For text JSON.parse accepts. */
function repeatsKey(text){
  var open=[],string=null,marks=/["{}\[\]:]/g,m;
  while((m=marks.exec(text))){
    var c=m[0];
    if(c==='"'){
      var end=m.index+1;
      while(end<text.length&&text.charAt(end)!=='"')end+=text.charAt(end)==="\\"?2:1;
      string=[m.index,end+1];marks.lastIndex=end+1;
    }else if(c==="{")open.push(new Set());
    else if(c==="[")open.push(null);
    else if(c===":"){
      var keys=open[open.length-1],key=JSON.parse(text.slice(string[0],string[1]));
      if(keys.has(key))return true;
      keys.add(key);
    }else open.pop();
  }
  return false;
}
function parsePageJson(text){
  var value=JSON.parse(text);
  /* one short token at a time: a regex matching a whole string overflows on a
   * large one */
  var inString=false;
  var twin=JSON.parse(text.replace(/\\.|"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g,function(t){
    if(t==='"'){inString=!inString;return inString?'"s':t;}
    return inString||t.charAt(0)==="\\"?t:'"n'+t+'"';
  }));
  var todo=[[value,twin]];
  while(todo.length){
    var pair=todo.pop(),v=pair[0],t=pair[1];
    if(!v||typeof v!=="object")continue;
    _jsonTwins.set(v,t);
    Object.keys(v).forEach(function(k){todo.push([v[k],t[Array.isArray(v)?k:"s"+k]]);});
  }
  return value;
}
/* A record holds no number but a whole one in the safe range, written as such.
 * A parsed value does not show how its number was written (1.0 reads as 1), so
 * the source twin is read where the record has one. */
var NUMBER_NOT_ALLOWED="it holds a number the format does not allow";
function holdsDisallowedNumber(record){
  var todo=[record];
  while(todo.length){
    var v=todo.pop();
    if(!v||typeof v!=="object")continue;
    var twin=_jsonTwins.get(v),keys=Object.keys(v);
    for(var i=0;i<keys.length;i++){
      var x=v[keys[i]];
      if(typeof x!=="number"){todo.push(x);continue;}
      if(!Number.isSafeInteger(x))return true;
      if(twin&&!/^-?\d+$/.test(twin[Array.isArray(v)?keys[i]:"s"+keys[i]].slice(1)))return true;
    }
  }
  return false;
}
/* The record checked is the record drawn, so an input that can be read as more
 * than one record is not loaded: an envelope that also states a record or a
 * mandate of its own, or a two-party record that also states a capsule_id or has an envelope
 * for a side. */
var AMBIGUOUS_DETAIL="it can be read as more than one record";
function isAmbiguousRecord(x){
  var object=function(o){return!!o&&typeof o==="object";};
  var wraps=function(o){return object(o)&&object(o.capsule);};
  for(;object(x);x=x.capsule){
    var two=!!(x.buyer_capsule&&x.seller_capsule);
    if(two&&("capsule_id" in x||wraps(x.buyer_capsule)||wraps(x.seller_capsule)))return true;
    if(!wraps(x))return false;
    /* an id outside that is the inner record's own names no second record */
    if("capsule_id" in x&&x.capsule_id!==x.capsule.capsule_id)return true;
    if(x.buyer_capsule||x.seller_capsule||isMachineMandate(x))return true;
  }
  return false;
}
/* A record, a list of them, or a {bundle:[...]} of them. */
function holdsAmbiguousRecord(input){
  if(Array.isArray(input))return input.some(isAmbiguousRecord);
  if(isAmbiguousRecord(input))return true;
  return!!input&&Array.isArray(input.bundle)&&input.bundle.some(isAmbiguousRecord);
}
/* Compact JSON of a parsed value. A loop, not recursion, so no depth of
 * nesting stops it. keysOf orders an object's keys, nameOf spells one, and
 * leaf spells any other value. */
function _writeJson(root,keysOf,nameOf,leaf){
  var out=[],todo=[{v:root}];
  while(todo.length){
    var next=todo.pop();
    if(typeof next==="string"){out.push(next);continue;}
    var v=next.v;
    if(!v||typeof v!=="object"){out.push(leaf(v,next.holder,next.key));continue;}
    var list=Array.isArray(v),keys=list?Object.keys(v):keysOf(v);
    todo.push(list?"]":"}");
    for(var i=keys.length-1;i>=0;i--){
      todo.push({v:v[keys[i]],holder:v,key:keys[i]});
      if(!list)todo.push(JSON.stringify(nameOf(keys[i]))+":");
      if(i)todo.push(",");
    }
    todo.push(list?"[":"{");
  }
  return out.join("");
}
/* JSON.stringify, with each parsed number written as its source had it, so a
 * permalink carries the same file. */
function pageStringify(value){
  return _writeJson(value,Object.keys,String,function(v,holder,key){
    var twin=typeof v==="number"&&holder&&_jsonTwins.get(holder);
    return twin?twin[Array.isArray(holder)?key:"s"+key].slice(1):JSON.stringify(v);
  });
}
/* A twin as Python writes it. Where the two escape a string differently
 * (non-ASCII, DEL), neither can spell a pinned file, which has no such string. */
function _canonicalTwin(twin){
  return _writeJson(twin,function(o){return Object.keys(o).sort();},function(k){return k.slice(1);},function(t){
    if(typeof t!=="string")return JSON.stringify(t);
    return t.charAt(0)!=="n"?JSON.stringify(t.slice(1)):t==="n-0"?"0":t.slice(1);
  });
}
/* An object parsePageJson did not read has no twin and is never recognised. */
function _mmIsPinnedAepOrEar(d){
  var t=_jsonTwins.get(d);
  if(!t||typeof d.eat_profile!=="string")return false;
  var digest=AacCrypto.sha256(new TextEncoder().encode(_canonicalTwin(t)));
  var hex=Array.from(digest,function(b){return(b+256).toString(16).slice(1);}).join("");
  return _MM_PINNED_DIGESTS.indexOf(hex)>=0;
}
function isMachineMandate(d){
  var vct="https://vocab.tyche.institute/vct/machine-mandate";
  if(!d)return false;
  /* owner-controlled VCT URI (run credential or mint record) */
  if(d.vct===vct)return true;
  /* mint record has credential_claims.vct */
  if(d.credential_claims&&d.credential_claims.vct===vct)return true;
  /* fixture-scoped AEP/EAR (exact pinned files only) */
  return _mmIsPinnedAepOrEar(d);
}
"""

CAPSULE_JS = r"""
/* Agent Action Capsule — P1 verification surface client.
 * Profile plug-point: add entries to PROFILE_RENDERERS for new profiles.
 * Capsule JSON goes in the URL fragment (#base64) — never sent to this server.
 */
(function(){"use strict";
var capsuleId=document.body.getAttribute("data-capsule-id");
var _capsuleLoaded=false;
var _activeIntegrityPromise=Promise.resolve(null);
var KNOWN_TYPES={"capsule":1,"offer_terms":1,"wicket_manifest":1,"response":1,
  "gate_checks":1,"subject":1,"bilateral_subject":1,"compute_attestation":1,
  "agent_input":1,"agent_output":1};

/* ---------- capsule_id recompute (RFC 8785 JCS + SHA-256) ----------
 * Faithful port of agent-action-capsule's
 * python/agent_action_capsule/canonical.py (normalize / jcs / json_digest /
 * compute_capsule_id -- draft-mih-scitt-agent-action-capsule S2, S5.1). The
 * capsule JSON never leaves the browser (URL-fragment-only), so this is the
 * only place capsule_id<->body integrity is ever checked for what this page
 * actually renders. A capsule whose body does not hash to its own stated
 * capsule_id has been altered after the id was assigned; see
 * verifyCapsuleId, below, and its callers.
 * A number the format does not allow (1.0 included, which the parsed value
 * does not show) is refused before this: see holdsDisallowedNumber.
 * NOTE: this lives in the file's raw Python string segment deliberately --
 * everything after the _MM_RENDER_JS splice below is a NON-raw Python
 * string, which silently halves literal backslashes. Do not move this block
 * past that splice point. */
async function computeCapsuleId(capsule){
  return await AacCrypto.computeCapsuleId(capsule);
}

/* The library rejects with ComputationFailedError when a digest could not be
 * computed and nothing else proves the record invalid, and returns its negative
 * result otherwise. So a returned negative result is believed as it is, and a
 * computation failure is "not checked": never invalid and never a match. */
async function verifyCapsuleId(cap){
  var c=unwrapEnvelope(cap);
  if(isBinding(c))return bindingResult(await Promise.all([c.buyer_capsule,c.seller_capsule].map(function(side){
    return idOnlySide(side)||verifyCapsuleId(side);
  })));
  var stated=(c&&c.capsule_id)||"";
  var format=unsupportedFormat(c);
  if(format!==null)return{ok:null,stated:stated,recomputed:null,unsupported:format};
  if(!isH64(stated))return{ok:null,stated:stated,recomputed:null};
  if(holdsDisallowedNumber(c))return{ok:false,stated:stated,recomputed:null,invalid:NUMBER_NOT_ALLOWED};
  if(typeof crypto==="undefined"||!crypto.subtle)return{ok:null,stated:stated,recomputed:null,unchecked:true};
  var class1;
  try{
    class1=await AacCrypto.verifyClass1(c);
  }catch(ex){
    if(AacCrypto.isComputationFailure(ex))return{ok:null,stated:stated,recomputed:null,unchecked:true,digestFailed:true};
    return{ok:false,stated:stated,recomputed:null,invalid:ex.message};
  }
  var errors=(class1.findings||[]).filter(function(f){return f.severity==="error";});
  var recomputed=class1.capsuleId||null;
  /* a match is only ever one this page's library computed */
  if(class1.ok&&recomputed===stated)return{ok:true,stated:stated,recomputed:recomputed};
  /* a capsule_id in capitals is malformed, whatever the body: the page says
   * which of the two it is, from the id the body has, when that is known */
  if(stated!==stated.toLowerCase()){
    if(recomputed===null)try{recomputed=await computeCapsuleId(c);}catch(ex){recomputed=null;}
    if(recomputed!==null&&recomputed===stated.toLowerCase())
      return{ok:false,stated:stated,recomputed:recomputed,invalid:"capsule_id is not lowercase hex"};
    /* the body is not the one the capitals name: a mismatch, as for lowercase */
    if(recomputed!==null)return{ok:false,stated:stated,recomputed:recomputed};
  }
  if(errors.some(function(f){return f.code==="capsule_id_mismatch";}))return{ok:false,stated:stated,recomputed:recomputed};
  var why=errors.map(function(f){return f.detail||f.code;})[0];
  return{ok:false,stated:stated,recomputed:recomputed,invalid:why||"it fails the record checks"};
}

/* ---------- profile renderers plug-point ---------- */
/* MachineMandate renderer inserted here — Tyche Institute vocabulary only.
 * Source: tyche-institute/machine-mandate@524e6a3. Not an endorsement. */
""" + _MM_RENDER_JS + """
var PROFILE_RENDERERS={"aac":renderAac,"machine-mandate":renderMachineMandate};

""" + MANDATE_JS + """function detectProfile(d){
  if(d&&(d.capsule_id||d.buyer_capsule||(d.capsule&&typeof d.capsule==="object"&&d.capsule.capsule_id)))return"aac";
  if(isMachineMandate(d))return"machine-mandate";
  return"unknown";
}

/* ---------- helpers ---------- */
function isH64(s){return typeof s==="string"&&s.length===64&&/^[0-9a-f]+$/i.test(s);}
/* Disclosure Envelope unwrap: {"capsule":{...unmodified...},"disclosures":{...}} ->
 * the unmodified capsule. A bare capsule (no "capsule" wrapper key, or a
 * bilateral binding with buyer_capsule/seller_capsule) passes through unchanged. */
function unwrapEnvelope(item){return(item&&typeof item==="object"&&item.capsule&&typeof item.capsule==="object")?item.capsule:item;}
function sh(d){return d.slice(0,8)+"…"+d.slice(-4);}
function safe(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}

/* ---------- disclosed-payload rendering (shared helper — same canonicalization as
 * the digest recompute; see test_bundle_js_shared_helpers_match_capsule_js). The
 * bytes hashed against the committed digest and the bytes shown to the reader MUST
 * come from the same function -- a display that re-serializes by a different rule
 * than the RFC 8785 JCS canonicalization canonicalPayloadText uses could show
 * content that doesn't match what was actually verified. In particular a
 * `JSON.stringify(p, Object.keys(p).sort())` key-allow-list replacer drops every
 * nested-object key (rendering nested objects as `{}`); that is the bug this
 * helper replaced, not the rule to restore. */
var PAYLOAD_TRUNCATE_BYTES=8192;
function canonicalPayloadText(payload){
  return AacCrypto.canonicalPayloadText(payload);
}
function payloadPreview(payload){
  var t=canonicalPayloadText(payload);
  return t.length>80?t.slice(0,80)+"…":t;
}
function payloadCellHtml(entry,recomputedDigest){
  if(entry.withheld||entry._revPayload==null||entry.matchOk!==true)return"";
  var full=typeof entry._revPayload==="string"
    ?entry._revPayload
    :canonicalPayloadText(entry._revPayload);
  var bytes=new TextEncoder().encode(full);
  var truncated=bytes.length>PAYLOAD_TRUNCATE_BYTES;
  var shown=truncated?new TextDecoder("utf-8").decode(bytes.slice(0,PAYLOAD_TRUNCATE_BYTES)):full;
  var note=truncated?"<p class='pl-payload-truncated'>truncated for display, full payload is in the URL fragment</p>":"";
  return"<details class='pl-payload-details'><summary><code>"+safe(payloadPreview(entry._revPayload))+"</code></summary>"
    +"<div class='pl-payload-full'><pre>"+safe(shown)+"</pre>"+note
    +"<div class='pl-payload-digests'><div>committed <code>"+safe(entry.digest)+"</code></div>"
    +"<div>recomputed <code>"+safe(recomputedDigest||"")+"</code></div></div></div></details>";
}

function $(id){return document.getElementById(id);}

/* ---------- anchoring-evidence rung (docs/ledger-grade.md §4 twin) ----------
   Same five-value vocabulary as agent_action_capsule.history.RUNGS. This
   surface talks to ONE anchor and reports what IT sees at that anchor — it
   does not claim to know a capsule's full cross-party state (that is the
   library's job). "standalone" here means "not found at this anchor", not
   "no evidence exists anywhere". */
var RUNG_INFO={
  "standalone":{cls:"rung-standalone",innerCls:"anchor-none",label:"Standalone — not found at this anchor"},
  "countersigned":{cls:"rung-countersigned",innerCls:"anchor-none",label:"Countersigned — no transparency-service receipt at this anchor"},
  "local-anchored":{cls:"rung-local-anchored",innerCls:"anchor-ok",label:"Local-anchored"},
  "counterparty-visible":{cls:"rung-counterparty-visible",innerCls:"anchor-ok",label:"Counterparty-visible anchor"},
  "publicly-anchored":{cls:"rung-publicly-anchored",innerCls:"anchor-ok",label:"Publicly anchored"}
};
function rungInfo(rung){return RUNG_INFO[rung]||RUNG_INFO.standalone;}

/* ---------- AAC graph parser ---------- */
function parseAac(data){
  try{
    return readAac(data);
  }catch(ex){
    console.error("record not read",ex);
    return{nodes:[],edges:[],privlog:[],unk:[],isB:false,failed:true};
  }
}
function readAac(data){
  var nodes=[],edges=[],privlog=[],unk=[],seen={};
  var isB=!!(data.buyer_capsule&&data.seller_capsule);

  function addN(id,type,label,withheld,payload){
    if(seen[id])return false;seen[id]=true;
    var k=!!KNOWN_TYPES[type];
    if(!k&&unk.indexOf(type)<0)unk.push(type);
    nodes.push({id:id,type:type,label:label,digest:id,isKnown:k,withheld:withheld!==false,payload:payload||null});
    return true;
  }
  function addArt(digest,type,label,ctx){
    if(!isH64(digest)||!addN(digest,type,label,true,null))return;
    privlog.push({id:label,type:type,digest:digest,withheld:true,isKnown:!!KNOWN_TYPES[type],matchOk:null,ctx:ctx});
  }
  function addEdge(f,t,lbl){
    var k="_e_"+f+"_"+t+"_"+lbl;if(seen[k])return;seen[k]=true;
    edges.push({from:f,to:t,label:lbl});
  }
  /* disclosures: the Disclosure Envelope's out-of-band {agent_input, agent_output}
   * object for this capsule (draft-mih-scitt-agent-action-capsule-disclosure-envelope-00).
   * NEVER read from cap.model_attestation.compute_attestation — that region is
   * digest-committed, so embedding a payload there would change capsule_id. */
  function extractCap(cap,capId,pfx,disclosures){
    disclosures=disclosures||{};
    var p=pfx?pfx+".":"";
    var chain=cap.chain||{};
    var prior=chain.parent_capsule_id||"";
    if(isH64(prior)&&addN(prior,"capsule","prior capsule "+sh(prior),false,null))
      addEdge(capId,prior,"chains_to");
    var ma=cap.model_attestation||{},ca=ma.compute_attestation||{},subj=ca.subject_digest||"";
    if(isH64(subj)){addArt(subj,"subject","subject",p+"compute_attestation.subject_digest");addEdge(capId,subj,"attests_over");}
    var _actxW=p+"compute_attestation — payload not carried in the record";
    var _actxR="payload carried in fragment; not compared"; /* until compareDisclosed says otherwise */
    var other=unsupportedFormat(cap)!==null,first=privlog.length;
    var ai=ca.agent_input_digest||"",aiPre=disclosures.agent_input,aiRev=Object.prototype.hasOwnProperty.call(disclosures,"agent_input");
    if(isH64(ai)&&(addN(ai,"agent_input","agent input "+sh(ai),!aiRev,aiRev?aiPre:null)||aiRev)){
      privlog.push({id:"agent input",type:"agent_input",digest:ai,withheld:!aiRev,isKnown:true,matchOk:null,
                    ctx:aiRev?_actxR:_actxW,_revPayload:aiRev?aiPre:null});addEdge(capId,ai,"attests_over");}
    var ao=ca.agent_output_digest||"",aoPre=disclosures.agent_output,aoRev=Object.prototype.hasOwnProperty.call(disclosures,"agent_output");
    if(isH64(ao)&&(addN(ao,"agent_output","agent output "+sh(ao),!aoRev,aoRev?aoPre:null)||aoRev)){
      privlog.push({id:"agent output",type:"agent_output",digest:ao,withheld:!aoRev,isKnown:true,matchOk:null,
                    ctx:aoRev?_actxR:_actxW,_revPayload:aoRev?aoPre:null});addEdge(capId,ao,"attests_over");}
    var eff=cap.effect||{},resp=eff.response_digest||"";
    if(isH64(resp)){addArt(resp,"response","response",p+"effect.response_digest");addEdge(capId,resp,"effect_response");}
    (Array.isArray(cap.constraints)?cap.constraints:[]).forEach(function(c){
      var ev=(c&&c.evidence_digest)||"",cid=c&&typeof c.id==="string"&&c.id||"constraint";
      if(isH64(ev)){addArt(ev,"wicket_manifest","manifest ["+cid+"]",p+"constraints["+cid+"].evidence_digest");addEdge(capId,ev,"commits_to");}
    });
    if(other)privlog.slice(first).forEach(function(e){e.unsupported=true;});
  }

  if(isB){
    var bc=data.buyer_capsule||{},sc=data.seller_capsule||{};
    var bid=bc.capsule_id||"",sid=sc.capsule_id||"",sth=data.sealed_terms_hash||"",terms=data.terms;
    var bDisc=(data.disclosures&&data.disclosures.buyer)||{},sDisc=(data.disclosures&&data.disclosures.seller)||{};
    if(isH64(bid))addN(bid,"capsule","buyer capsule "+sh(bid),false,null);
    if(isH64(sid))addN(sid,"capsule","seller capsule "+sh(sid),false,null);
    if(isH64(sth)){
      var rev=terms!=null;
      addN(sth,"offer_terms","offer terms "+sh(sth),!rev,rev?terms:null);
      privlog.push({id:"sealed_terms_hash",type:"offer_terms",digest:sth,withheld:!rev,
                    isKnown:true,matchOk:null,ctx:"binding.sealed_terms_hash",_revPayload:rev?terms:null});
      if(isH64(bid))addEdge(bid,sth,"attests_over");
      if(isH64(sid))addEdge(sid,sth,"attests_over");
    }
    if(isH64(bid)&&isH64(sid))addEdge(sid,bid,"chains_to");
    if(isH64(bid))extractCap(bc,bid,"buyer",bDisc);
    if(isH64(sid))extractCap(sc,sid,"seller",sDisc);
  }else{
    /* Disclosure Envelope wrapper: {"capsule":{...unmodified...},"disclosures":{...}}.
     * A bare capsule (no "capsule" wrapper key) is the legacy/WITHHELD-only shape —
     * still fully supported, just with no disclosures to read. */
    var envCap=(data.capsule&&typeof data.capsule==="object")?data.capsule:data;
    var envDisc=(data.capsule&&typeof data.capsule==="object")?(data.disclosures||{}):{};
    var cid=envCap.capsule_id||"";
    if(isH64(cid)){addN(cid,"capsule","capsule "+sh(cid),false,null);extractCap(envCap,cid,"",envDisc);}
  }
  return{nodes:nodes,edges:edges,privlog:privlog,unk:unk,isB:isB};
}

/* ---------- renderers ---------- */
function renderGraph(g){
  var el=$("graphContent");if(!el)return;
  var h="<div class='g-nodes'><h4>Nodes ("+g.nodes.length+")</h4>";
  g.nodes.forEach(function(n){
    var cls="gn gn-"+n.type.replace(/[^a-z_]/g,"_")+(n.isKnown?"":(" gn-opaque"));
    h+="<div class='"+cls+"'>";
    h+="<span class='gn-type'>"+safe(n.type)+(n.isKnown?"":' <em class="opaque-badge">OPAQUE</em>')+"</span>";
    h+="<code class='gn-digest'>"+safe(n.digest)+"</code>";
    if(!n.isKnown)h+="<div class='opaque-note'>Unknown type — verified cryptographically; rendering opaque.</div>";
    h+="</div>";
  });
  h+="</div>";
  if(g.edges.length){
    h+="<div class='g-edges'><h4>Edges ("+g.edges.length+")</h4><table class='etable'><thead><tr><th>from</th><th>relation</th><th>to</th></tr></thead><tbody>";
    g.edges.forEach(function(e){
      h+="<tr><td><code>"+safe(e.from.slice(0,12))+"…</code></td>";
      h+="<td class='etype etype-"+safe(e.label)+"'>"+safe(e.label)+"</td>";
      h+="<td><code>"+safe(e.to.slice(0,12))+"…</code></td></tr>";
    });
    h+="</tbody></table></div>";
  }
  el.innerHTML=h;$("graphSection").style.display="block";
}

function renderPrivlog(g){
  var el=$("privlogContent");if(!el)return;
  var h="<table class='pltable'><thead><tr><th>artifact</th><th>type</th><th>digest</th><th>status</th><th>payload</th><th>context</th></tr></thead><tbody>";
  g.privlog.forEach(function(e){
    var st=e.withheld?"<span class='pl-withheld'>WITHHELD</span>":
            revealedStatusHtml(e);
    h+="<tr data-dig='"+safe(e.digest)+"'><td>"+safe(e.id)+"</td><td>"+safe(e.type)+(e.isKnown?"":' <em class="opaque-badge">OPAQUE</em>')+"</td>";
    h+="<td><code>"+safe(e.digest.slice(0,16))+"…</code></td><td class='pl-st'>"+st+"</td>";
    h+="<td class='pl-payload'>"+payloadCellHtml(e,e._recomputedDigest)+"</td><td class='pl-ctx'>"+safe(e.ctx)+"</td></tr>";
  });
  h+="</tbody></table>";
  if(g.unk.length)h+="<p class='opaque-note' style='margin-top:12px'>Unknown types (verified-but-opaque): "+g.unk.map(safe).join(", ")+"</p>";
  el.innerHTML=h;$("privlogSection").style.display="block";
}

async function renderAac(data){
  var seq=_detailSeq;
  var g=parseAac(data);
  var checked=await checkRecordDisclosures(data);
  if(seq!==_detailSeq)return;
  renderGraph(g);renderPrivlog({privlog:checked.privlog,unk:g.unk});
}

/* ---------- regulatory-context panel ----------
 * Property-driven: rows appear only for structural properties detected in
 * the capsule or the anchor status.  No scores, no checkmarks.
 * Called from loadCapsule (initial, hasReceipt=false) and again by
 * applyReceipt when the anchor log holds the selected record.
 */
var REG_ROWS=[
  /* tamper-evident-log */
  ["EU AI Act Art 12(1)","Automatic logging capabilities for high-risk AI systems","tamper-evident-log"],
  ["EU AI Act Art 12(2)","Level of traceability appropriate to the system's purpose","tamper-evident-log"],
  ["DORA Art 9(4)","ICT security policies — logging and monitoring","tamper-evident-log"],
  ["DORA Art 10(1)-(2)","Detection of anomalous activity","tamper-evident-log"],
  ["DORA Art 17(3)(b)","ICT incident records","tamper-evident-log"],
  ["SEC Rule 17a-4(f)(2)(ii)(A)","Non-rewriteable, non-erasable electronic records","tamper-evident-log"],
  ["FINRA Rule 4511(c)","17a-4 format compliance","tamper-evident-log"],
  ["NSA CSI U/OO/6030316-26 (May 2026)","Structured audit records of all MCP tool interactions","tamper-evident-log"],
  ["ASD ACSC et al. (May 2026)","Comprehensive logging and audit trails for all agent actions and decisions","tamper-evident-log"],
  /* human-oversight-record */
  ["EU AI Act Art 50(2)/(3)","Notice and disclosure to persons subject to AI interaction","human-oversight-record"],
  ["MAS SAFR (Jul 2026)","Human oversight and decision review","human-oversight-record"],
  ["FCA AI accountability (FS23/5)","Transparency of AI decision-making","human-oversight-record"],
  ["NIST AI RMF MANAGE 1.3","High-priority risk response planning and documentation","human-oversight-record"],
  ["NSA CSI U/OO/6030316-26 (May 2026)","Approval workflows for agentic capability and data-access changes","human-oversight-record"],
  ["ASD ACSC et al. (May 2026)","Mandatory human approval for high-impact agentic decisions","human-oversight-record"],
  /* disclosure-transparency-record */
  ["EU AI Act Art 50(1)","Machine-readable AI-content marking","disclosure-transparency-record"],
  ["NIST AI RMF MEASURE 2.8","Transparency and accountability risks","disclosure-transparency-record"],
  ["prEN 18229-1","Transparency documentation requirements for AI systems","disclosure-transparency-record"],
  ["NSA CSI U/OO/6030316-26 (May 2026)","Filter and validate tool output before downstream consumption","disclosure-transparency-record"],
  ["ASD ACSC et al. (May 2026)","Trust classification of all external and tool-provided content","disclosure-transparency-record"],
  /* per-action-attribution — always shown */
  ["EU AI Act Art 26(6)","Deployer log retention","per-action-attribution"],
  ["DORA Art 17(3)(b)","ICT incident records — attribution","per-action-attribution"],
  ["NIST AI RMF GOVERN 1.1","Risk management policies and practices","per-action-attribution"],
  ["FCA AI accountability (FS23/5)","Accountability and audit trails","per-action-attribution"],
  ["NSA CSI U/OO/6030316-26 (May 2026)","Message signing, expiration timestamps, and replay-protection metadata","per-action-attribution"],
  ["ASD ACSC et al. (May 2026)","Cryptographically anchored per-agent identity and delegation chain traceability","per-action-attribution"]
];
var REG_CROSSWALK_URL="https://github.com/action-state-group/agent-action-capsule/blob/main/docs/regulatory-crosswalk.md";

var _regLastData=null;
var _regHasReceipt=false;
var _anchored=false;
/* Counts record selections, so an earlier record's late render writes nothing. */
var _detailSeq=0;

/* Removes everything drawn about the record selected before. */
function clearRecordDetail(){
  _detailSeq++;
  [["graphSection","graphContent"],["privlogSection","privlogContent"],["regPanelSection","regPanelMount"]].forEach(function(p){
    $(p[0]).style.display="none";$(p[1]).innerHTML="";
  });
  _regLastData=null;
  $("parseErr").textContent="";
}

/* The anchor log answered about the URL's id: the receipt rows go only to
 * that record, shown with its own body. */
function applyReceipt(){
  var data=_regLastData,seq=_detailSeq;
  if(!_anchored||!data||idOf(unwrapEnvelope(data))!==capsuleId)return;
  Promise.resolve(_activeIntegrityPromise).then(function(integrity){
    if(seq===_detailSeq&&integrity&&integrity.ok===true)renderRegPanel(data,true);
  });
}

function renderRegPanel(data,hasReceipt){
  _regLastData=data;_regHasReceipt=hasReceipt;
  var sec=$("regPanelSection");var mount=$("regPanelMount");
  if(!sec||!mount)return;

  /* Disclosure Envelope unwrap: for a {"capsule":{...},"disclosures":{...}}
     fragment, disposition/model_attestation/sealed_terms_hash/etc. live at
     data.capsule.*, not at the top level — same unwrap parseAac already does
     for the graph/privilege-log path. Without this, every property detector
     below silently undercounts on a disclosed capsule (data is the envelope,
     not the capsule, so data.disposition is undefined even though the
     underlying capsule has one). */
  var envCap=unwrapEnvelope(data);

  /* detect properties from capsule data */
  var activeProps={"per-action-attribution":1};
  if(hasReceipt)activeProps["tamper-evident-log"]=1;
  /* human-oversight: disposition.human_disposed on any capsule (§5.4/5.5 —
     the flag lives INSIDE the disposition block, not at the capsule top level) */
  function checkHitl(cap){
    return cap&&cap.disposition&&(cap.disposition.human_disposed===true||cap.disposition.approver==="human");
  }
  if(checkHitl(envCap)||checkHitl(envCap&&envCap.buyer_capsule)||checkHitl(envCap&&envCap.seller_capsule))
    activeProps["human-oversight-record"]=1;
  /* disclosure: withheld_commitments or sealed_terms_hash with no terms */
  function checkSd(cap){
    var _ca=cap&&((cap.model_attestation||{}).compute_attestation)||{};
    return cap&&(cap.withheld_commitments
      ||(Array.isArray(cap.constraints)&&cap.constraints.some(function(c){return c&&c.evidence_digest;}))
      ||isH64(_ca.agent_input_digest)||isH64(_ca.agent_output_digest));
  }
  if((envCap&&envCap.sealed_terms_hash&&!envCap.terms)||checkSd(envCap)||checkSd(envCap&&envCap.buyer_capsule)||checkSd(envCap&&envCap.seller_capsule))
    activeProps["disclosure-transparency-record"]=1;

  var propsShown=Object.keys(activeProps).sort().join(", ");
  var rows="";
  REG_ROWS.forEach(function(r){
    if(!activeProps[r[2]])return;
    rows+="<tr><td>"+safe(r[0])+"</td><td>"+safe(r[1])+"</td><td><span class='reg-prop'>"+safe(r[2])+"</span></td></tr>";
  });

  mount.innerHTML="<details class='reg-panel' id='regPanelDetails' open>"
    +"<summary>Regulatory context (informational) "
    +"<span style='font-weight:400;font-size:12px;color:var(--muted);margin-left:8px'>properties detected: "+safe(propsShown)+"</span></summary>"
    +"<div class='reg-panel-body'>"
    +"<p class='reg-disclaimer'>This panel identifies structural properties of this record. It is not legal advice. "
    +"Consult the <a href='"+safe(REG_CROSSWALK_URL)+"' target='_blank' rel='noopener noreferrer'>full crosswalk</a> for instrument citations and limits.</p>"
    +"<table class='reg-table'><thead><tr><th>Regulation / Article</th><th>Summary</th><th>Property</th></tr></thead>"
    +"<tbody>"+rows+"</tbody></table>"
    +"</div></details>";
  sec.style.display="block";
}

/* ---------- ritual evaluation (Integrity / Sequence / Authenticity / Witness) ----------
 * Mirrors scitt_cose/aac.py's find_chain_gaps / evaluate_ritual / annotate_records —
 * kept in JS because the capsule JSON never leaves the browser (fragment-only).
 * A record that fails a check by name; everything that still verifies keeps its
 * verdict. Unreachable is never rendered as disproven.
 */
var _bundleWitness=null;
var _fragData=null;

function findChainGaps(capsules){
  /* Unwrap first: a Disclosure-Envelope-wrapped bundle item carries capsule_id
   * and chain nested under "capsule", not at the top level — without this,
   * every envelope-wrapped item is invisible to gap detection. */
  var caps=capsules.map(unwrapEnvelope);
  var ids={};
  caps.forEach(function(c){if(isH64(c.capsule_id))ids[c.capsule_id]=true;});
  var gaps=[];
  for(var i=1;i<caps.length;i++){
    var parent=((caps[i].chain)||{}).parent_capsule_id||"";
    if(isH64(parent)&&!ids[parent])gaps.push({beforeIdx:i-1,afterIdx:i,missingParent:parent});
  }
  return gaps;
}

function annotateRecords(capsules,integrity){
  /* Same unwrap as findChainGaps. */
  var caps=capsules.map(unwrapEnvelope);
  var alteredIds={};
  capsules.forEach(function(c,i){
    var cid=idOf(caps[i]);
    if(!isH64(cid))return;
    var idr=integrity&&integrity[i];
    /* a disclosed value that differs leaves the cited body as it was; a body
     * refused for a number was never compared, so it is not taken as it was */
    if(bodyDiffers(idr)||(idr&&idr.invalid===NUMBER_NOT_ALLOWED))alteredIds[cid]=true;
  });
  var byId={};
  caps.forEach(function(c){if(isH64(c.capsule_id))byId[c.capsule_id]=c;});
  return caps.map(function(cap){
    var cid=idOf(cap);
    if(alteredIds[cid])return{note:"digest_mismatch",isAltered:true,citesAltered:false};
    var cites=false,seen={},cur=cap;
    while(true){
      var parent=((cur.chain)||{}).parent_capsule_id||"";
      if(!isH64(parent)||seen[parent])break;
      seen[parent]=true;
      if(alteredIds[parent]){cites=true;break;}
      cur=byId[parent];if(!cur)break;
    }
    return{note:cites?"cites an altered record":"verifies",isAltered:false,citesAltered:cites};
  });
}

/* ---------- minimal COSE_Sign1 (RFC 9052 §4.4) verify, EdDSA only ----------
 * Just enough CBOR to decode a COSE_Sign1 envelope and re-encode its
 * Sig_structure -- not a general CBOR library. Mirrors
 * scitt_cose/cose_sign1.py's _sig_structure/verify_sign1 exactly (same
 * ["Signature1", body_protected, external_aad, payload] structure, same
 * alg code point -8 for EdDSA) so a statement that verifies here verifies
 * there too. Definite-length encodings only, same as every statement this
 * codebase produces; an indefinite-length or otherwise malformed envelope
 * throws, which the caller below turns into "fail", not a crash. */
function _cborReadLen(view,offset,ai){
  if(ai<24)return[ai,offset];
  if(ai===24)return[view.getUint8(offset),offset+1];
  if(ai===25)return[view.getUint16(offset),offset+2];
  if(ai===26)return[view.getUint32(offset),offset+4];
  if(ai===27){var hi=view.getUint32(offset),lo=view.getUint32(offset+4);return[hi*4294967296+lo,offset+8];}
  throw new Error("cbor: indefinite-length encoding not supported");
}
/* The most elements an array, or pairs a map, of a Signed Statement may declare
 * (MAX_STATEMENT_COUNT in scitt_cose/cose_sign1.py, and the Go verifier's cap),
 * so one statement gets one verdict here too. Checked before the loop reads a
 * single element. */
var STATEMENT_MAX_COUNT=131072;
/* The deepest an array or map of a Signed Statement may nest (MAX_STATEMENT_DEPTH
 * in scitt_cose/cose_sign1.py, and the Go verifier's cap). `depth` is how many
 * containers enclose the item: the message decode starts at 0, so the message
 * array is level 1 and its unprotected map level 2, and the protected-header
 * decode starts at 0, so its map is level 1. A tag adds no level. */
var STATEMENT_MAX_DEPTH=32;
/* An integer (major 0 or 1) stays within 64 signed bits: its argument is below
 * 2^63. Read from the high 32 bits, which stay exact where the double that
 * _cborReadLen builds does not. */
function _cborCheckInt(view,offset,ai){
  if(ai===27&&view.getUint32(offset)>=2147483648)throw new Error("cbor: an integer outside 64 signed bits");
}
function _cborDecode(bytes,offset,depth){
  depth=depth||0;
  var view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
  var ib=bytes[offset],major=ib>>5,ai=ib&0x1f;
  offset+=1;
  if(ai===31)throw new Error("cbor: indefinite-length encoding not supported");
  var lr,len;
  if(major===0){_cborCheckInt(view,offset,ai);lr=_cborReadLen(view,offset,ai);return{value:lr[0],next:lr[1]};}
  if(major===1){_cborCheckInt(view,offset,ai);lr=_cborReadLen(view,offset,ai);return{value:-1-lr[0],next:lr[1]};}
  if(major===2){lr=_cborReadLen(view,offset,ai);len=lr[0];offset=lr[1];return{value:bytes.slice(offset,offset+len),next:offset+len};}
  if(major===3){lr=_cborReadLen(view,offset,ai);len=lr[0];offset=lr[1];return{value:new TextDecoder("utf-8").decode(bytes.slice(offset,offset+len)),next:offset+len};}
  if(major===4){
    lr=_cborReadLen(view,offset,ai);len=lr[0];offset=lr[1];
    if(len>STATEMENT_MAX_COUNT)throw new Error("cbor: an array or map of more than "+STATEMENT_MAX_COUNT+" elements");
    if(depth+1>STATEMENT_MAX_DEPTH)throw new Error("cbor: an array or map nested more than "+STATEMENT_MAX_DEPTH+" levels deep");
    var arr=[];for(var i=0;i<len;i++){var r=_cborDecode(bytes,offset,depth+1);arr.push(r.value);offset=r.next;}
    return{value:arr,next:offset};
  }
  if(major===5){
    lr=_cborReadLen(view,offset,ai);len=lr[0];offset=lr[1];
    if(len>STATEMENT_MAX_COUNT)throw new Error("cbor: an array or map of more than "+STATEMENT_MAX_COUNT+" elements");
    if(depth+1>STATEMENT_MAX_DEPTH)throw new Error("cbor: an array or map nested more than "+STATEMENT_MAX_DEPTH+" levels deep");
    var m=new Map();
    for(var j=0;j<len;j++){var keyType=bytes[offset]>>5;
      /* a COSE label is an integer or text: a float 3.0 is not label 3 */
      if(keyType!==0&&keyType!==1&&keyType!==3)throw new Error("cbor: a map key is not an integer or text");
      var kr=_cborDecode(bytes,offset,depth+1);offset=kr.next;var vr=_cborDecode(bytes,offset,depth+1);offset=vr.next;
      if(m.has(kr.value))throw new Error("cbor: a map names one key twice");
      m.set(kr.value,vr.value);}
    return{value:m,next:offset};
  }
  if(major===6){lr=_cborReadLen(view,offset,ai);var inner=_cborDecode(bytes,lr[1],depth);return{value:{cborTag:lr[0],value:inner.value},next:inner.next};}
  if(major===7){
    if(ai===20)return{value:false,next:offset};
    if(ai===21)return{value:true,next:offset};
    if(ai===22)return{value:null,next:offset};
    if(ai===23)return{value:undefined,next:offset};
    if(ai===26)return{value:view.getFloat32(offset),next:offset+4};
    if(ai===27)return{value:view.getFloat64(offset),next:offset+8};
    throw new Error("cbor: unsupported simple/float encoding");
  }
  throw new Error("cbor: unsupported major type "+major);
}
function _cborEncodeHead(major,len){
  if(len<24)return new Uint8Array([(major<<5)|len]);
  if(len<=0xff)return new Uint8Array([(major<<5)|24,len]);
  if(len<=0xffff)return new Uint8Array([(major<<5)|25,(len>>8)&0xff,len&0xff]);
  return new Uint8Array([(major<<5)|26,(len>>>24)&0xff,(len>>>16)&0xff,(len>>>8)&0xff,len&0xff]);
}
function _cborConcat(parts){
  var total=0;parts.forEach(function(p){total+=p.length;});
  var out=new Uint8Array(total),o=0;
  parts.forEach(function(p){out.set(p,o);o+=p.length;});
  return out;
}
function _cborEncodeBstr(bytes){return _cborConcat([_cborEncodeHead(2,bytes.length),bytes]);}
function _cborEncodeTstr(str){var b=new TextEncoder().encode(str);return _cborConcat([_cborEncodeHead(3,b.length),b]);}
function _sigStructureBytes(protectedBstr,payload){
  return _cborConcat([_cborEncodeHead(4,4),_cborEncodeTstr("Signature1"),_cborEncodeBstr(protectedBstr),_cborEncodeBstr(new Uint8Array(0)),_cborEncodeBstr(payload)]);
}
function _b64StdToBytes(s){
  var bin=atob(s);var bytes=new Uint8Array(bin.length);
  for(var i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
  return bytes;
}
function _pemToDer(pem){
  var b64=String(pem).replace(/-----BEGIN [^-]+-----/,"").replace(/-----END [^-]+-----/,"").replace(/\\s+/g,"");
  return _b64StdToBytes(b64);
}
var COSE_ALG_EDDSA=-8,COSE_ALG_ED25519=-19,COSE_SIGN1_TAG=18;
var COSE_ALG_ML_DSA_65=-49,COSE_ALG_ML_DSA_87=-50;
var ML_DSA_NOT_CHECKED_DETAIL="not checked — this statement is signed with ML-DSA (-49/-50), which the browser check does not verify";
/* CBOR item head at off: {major, arg, next} for a definite length (additional
 * info 0-27); throws on an indefinite or reserved encoding. */
function _cborHead(b,off){
  if(off>=b.length)throw new Error("truncated");
  var major=b[off]>>5,ai=b[off]&31,n=0,len=0;
  off++;
  if(ai<24)return{major:major,arg:ai,next:off,ai:ai};
  if(ai>27)throw new Error("indefinite or reserved");
  len=1<<(ai-24);
  if(off+len>b.length)throw new Error("truncated");
  for(var i=0;i<len;i++)n=n*256+b[off+i];
  return{major:major,arg:n,next:off+len,ai:ai};
}
/* The offset after the CBOR item at off, whatever it holds (floats of every
 * width, tags, nested items): lengths only, no values are interpreted. */
function _cborSkip(b,off,depth){
  if(depth>64)throw new Error("too deep");
  var h=_cborHead(b,off);
  if(h.major===0||h.major===1)return h.next;
  if(h.major===2||h.major===3){if(h.next+h.arg>b.length)throw new Error("truncated");return h.next+h.arg;}
  var next=h.next,i;
  if(h.major===4){for(i=0;i<h.arg;i++)next=_cborSkip(b,next,depth+1);return next;}
  if(h.major===5){for(i=0;i<h.arg*2;i++)next=_cborSkip(b,next,depth+1);return next;}
  if(h.major===6)return _cborSkip(b,next,depth+1);
  return h.next;/* simple values and floats: the head spans their payload bytes */
}
/* The alg (protected-header label 1) of a COSE_Sign1 that is well formed at
 * the outer level (tag 18, four items, nothing after), read by lengths only so
 * a header this decoder cannot interpret (a half float in the protected or
 * unprotected map, a protected header of any size) still yields it. This is a
 * lenient peek by design: it does not run the strict decoder, so it does not
 * re-check minimal encodings or repeated unprotected labels. The browser never
 * verifies ML-DSA, so a malformed ML-DSA message reading "not checked" is a
 * skip, never a pass; the Python paths keep the strict decoder. null when the
 * outer shape or the alg is not as above: the full verify path then decides. */
function _peekProtectedAlg(bytes){
  try{
    if(bytes.length<4||bytes[0]!==0xd2||bytes[1]!==0x84)return null;
    var h=_cborHead(bytes,2);
    if(h.major!==2||h.next+h.arg>bytes.length)return null;
    var pStart=h.next,pEnd=h.next+h.arg;
    var off=_cborSkip(bytes,pEnd,0);/* unprotected */
    if(bytes[pEnd]>>5!==5)return null;
    var ph=_cborHead(bytes,off);/* payload: an attached bstr, as verifyStatementEd25519 requires */
    if(ph.major!==2)return null;
    off=_cborSkip(bytes,off,0);
    var sh=_cborHead(bytes,off);/* signature */
    if(sh.major!==2)return null;
    off=_cborSkip(bytes,off,0);
    if(off!==bytes.length)return null;
    /* protected map: find label 1 */
    var p=bytes.subarray(pStart,pEnd);
    var m=_cborHead(p,0);
    if(m.major!==5)return null;
    var at=m.next,alg=null,seen={};
    for(var i=0;i<m.arg;i++){
      var k=_cborHead(p,at);
      /* a repeated label (compared by its raw bytes, so 64-bit labels keep their
       * precision) makes the header ambiguous: not a header to name an alg from */
      var raw=Array.prototype.join.call(p.subarray(at,_cborSkip(p,at,0)),",");
      if(seen[raw])return null;
      seen[raw]=true;
      if(k.major===0&&k.arg===1){
        var v=_cborHead(p,k.next);
        if(v.major===0)alg=v.arg;
        else if(v.major===1)alg=-1-v.arg;
        else return null;
        at=v.next;
      }else{
        at=_cborSkip(p,_cborSkip(p,at,0),0);
      }
    }
    if(at!==p.length)return null;/* the protected bstr holds exactly one map */
    return alg;
  }catch(ex){return null;}
}
/* Verify a COSE_Sign1 statement for real, in-browser -- returns true/false,
 * throws on anything structurally wrong (unsupported alg, malformed CBOR,
 * detached payload) so the caller can fold "couldn't verify" and "verified
 * false" into the same fail-closed outcome, same as parse_signed_statement's
 * except-clause on the Python side. */
async function verifyStatementEd25519(statementBytes,pubkeyPem){
  var top=_cborDecode(statementBytes,0).value;
  if(!top||top.cborTag!==COSE_SIGN1_TAG)throw new Error("not a COSE_Sign1 message (missing tag 18)");
  var arr=top.value;
  if(!Array.isArray(arr)||arr.length!==4)throw new Error("COSE_Sign1 value must be a 4-element array");
  var protectedBstr=arr[0],payloadSlot=arr[2],signature=arr[3];
  if(!(protectedBstr instanceof Uint8Array))throw new Error("protected header must be a bstr");
  if(!(payloadSlot instanceof Uint8Array))throw new Error("payload is detached or malformed — not supported here");
  if(!(signature instanceof Uint8Array))throw new Error("signature element is not a bstr");
  var alg=null;
  if(protectedBstr.length){
    var head=_cborDecode(protectedBstr,0);
    if(head.next!==protectedBstr.length)throw new Error("protected header has bytes after its map");
    var ph=head.value;
    if(ph instanceof Map)alg=ph.get(1);
  }
  if(alg!==COSE_ALG_EDDSA&&alg!==COSE_ALG_ED25519)throw new Error("unsupported alg (browser check only verifies Ed25519: EdDSA/-8 or -19)");
  var tbs=_sigStructureBytes(protectedBstr,payloadSlot);
  return AacCrypto.verifyEd25519(_rawEd25519Key(pubkeyPem),tbs,signature);
}
/* The 32 key bytes of an Ed25519 SubjectPublicKeyInfo (RFC 8410), whose twelve
 * bytes before them are fixed. */
function _rawEd25519Key(pem){
  var der=_pemToDer(pem);
  var prefix=[48,42,48,5,6,3,43,101,112,3,33,0];
  if(der.length!==44||!prefix.every(function(b,i){return der[i]===b;}))throw new Error("not an Ed25519 public key");
  return der.subarray(12);
}

/* Whether a verified statement is about the record it came with: both name a
 * capsule_id, which is the format's own meaning of "the same record". The
 * content type is under the signature, and says what was signed. */
var CAPSULE_ID_TYPE="application/agent-action-capsule-id";
var CAPSULE_JSON_TYPE="application/vnd.agent-action-capsule+json";
var FOREIGN_STATEMENT_DETAIL="a signed statement verifies, but what it signed is not the record shown";
var UNBOUND_STATEMENT_DETAIL="not checked — a signed statement verifies, but this page cannot tell whether it is about the record shown";
var UNBOUND_REASONS={
  type:" (its content type is not one this page reads)",
  repeated:" (it repeats a JSON key)",
  id:" (this page cannot compute the capsule_id to compare)"
};
/* The id of a record's content, leaving out the statement it travels with.
 * fromEntries keeps a member named __proto__, which assignment would drop. */
async function _contentId(record){
  var body=Object.fromEntries(Object.entries(record).filter(function(e){return e[0]!=="signed_statement";}));
  return AacCrypto.computeCapsuleId(body);
}
/* "same", "other", or the UNBOUND_REASONS key saying why this page cannot tell. */
async function statementSignsRecord(statementBytes,item){
  if(holdsDisallowedNumber(unwrapEnvelope(item)))return "id";
  try{
    var parts=_cborDecode(statementBytes,0).value.value;
    var type=_cborDecode(parts[0],0).value.get(3),payload=parts[2],signed;
    if(type===CAPSULE_ID_TYPE){
      signed=Array.from(payload,function(b){return(b+256).toString(16).slice(1);}).join("");
    }else if(typeof type==="string"&&(type==="application/json"||type.split(";")[0].trim()===CAPSULE_JSON_TYPE)){
      var text=new TextDecoder("utf-8",{fatal:true}).decode(payload);
      var value=JSON.parse(text);
      if(repeatsKey(text))return "repeated";
      signed=await _contentId(value);
    }else return "type";
    /* drawn as a two-party record and unwrapped as an envelope: which of the
     * two the statement would be about is not one question */
    if(item!==unwrapEnvelope(item)&&item.buyer_capsule&&item.seller_capsule)return "id";
    /* the id of the body as it is, not the one it states */
    return signed===await _contentId(unwrapEnvelope(item))?"same":"other";
  }catch(ex){
    console.error("statement not compared with its record",ex);
    return "id";
  }
}

/* Authenticity is three-valued, mirroring what Sequence does above: a
 * verifying signature only ever proves the bytes are unaltered since
 * signing -- it does not establish WHO signed, because every key this
 * check can discover today comes from the sidecar itself (self-asserted).
 * Rendering a verifying self-asserted signature as a green pass would be
 * the same class of false-assurance bug fixed for Sequence: a check that
 * claims a property nothing here established. A pass tier requires the key
 * to be bound to an independently checkable identity (registry entry, DID,
 * certificate chain, witness statement) -- that binding mechanism doesn't
 * exist yet (separate, later task), so a verified signature can only ever
 * land in the skip tier below, never pass. Mirrors
 * hosted_profiles/aac.py::_check_authenticity -- keep both in sync, except
 * for ML-DSA (-49/-50): the Python path verifies it (and says "not checked"
 * only when its backend lacks ML-DSA); this browser check never verifies it
 * and always says so. */
async function checkAuthenticity(capsules){
  /* a Disclosure Envelope may carry a statement, and so may the record in it */
  var carriers=[],sidecars=[];
  capsules.forEach(function(c){
    if(!c)return;
    var inner=unwrapEnvelope(c);
    [c.signed_statement,inner!==c?inner.signed_statement:undefined].forEach(function(sc){
      if(sc){carriers.push(c);sidecars.push(sc);}
    });
  });
  if(!sidecars.length)return{status:"skip",detail:"not checked — no signed statement provided for this bundle"};
  var mlDsaNotChecked=false,foreign=false,unbound=null;
  for(var i=0;i<sidecars.length;i++){
    var sc=sidecars[i]||{};
    try{
      var stmtBytes=_b64StdToBytes(sc.statement_b64||"");
      /* ML-DSA (-49/-50) is not verified in the browser: WebCrypto has no
       * ML-DSA and the page carries no vetted implementation. Say so, before
       * anything that could fail generically (a key check, a full CBOR decode
       * of the unprotected header), and go on: a real failure on another
       * record still fails the stage. */
      var peeked=_peekProtectedAlg(stmtBytes);
      if(peeked===COSE_ALG_ML_DSA_65||peeked===COSE_ALG_ML_DSA_87){mlDsaNotChecked=true;continue;}
      if(!sc.pubkey_pem)throw new Error("no pubkey_pem supplied");
      var ok=await verifyStatementEd25519(stmtBytes,sc.pubkey_pem);
      if(!ok)throw new Error("signature did not verify");
      var signs=await statementSignsRecord(stmtBytes,carriers[i]);
      if(signs==="other")foreign=true;
      else if(signs!=="same")unbound=unbound||signs;
    }catch(ex){
      return{status:"fail",detail:"at least one signature did not verify"};
    }
  }
  if(foreign)return{status:"fail",detail:FOREIGN_STATEMENT_DETAIL};
  if(mlDsaNotChecked)return{status:"skip",detail:ML_DSA_NOT_CHECKED_DETAIL};
  if(unbound)return{status:"skip",detail:UNBOUND_STATEMENT_DETAIL+UNBOUND_REASONS[unbound]};
  return{status:"skip",
    detail:"signature verifies against a key supplied with the record — this shows the bytes are unaltered since signing, not who signed them"};
}

/* RECEIPT grade (register row 5) -> its rendered word -- words, not codes,
 * for checkWitness's detail text. A grade this map doesn't recognize (or a
 * witness that supplied none) renders "ungraded", never silently coerced
 * into either real grade word. Mirrors hosted_profiles/aac.py's
 * _RECEIPT_GRADE_WORDS -- keep both in sync. "countersigned-observed" is the
 * pre-rename label for "observed-only"; receipts issued then keep it. */
var RECEIPT_GRADE_WORDS={"mmr-verified":"consistency-verified","observed-only":"existence-and-time","countersigned-observed":"existence-and-time"};

function witnessGradeWords(receiptGrades){
  if(!receiptGrades)return"";
  var urls=Object.keys(receiptGrades).sort();
  if(!urls.length)return"";
  var parts=urls.map(function(u){
    var grade=receiptGrades[u];
    var word=RECEIPT_GRADE_WORDS[grade]||"ungraded";
    var host=u;
    try{host=new URL(u).hostname||u;}catch(ex){}
    return word+" ("+host+")";
  });
  return": "+parts.join(", ");
}

function checkWitness(w,total){
  /* `total` is the number of records in this bundle. The anchor-status call
   * checks only the FOCAL capsule (the one named in the URL path), so
   * w.configured is the number CHECKED, not the number present. Reporting
   * "witnessed 1 of 1" inside a 2-record bundle read as full coverage when one
   * record had never been checked at all; the denominator now always names the
   * bundle, and partial coverage can never render as a pass. */
  if(!w)return{status:"skip",detail:"no witness data provided"};
  if(w.verified===false)return{status:"fail",detail:"inclusion proof did not verify"};
  if(w.reachable===false)return{status:"skip",detail:"independent-witness check skipped (unreachable); reconnect any time to complete it"};
  var held=w.held||0;
  var checked=w.configured||0;
  var n=(typeof total==="number"&&total>0)?total:(checked||1);
  var gradeWords=witnessGradeWords(w.receipt_grades);
  if(checked<n){
    return{status:"skip",
      detail:"witnessed "+held+" of "+n+" — only "+checked+" record"+(checked===1?"":"s")+" in this bundle "+(checked===1?"was":"were")+" checked against the log; the rest are unchecked, not unwitnessed"};
  }
  if(held<n)return{status:"skip",detail:"witnessed "+held+" of "+n+" · retrying — rung held"+gradeWords};
  return{status:"pass",detail:"witnessed "+held+" of "+n+gradeWords};
}


/* ---------- plain-language summary (renders on EVERY bundle) ----------
 * The ritual answers "does this verify". It does not answer "what happened",
 * and until now a clean bundle said almost nothing — four terse stage lines and
 * no prose. A stranger handed a permalink could see green checks without ever
 * learning what the records claim, or which claims carry weaker assurance.
 * This states, in English, what the records say AND what they don't establish.
 * It never asserts more than the fields carry. */
function describeBundle(capsules,partial){
  var caps=capsules.map(function(record){
    var c=drawn(record),own=unwrapEnvelope(record);
    /* an errored record that states no effect: whether it happened is not known */
    c.effectUnknown=(c.disposition||{}).verdict_class==="errored"&&!Object.prototype.hasOwnProperty.call(own,"effect");
    return c;
  }).filter(function(c){return c.capsule_id;});
  if(!caps.length)return null;
  var n=caps.length,parts=[];

  var ts=caps.map(function(c){return c.timestamp;}).filter(Boolean).sort();
  var when=ts.length?(ts[0]===ts[ts.length-1]?("at "+ts[0]):("between "+ts[0]+" and "+ts[ts.length-1])):null;
  var ops={};caps.forEach(function(c){if(c.operator)ops[c.operator]=1;});
  var opNames=Object.keys(ops);
  parts.push(n+" record"+(n===1?"":"s")+(when?", "+when:"")
    +(opNames.length===1?", from operator “"+opNames[0]+"”":
      opNames.length>1?", from "+opNames.length+" operators":"")+".");

  var kinds={};caps.forEach(function(c){var t=c.action_type||"unspecified";kinds[t]=(kinds[t]||0)+1;});
  var kindBits=Object.keys(kinds).map(function(k){
    var label=k==="fyi"?"informational":k==="decide"?"decision":k==="act"?"action":k;
    return kinds[k]+" "+label+(kinds[k]===1?"":"s");
  });
  if(kindBits.length)parts.push(kindBits.join(", ")+".");

  var accepted=0,rejected=0,human=0;
  caps.forEach(function(c){
    var d=c.disposition||{};
    if(d.decision==="accept")accepted++;
    else if(d.decision==="reject"||d.decision==="deny")rejected++;
    if(d.human_disposed===true)human++;
  });
  if(rejected)parts.push(rejected+" of "+n+" "+(rejected===1?"was":"were")+" refused.");
  if(accepted===n&&n>0)parts.push(partial?"All records counted here were accepted.":"All were accepted.");
  parts.push(human===0
    ? "No human approved any of them — every disposition was made by policy."
    : human+" of "+n+" carried a recorded human disposition.");

  /* Assurance is the part a reader cannot infer and most needs. */
  var selfAtt=0,unconfirmed=0,unknown=0;
  caps.forEach(function(c){
    var a=c.assurance||{};
    if(a.attestation_mode==="self_attested")selfAtt++;
    if(c.effectUnknown)unknown++;
    else if(a.effect_mode==="dispatched_unconfirmed")unconfirmed++;
  });
  if(unknown)parts.push(unknown+" record"+(unknown===1?" reports":"s report")
    +" an error and no effect — whether the action took effect is not known, and it may have happened in part.");
  if(unconfirmed)parts.push(unconfirmed+" record"+(unconfirmed===1?"":"s")+" report"+(unconfirmed===1?"s":"")
    +" the effect as dispatched but unconfirmed — the runtime says it sent the action; nothing here confirms it landed.");
  if(selfAtt===n&&n>0)parts.push("Every record"+(partial?" counted here":"")+" is self-attested: the same party took the action and wrote the record.");

  var withheld=0;
  caps.forEach(function(c){
    var ca=((c.model_attestation||{}).compute_attestation)||{};
    if(ca.agent_input_digest||ca.agent_output_digest)withheld++;
  });
  if(withheld)parts.push("Inputs and outputs are committed as digests only — the payloads are not in "
    +(withheld===n?"these records":"all of these records")+", so their contents cannot be read here, only matched if someone later discloses them.");

  return{code:"summary",label:"What these records say",text:parts.join(" "),
    meta:"plain-language summary of the fields carried; it adds no check of its own"};
}

@@SIGNATURE_JS@@
async function evaluateRitual(capsules,witness,integrity,grades,asGiven){
  var stages=[],finding=null;
  var alteredIds={},firstMismatch=null,firstMismatchIsBody=false;
  integrity=integrity||await Promise.all(capsules.map(verifyCapsuleId));
  await compareDisclosures(capsules,integrity);
  for(var i=0;i<capsules.length;i++){
    var cu=unwrapEnvelope(capsules[i]);
    var idr=integrity[i];
    if(!isH64(cu.capsule_id)&&!idr.binding)continue;
    if(idr.ok===false){
      alteredIds[cu.capsule_id||idr.stated]=true;
      /* a body that differs is reported ahead of a record that is only invalid */
      if(!firstMismatch||(firstMismatch.invalid&&!idr.invalid)){firstMismatch=idr;firstMismatchIsBody=true;}
    }
    if(idr.differs){alteredIds[cu.capsule_id||"record "+(i+1)]=true;if(!firstMismatch){firstMismatch=idr.differs;firstMismatchIsBody=false;}}
  }
  var unusable=unusableIdDetail(capsules);
  if(Object.keys(alteredIds).length){
    if(firstMismatchIsBody&&firstMismatch.invalid){
      stages.push({name:"Integrity",status:"fail",detail:invalidDetail(firstMismatch)});
      finding={code:"record_invalid",label:"The finding",text:invalidDetail(firstMismatch),
        meta:"failed stage: record_invalid · stated capsule_id "+firstMismatch.stated};
    }else if(firstMismatchIsBody){
      stages.push({name:"Integrity",status:"fail",
        detail:"capsule_id does not match the recomputed digest of its own body — stated "+sh(firstMismatch.stated)+", recomputed "+(firstMismatch.recomputed?sh(firstMismatch.recomputed):"(could not be computed)")});
      finding={code:"capsule_id_mismatch",label:"The finding",
        text:"This capsule's content does not hash to its stated capsule_id. The body has been altered after the id was assigned — they no longer content-address to each other.",
        meta:"failed stage: capsule_id_mismatch · stated capsule_id "+firstMismatch.stated+" · recomputed "+(firstMismatch.recomputed||"(error)")};
    }else{
      var failure=disclosureFailure(firstMismatch);
      stages.push({name:"Integrity",status:"fail",detail:failure.detail});
      finding={code:failure.code,label:"The finding",text:failure.text,meta:failure.meta};
    }
  }else{
    stages.push(unusable?{name:"Integrity",status:"fail",detail:unusable}:unfailedIntegrityStage(capsules,integrity));
  }
  if(unusable&&Object.keys(alteredIds).length)stages[0].detail+=" · "+unusable;

  grades=grades||await gradeProducerSignatures(capsules);
  stages.push(signatureStage(grades));

  /* How many records actually declare a parent? findChainGaps only reports a
   * MISSING parent; a bundle where no record declares one at all produces zero
   * gaps, which previously rendered as "unbroken — every record names the one
   * before it". That sentence asserts a property nothing checked, and it made a
   * completely unchained bundle indistinguishable from a fully chained one.
   * Sequence is now three-valued: not-declared / partial / unbroken. */
  var _capsForSeq=capsules.map(unwrapEnvelope);
  var _declared=0;
  _capsForSeq.forEach(function(c){
    if(isH64(((c.chain)||{}).parent_capsule_id||""))_declared++;
  });
  var _expectedLinks=Math.max(0,_capsForSeq.length-1);

  var gaps=checkedGaps(findChainGaps(capsules),integrity);
  if(_capsForSeq.length<2){
    stages.push({name:"Sequence",status:"skip",
      detail:"single record — nothing to sequence"});
  }else if(_declared===0){
    stages.push({name:"Sequence",status:"skip",
      detail:"not checked — no record here declares a parent, so the order shown is presentation order, not an attested sequence"});
    if(!finding){
      finding={code:"no_chain_declared",label:"What this does not show",
        text:"These "+_capsForSeq.length+" records carry no chain links. Nothing here attests that they happened in this order, or that none is missing between them — they are records displayed in the order the bundle listed them.",
        meta:"skipped stage: no_chain_declared · 0 of "+_expectedLinks+" expected links declared"};
    }
  }else if(gaps.length){
    var g0=gaps[0];
    var beforeId=idOf(unwrapEnvelope(capsules[g0.beforeIdx])),afterId=idOf(unwrapEnvelope(capsules[g0.afterIdx]));
    stages.push({name:"Sequence",status:"fail",
      detail:"gap between record "+(g0.beforeIdx+1)+" and record "+(g0.afterIdx+1)+" — record "+(g0.afterIdx+1)+" names a parent that is not here"});
    if(!finding){
      finding={code:"chain_gap",label:"The finding",
        text:"Whatever sits between record "+(g0.beforeIdx+1)+" and record "+(g0.afterIdx+1)+" is not in this bundle. That is information, not just an error: the gap has a location and two edges you can browse from.",
        meta:"failed stage: chain_gap · window: "+beforeId.slice(0,8)+"…→"+afterId.slice(0,8)+"… · missing parent "+g0.missingParent.slice(0,8)+"…"};
    }
  }else if(_declared<_expectedLinks){
    stages.push({name:"Sequence",status:"skip",
      detail:"partial — "+_declared+" of "+_expectedLinks+" expected links declared; the undeclared positions are not attested as adjacent"});
  }else if(notComparedStage(integrity)){
    stages.push({name:"Sequence",status:"skip",detail:"not checked — the links are declared by records this page could not check"});
  }else{
    stages.push({name:"Sequence",status:"pass",detail:"unbroken — every record names the one before it"});
  }

  var auth=await checkAuthenticity(asGiven||capsules);
  stages.push({name:"Authenticity",status:auth.status,detail:auth.detail});
  var wit=checkWitness(witness,capsules.length);
  /* The log's answer is about a record whose body was compared with its id. A
   * record the checks above could not finish (a digest that failed, say) does
   * not get a green Witness row from its neighbours: a failure still shows. */
  if(wit.status==="pass"&&integrity.some(function(r){return r&&r.unchecked&&!r.idOnly;}))
    wit={status:"skip",detail:"not checked — a record here could not be fully checked, so this page does not say the log covers it"};
  stages.push({name:"Witness",status:wit.status,detail:wit.detail});

  return{stages:stages,finding:finding,summary:summarizeBundle(capsules,grades,integrity)};
}

/* _renderSeq: only the newest render writes the panel. _anchorWitness: what
 * the anchor-status call for the URL's capsule_id last said. */
var _renderSeq=0,_anchorWitness=null;
async function renderRitual(bundle,witness){
  var mount=$("ritualMount");if(!mount||!bundle||!bundle.length)return;
  var seq=++_renderSeq;
  var asGiven=bundle;
  bundle=bundle.map(displayable);
  var integrity=null;
  integrity=await Promise.all(bundle.map(verifyCapsuleId));
  var grades=await gradeProducerSignatures(bundle);
  if(_anchorWitness){
    /* It is evidence only about the URL's record, shown with its own body. */
    var matches=bundle.some(function(r,i){
      return idOf(unwrapEnvelope(r))===capsuleId&&!!integrity&&integrity[i].ok===true;});
    witness=(matches||_anchorWitness.reachable===false)?_anchorWitness:{reachable:true};
  }
  var summary=await evaluateRitual(bundle,witness,integrity,grades,asGiven);
  if(seq!==_renderSeq)return;
  var marks={pass:"✓",fail:"✕",skip:"–"};
  var h="<div class='ritual-stages'>";
  summary.stages.forEach(function(s){
    h+="<div class='ritual-stage ritual-"+s.status+"'><span class='ritual-mark'>"+marks[s.status]+"</span>"
      +"<span class='ritual-name'>"+safe(s.name)+"</span><span class='ritual-detail'>"+safe(s.detail)+"</span></div>";
  });
  h+="</div>";
  if(summary.summary){
    var sm=summary.summary;
    h+="<div class='finding-panel finding-summary'>"
      +"<div class='finding-label'>"+safe(sm.label)+"</div>"
      +"<p class='finding-text'>"+safe(sm.text)+"</p>"
      +"<div class='finding-meta'>"+safe(sm.meta)+"</div></div>";
  }
  if(summary.finding){
    var f=summary.finding;
    h+="<div class='finding-panel finding-"+(f.code==="chain_gap"?"gap":f.code==="no_chain_declared"?"gap":"fail")+"'>"
      +"<div class='finding-label'>"+safe(f.label)+"</div>"
      +"<p class='finding-text'>"+safe(f.text)+"</p>"
      +"<div class='finding-meta'>"+safe(f.meta)+"</div></div>";
  }
  var gaps=checkedGaps(findChainGaps(bundle),integrity),gapAt={};
  gaps.forEach(function(g){gapAt[g.afterIdx]=g;});
  var notes=annotateRecords(bundle,integrity);
  var rh="<table class='records-table'><thead><tr><th>#</th><th>record</th><th>note</th></tr></thead><tbody>";
  bundle.forEach(function(cap,i){
    if(gapAt[i]){
      var gp=gapAt[i];
      rh+="<tr class='rec-row rec-gap'><td>—</td><td>gap — record "+(gp.beforeIdx+1)+" → record "+(i+1)+", missing parent <code>"+safe(gp.missingParent.slice(0,8))+"…</code></td><td>⌗ chain_gap</td></tr>";
    }
    var n=notes[i],s=_capSummary(cap),idr=integrity&&integrity[i];
    var own=integrityNote(idr);
    var altered=own===MISMATCH_NOTE||own===INVALID_NOTE||!!(idr&&idr.differs);
    var noteText=lacksUsableId(unwrapEnvelope(cap))?NO_ID_NOTE:own||rowNote(grades[i],n.citesAltered);
    rh+="<tr class='rec-row"+(altered?" rec-altered":(n.citesAltered?" rec-flagged":""))+"'>"
      +"<td>"+(i+1)+"</td><td><code>"+safe(s.capsule_id.slice(0,12))+"…</code> "+safe(s.action_type)+"</td>"
      +"<td>"+noteText+"</td></tr>";
  });
  rh+="</tbody></table>";
  h+="<div style='margin-top:16px'>"+rh+"</div>";
  mount.innerHTML=h;
  $("ritualSection").style.display="block";
}

/* ---------- load + permalink ---------- */
function loadCapsule(data){
  clearRecordDetail();
  _activeIntegrityPromise=verifyCapsuleId(data);
  var profile=detectProfile(data);
  var renderer=PROFILE_RENDERERS[profile];
  if(!renderer){
    $("parseErr").textContent="Profile not recognised: "+profile;
    $("graphContent").innerHTML="<p class='opaque-note'>This page does not recognise this record's profile, so it cannot show its details.</p>";
    $("graphSection").style.display="block";
    return;
  }
  renderer(displayable(data));
  renderRegPanel(displayable(data),false);
  applyReceipt();
  try{
    var frag=btoa(unescape(encodeURIComponent(pageStringify(data))));
    history.replaceState(null,"",location.pathname+location.search+"#"+frag);
    $("linkBtn").disabled=false;$("linkBtn").style.opacity="1";
  }catch(ex){}
  $("pasteSection").style.display="none";
  _capsuleLoaded=true;
  var _incSec=$("inclusionSection");if(_incSec)_incSec.style.display="none";
}

/* auto-load from fragment (single capsule object; arrays handled by bundle section below) */
/* _bodyGiven: the reader handed this page a body, whether or not it could be read. */
var hash=location.hash.slice(1),_chainRefused=false,_bodyGiven=!!hash;
if(hash){
  try{
    _fragData=parsePageJson(decodeURIComponent(escape(atob(hash))));
    var chain=Array.isArray(_fragData)?_fragData:_isRecord(_fragData)?_fragData.bundle:null;
    var ambiguous=holdsAmbiguousRecord(_fragData);
    if(_fragData===null||(Array.isArray(chain)&&chain.indexOf(null)>=0)||ambiguous){
      /* refused whole: no record of it is shown */
      _chainRefused=true;
      $("parseErr").textContent=ambiguous?"Record not loaded: "+AMBIGUOUS_DETAIL+"."
        :_fragData===null?"Record not loaded: it is null.":"Chain not loaded: it holds a null entry.";
      _fragData=[];
    }else if(!Array.isArray(_fragData)){
      loadCapsule(_fragData);
      /* renderRitual's own helpers (verifyCapsuleId/findChainGaps/annotateRecords/
       * _capSummary) unwrap a Disclosure Envelope internally now, so passing the
       * raw fragment straight through is safe for both bare and enveloped shapes. */
      renderRitual([_fragData],_bundleWitness);
    }
  }catch(ex){$("parseErr").textContent="Fragment decode error: "+ex.message;}
}

/* anchor status (same-origin proxy avoids CORS). Unreachable is reported
 * neutrally — never as a failed verification (the check merely didn't run).
 * The fetch and its handling are wired up at the bottom of this file, after
 * the bundle-array fragment (if any) is parsed too -- see the capsule-body
 * integrity gate there for why. */
function _isRecord(x){return!!x&&typeof x==="object"&&!Array.isArray(x);}
function _ritualBundle(){return(_bundle&&_bundle.length)?_bundle:(_isRecord(_fragData)?[_fragData]:null);}
function _redrawWitness(w){_anchorWitness=w;var rb=_ritualBundle();if(rb)renderRitual(rb,null);}

/* paste form */
$("loadBtn").addEventListener("click",function(){
  var txt=$("capsuleJson").value.trim();
  try{
    var data=parsePageJson(txt);
    /* Refused before anything is replaced: the page and its link stay. */
    if(data===null){$("parseErr").textContent="Record not loaded: it is null.";return;}
    if(holdsAmbiguousRecord(data)){$("parseErr").textContent="Record not loaded: "+AMBIGUOUS_DETAIL+".";return;}
    /* The pasted input replaces whatever the fragment left on the page. */
    _fragData=data;_bundle=null;_bundleWitness=null;_renderSeq++;_bodyGiven=true;
    $("ritualSection").style.display="none";$("chainNav").style.display="none";
    drawAnchorBanner();
    loadCapsule(data);
    var rb=_ritualBundle();if(rb)renderRitual(rb,null);
  }
  catch(ex){$("parseErr").textContent="JSON error: "+ex.message;}
});
$("linkBtn").addEventListener("click",function(){
  if(navigator.clipboard){
    var payload=_bundle?(_bundleWitness?{bundle:_bundle,witness:_bundleWitness}:_bundle):null;
    var txt=payload?btoa(unescape(encodeURIComponent(pageStringify(payload)))):location.hash.slice(1);
    var url=location.origin+location.pathname+"#"+txt;
    navigator.clipboard.writeText(url).then(function(){
      $("linkBtn").textContent="Copied!";
      setTimeout(function(){$("linkBtn").textContent="Copy permalink";},2000);
    });
  }
});

/* ---------- bundle / chain navigation ---------- */
var _bundle=null,_bundleIdx=0;

function _capSummary(record){
  var cap=drawn(record);
  var d=cap.disposition||{};
  return{
    capsule_id:idOf(cap),
    action_type:cap.action_type||"",
    verdict:d.verdict_class||d.decision||"",
    human:d.human_disposed?"human":"policy",
    timestamp:(cap.timestamp||"").slice(0,19).replace("T"," "),
  };
}

function renderChainTable(capsules,activeIdx){
  var el=$("chainTableContent");if(!el)return;
  var h="<table class='chain-table'><thead><tr>"
    +"<th>#</th><th>capsule_id</th><th>action_type</th><th>verdict</th><th>approver</th><th>timestamp</th>"
    +"</tr></thead><tbody>";
  capsules.forEach(function(cap,i){
    var s=_capSummary(cap);
    var cls="chain-row"+(i===activeIdx?" chain-active":"");
    h+="<tr class='"+cls+"' data-idx='"+i+"'>"
      +"<td>"+safe(String(i+1))+"</td>"
      +"<td><code>"+safe(s.capsule_id.slice(0,12))+"…</code></td>"
      +"<td><code>"+safe(s.action_type)+"</code></td>"
      +"<td>"+safe(s.verdict)+"</td>"
      +"<td>"+safe(s.human)+"</td>"
      +"<td><code style='font-size:11px'>"+safe(s.timestamp)+"</code></td>"
      +"</tr>";
  });
  h+="</tbody></table>";
  el.innerHTML=h;
  el.querySelectorAll("tr.chain-row").forEach(function(tr){
    tr.addEventListener("click",function(){navigateBundle(parseInt(this.getAttribute("data-idx"),10));});
  });
  $("chainNav").style.display="block";
  var prev=$("chainPrevBtn"),next=$("chainNextBtn"),pos=$("chainPos");
  if(prev&&next){
    if(activeIdx>0){prev.disabled=false;prev.style.opacity="1";}
    else{prev.disabled=true;prev.style.opacity=".5";}
    if(activeIdx<capsules.length-1){next.disabled=false;next.style.opacity="1";}
    else{next.disabled=true;next.style.opacity=".5";}
  }
  if(pos)pos.textContent=(activeIdx+1)+" of "+capsules.length;
}

function navigateBundle(idx){
  if(!_bundle||idx<0||idx>=_bundle.length)return;
  _bundleIdx=idx;
  renderChainTable(_bundle,idx);
  loadCapsule(_bundle[idx]);
  renderRitual(_bundle,_bundleWitness);
}

$("chainPrevBtn")&&$("chainPrevBtn").addEventListener("click",function(){navigateBundle(_bundleIdx-1);});
$("chainNextBtn")&&$("chainNextBtn").addEventListener("click",function(){navigateBundle(_bundleIdx+1);});

/* prior-capsule graph nodes become clickable when bundle contains them */
function _patchGraphPriorLinks(){
  if(!_bundle)return;
  var byId={};
  _bundle.forEach(function(cap,i){var u=unwrapEnvelope(cap);if(idOf(u))byId[idOf(u)]=i;});
  document.querySelectorAll(".gn-capsule").forEach(function(node){
    var codeEl=node.querySelector(".gn-digest");
    if(!codeEl)return;
    var fullId=codeEl.textContent;
    if(fullId&&byId[fullId]!==undefined){
      var idx=byId[fullId];
      if(!node.classList.contains("_linked")){
        node.classList.add("_linked");
        node.style.cursor="pointer";
        codeEl.style.color="var(--accent)";
        codeEl.style.textDecoration="underline";
        node.addEventListener("click",function(){navigateBundle(idx);});
      }
    }
  });
}

/* override renderGraph to also patch links after each render */
var _origRenderGraph=renderGraph;
renderGraph=function(g){_origRenderGraph(g);_patchGraphPriorLinks();};

/* auto-load bundle from fragment — either a bare array (legacy: bilateral
 * bundles) or {bundle:[...], witness:{...}} (declares witness config for a
 * self-contained tamper-states fixture; never a live network fetch). */
var hash=location.hash.slice(1);
if(hash&&!_chainRefused){
  try{
    var decoded=parsePageJson(decodeURIComponent(escape(atob(hash))));
    var arr=null,wit=null;
    if(Array.isArray(decoded)&&decoded.length>0){arr=decoded;}
    else if(decoded&&Array.isArray(decoded.bundle)&&decoded.bundle.length>0){arr=decoded.bundle;wit=decoded.witness||null;}
    if(arr){
      _bundle=arr;
      _bundleWitness=wit;
      _bundleIdx=0;
      renderChainTable(arr,0);
      loadCapsule(arr[0]);
      renderRitual(arr,wit);
    }
  }catch(ex){}
}

/* The banner is about the URL's capsule_id, so it is judged on the loaded
 * records that state that id, whatever record is selected. With a body on the
 * page it goes green only if one of them was checked and none failed: the id
 * being in the log proves nothing about bytes nobody checked. */
var _anchorAnswer=null,_bannerSeq=0,_pageTitle=document.title;
function _showBanner(cls,html){var b=$("anchorBanner");b.innerHTML=html;b.className="anchor-banner "+cls;}
function drawAnchorBanner(){
  var s=_anchorAnswer;if(!s)return;
  var seq=++_bannerSeq;
  var loaded=_bodyGiven;
  /* in either case of hex, so a copy under the id in capitals is judged too */
  var own=(_ritualBundle()||[]).filter(function(r){return _isRecord(r)&&idOf(unwrapEnvelope(r)).toLowerCase()===capsuleId.toLowerCase();});
  /* nothing said about the body before stays up while this one is hashed */
  _showBanner("anchor-loading","Checking anchor status…");
  var inclusion=$("inclusionSection");
  if(inclusion){inclusion.style.display="none";document.title=_pageTitle;}
  return Promise.all(own.map(verifyCapsuleId)).then(async function(results){
    await compareDisclosures(own,results);
    if(seq!==_bannerSeq)return;
    var bad=results.filter(bodyDiffers)[0]||results.filter(function(r){return r.ok===false;})[0];
    if(bad&&bad.invalid){
      _showBanner("anchor-fail","<span class='anchor-fail'>✕ INVALID RECORD</span> — "+safe(invalidDetail(bad))
        +"<div class='anchor-fail-detail'>stated&nbsp;&nbsp;<code>"+safe(bad.stated)+"</code></div>");
      return;
    }
    if(bad){
      _showBanner("anchor-fail","<span class='anchor-fail'>✕ CAPSULE ID MISMATCH</span> — this body does not hash to its stated <code>capsule_id</code>"
        +"<div class='anchor-fail-detail'>stated&nbsp;&nbsp;<code>"+safe(bad.stated)+"</code><br>recomputed <code>"+safe(bad.recomputed||"(could not be computed)")+"</code></div>");
      return;
    }
    var differing=results.filter(function(r){return r.differs;})[0];
    if(differing){
      _showBanner("anchor-fail","<span class='anchor-fail'>✕ "+faultOf(differing.differs).banner);
      return;
    }
    var other=results.filter(function(r){return r.unsupported!=null;})[0];
    if(other&&!results.some(function(r){return r.ok===true;})){
      /* single-quoted: this part of the script is not a raw Python string */
      _showBanner("anchor-offline","<span class='anchor-offline'>Not checked: unsupported record format.</span> "
        +'This page checks format_version "'+SUPPORTED_FORMAT+'" only; this record is format_version "'+safe(other.unsupported)
        +'", so its body was not compared with its <code>capsule_id</code>.'
        +(!s.error&&s.anchored?" Log index <code>"+safe(s.log_index)+"</code> holds the id in this address.":""));
      return;
    }
    if(s.error){
      _showBanner("anchor-offline","<span class='anchor-offline'>Anchor unreachable</span> — witness check skipped, not failed: "+safe(s.error));
      return;
    }
    var _ri=rungInfo(s.rung);
    if(!s.anchored){
      _showBanner(_ri.cls,"<span class='"+_ri.innerCls+"'>"+_ri.label+"</span>");
      return;
    }
    if(loaded&&!results.some(function(r){return r.ok===true;})){
      _showBanner("anchor-offline","<span class='anchor-offline'>In the anchor log, not checked here</span> — log index <code>"+safe(s.log_index)+"</code> holds the id in this address, but no record shown here with that id could be checked");
      return;
    }
    if(results.some(function(r){return r.unchecked;})){
      /* a copy under this id could not be checked: the others do not speak for it */
      _showBanner("anchor-offline","<span class='anchor-offline'>In the anchor log, not fully checked here</span> — log index <code>"+safe(s.log_index)+"</code> holds the id in this address, but a record shown with that id could not be fully checked");
      return;
    }
    if(results.some(function(r){return r.uncommitted;})){
      _showBanner("anchor-offline","<span class='anchor-offline'>In the anchor log, not fully checked here</span> — log index <code>"+safe(s.log_index)+"</code> holds the id in this address, but a value disclosed for this record has no committed digest to compare it with");
      return;
    }
    if(results.some(function(r){return r.unknownForm;})){
      _showBanner("anchor-offline","<span class='anchor-offline'>In the anchor log, not fully checked here</span> — log index <code>"+safe(s.log_index)+"</code> holds the id in this address, but a value disclosed for this record is committed in a form this page does not know");
      return;
    }
    _showBanner(_ri.cls,"<span class='"+_ri.innerCls+"'>✓ "+_ri.label+"</span> log index <code>"+safe(s.log_index)+"</code>"
      +(s.receipt_verified?" · <span class='anchor-ok'>inclusion proof verified (RFC 9162)</span>":"")
      +(s.logged_at?" · "+safe(s.logged_at):""));
    /* inclusion-only view: show witnessing facts when no capsule is loaded */
    if(!loaded&&inclusion){
      $("inclDigest").textContent=capsuleId;
      $("inclLeaf").textContent=s.leaf_index!=null?s.leaf_index:"—";
      $("inclTree").textContent=s.tree_size!=null?s.tree_size:"—";
      $("inclReceipt").innerHTML=s.receipt_verified?"<span class='anchor-ok'>✓ verified (RFC 9162 SHA-256)</span>":"<span class='anchor-none'>unverified</span>";
      inclusion.style.display="block";
      if(document.title)document.title="Entry "+capsuleId.slice(0,8)+"… — Witnessed";
    }
  });
}

/* anchor status fetch, deferred to here (after both the single-fragment and
 * bundle-array autoload blocks above) so the answer is judged on what they
 * loaded. */
if(capsuleId){
  fetch("/anchor-status/"+capsuleId)
    .then(function(r){return r.json();})
    .catch(function(ex){return{error:ex.message};})
    .then(function(s){
      _anchored=!s.error&&!!s.anchored;
      applyReceipt();
      _anchorAnswer=s;
      /* Kept as answered; renderRitual decides which records it speaks for. */
      _redrawWitness(s.error?{reachable:false}:s.anchored?
        {held:1,configured:1,reachable:true,verified:s.receipt_verified!==false}:
        {held:0,configured:1,reachable:true});
      return drawAnchorBanner();
    })
    .catch(function(ex){
      _showBanner("anchor-offline","<span class='anchor-offline'>Anchor unreachable</span> — witness check skipped, not failed: "+safe(ex.message));
      _redrawWitness({reachable:false});
    });
}
})();
""".replace("@@SIGNATURE_JS@@\n", SIGNATURE_JS)


#: Vanilla-JS port of capsule-ledger's ``capsule_ledger.mmr.core`` (MMRIVER-draft
#: -compatible completeness-certificate math). Served at ``/static/mmr.js``.
#:
#: This is a faithful, function-for-function port of the *pure* verification
#: half of that module (``leaf_hash``, ``interior_hash``, ``root_from_peaks``,
#: ``height_at``, ``node_count``, ``peaks``, ``leaf_index_to_pos``,
#: ``verify_inclusion``, ``verify_consistency``, ``verify_range`` -- the last
#: a byte-identical port of ``cll.checkpoint.core.verify_range``
#: (checkpointed-local-log, the reference): every leaf in the claimed range
#: participates in rebuilding the root, not just the two boundary leaves) —
#: never the mutating ``add_leaf``/proof-*building* half, because this is a
#: read-only recipient viewer: it only ever checks a range membership
#: certificate someone else produced, never builds one.
#: ``tests/test_mmr_js_parity.py`` runs this file for real (via Node — see
#: ``tests/js_harness_mmr.mjs``) against ``test-vectors/mmr/`` and asserts
#: byte-identical output against the Python reference, so "faithful port" is
#: a checked claim, not a comment.
#:
#: ``verify_inclusion``/``verify_consistency``/``verify_range`` keep the
#: Python original's never-raise contract: malformed input (wrong lengths,
#: bad hex, wrong shape) resolves to ``false``, never a thrown exception —
#: a verifier is a total function from (possibly adversarial) input to a
#: boolean. SHA-256 is ``crypto.subtle.digest``, which is asynchronous, so
#: all three verify functions are ``async`` and resolve to a boolean rather
#: than returning one directly.
MMR_JS = r"""
var MMR = (function(){
"use strict";

var DIGEST_LEN = 32;
var MAX_MMR_SIZE = Math.pow(2, 50);

function MmrError(msg){ this.message = msg; this.name = "MmrError"; }
MmrError.prototype = Object.create(Error.prototype);

function isNonNegInt(n){ return typeof n === "number" && Number.isInteger(n) && n >= 0; }

function requireNonNegInt(n, what){
  if(!isNonNegInt(n)) throw new MmrError(what + " must be a non-negative integer: " + n);
}

function hexToBytes(hex){
  if(typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)){
    throw new MmrError("not a valid hex string");
  }
  var out = new Uint8Array(hex.length / 2);
  for(var i = 0; i < out.length; i++){
    out[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return out;
}

function bytesToHex(bytes){
  var s = "";
  for(var i = 0; i < bytes.length; i++){
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

function assertDigest(b, what){
  if(!(b instanceof Uint8Array) || b.length !== DIGEST_LEN){
    throw new MmrError((what || "digest") + " must be " + DIGEST_LEN + " bytes");
  }
}

function parseDigestHex(h){
  if(typeof h !== "string") throw new MmrError("proof element is not a hex string");
  var b = hexToBytes(h);
  if(b.length !== DIGEST_LEN) throw new MmrError("proof element has wrong digest length: " + b.length);
  return b;
}

function concatBytes(){
  var total = 0;
  for(var i = 0; i < arguments.length; i++) total += arguments[i].length;
  var out = new Uint8Array(total);
  var off = 0;
  for(var j = 0; j < arguments.length; j++){
    out.set(arguments[j], off);
    off += arguments[j].length;
  }
  return out;
}

function bytesEqual(a, b){
  if(a.length !== b.length) return false;
  for(var i = 0; i < a.length; i++){ if(a[i] !== b[i]) return false; }
  return true;
}

async function sha256(bytes){
  /* no SubtleCrypto (an insecure context): the package's own SHA-256, so a
   * missing API is never read as a proof that does not verify */
  if(typeof crypto==="undefined"||!crypto.subtle||typeof crypto.subtle.digest!=="function"){
    if(typeof AacCrypto!=="undefined")return AacCrypto.sha256(bytes);
  }
  var digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

/* be64(n) -- big-endian 8-byte encoding. n stays well within
 * Number.MAX_SAFE_INTEGER (our domain is < MAX_MMR_SIZE = 2**50), so plain
 * float division/modulo is exact -- no BigInt needed. */
function beU64(n){
  var bytes = new Uint8Array(8);
  var v = n;
  for(var i = 7; i >= 0; i--){
    bytes[i] = v % 256;
    v = Math.floor(v / 256);
  }
  return bytes;
}

/* the cll-02 leaf: sha256(0x00 || body_digest) */
async function leafHash(bodyDigest){
  assertDigest(bodyDigest, "body_digest");
  return sha256(concatBytes(new Uint8Array([0x00]), bodyDigest));
}

/* The leaf of bodyDigest as leaf number leafIndex under leafFormat, which is
 * "cll-02" when none is named. "mmr-profile-01" is
 * sha256(0x00 || be64(node index + 1) || sha256("") || body_digest). Any other
 * value throws: one format is computed, never retried as the other. */
function leafChecked(leafFormat){ return leafFormat === undefined ? "cll-02" : leafFormat; }
async function leafValue(leafFormat, leafIndex, bodyDigest){
  var format = leafChecked(leafFormat);
  if(format === "cll-02") return leafHash(bodyDigest);
  if(format !== "mmr-profile-01") throw new MmrError("unknown leaf format");
  assertDigest(bodyDigest, "body_digest");
  var position = new Uint8Array(8);
  new DataView(position.buffer).setBigUint64(0, BigInt(leafIndexToPos(leafIndex) + 1));
  return sha256(concatBytes(new Uint8Array([0x00]), position, await sha256(new Uint8Array(0)), bodyDigest));
}

/* interior_hash = sha256(be64(position+1) || left || right) */
async function interiorHash(left, right, position){
  assertDigest(left, "left");
  assertDigest(right, "right");
  requireNonNegInt(position, "position");
  return sha256(concatBytes(beU64(position + 1), left, right));
}

/* root = bagged peaks, right-to-left, NO domain-separator byte */
async function rootFromPeaks(peakHashes){
  if(!peakHashes.length) return new Uint8Array(DIGEST_LEN);
  for(var i = 0; i < peakHashes.length; i++) assertDigest(peakHashes[i], "peak");
  var hashes = peakHashes.slice();
  while(hashes.length > 1){
    var right = hashes.pop();
    var left = hashes.pop();
    hashes.push(await sha256(concatBytes(right, left)));
  }
  return hashes[0];
}

function popcount(n){
  var c = 0;
  while(n > 0){
    c += (n % 2 === 1) ? 1 : 0;
    n = Math.floor(n / 2);
  }
  return c;
}

function heightAt(pos){
  requireNonNegInt(pos, "pos");
  var pos1 = pos + 1, h = 0;
  while(Math.pow(2, h + 1) - 1 < pos1) h += 1;
  while(h > 0){
    var size = Math.pow(2, h + 1) - 1;
    if(pos1 === size) return h;
    var leftSize = Math.pow(2, h) - 1;
    if(pos1 > leftSize) pos1 -= leftSize;
    h -= 1;
  }
  return 0;
}

function nodeCount(leafCount_){
  requireNonNegInt(leafCount_, "leaf_count");
  return 2 * leafCount_ - popcount(leafCount_);
}

function peaks(size){
  if(!isNonNegInt(size) || size >= MAX_MMR_SIZE) throw new MmrError("invalid MMR size: " + size);
  var result = [], remaining = size, offset = 0, prevHeight = Infinity;
  while(remaining > 0){
    var h = 0;
    while(Math.pow(2, h + 2) - 1 <= remaining) h += 1;
    if(h >= prevHeight) throw new MmrError("invalid MMR size (not a valid node count): " + size);
    var mSize = Math.pow(2, h + 1) - 1;
    offset += mSize;
    result.push(offset - 1);
    remaining -= mSize;
    prevHeight = h;
  }
  return result;
}

function leafCountFromSize(size){
  var pks = peaks(size), total = 0;
  for(var i = 0; i < pks.length; i++) total += Math.pow(2, heightAt(pks[i]));
  return total;
}

function leafIndexToPos(leafIndex){
  requireNonNegInt(leafIndex, "leaf_index");
  var pos = nodeCount(leafIndex);
  if(pos >= MAX_MMR_SIZE) throw new MmrError("leaf_index too large: " + leafIndex);
  return pos;
}

function findContainingPeak(pos, peakPositions){
  for(var i = 0; i < peakPositions.length; i++){
    var peakPos = peakPositions[i];
    var h = heightAt(peakPos);
    var mSize = Math.pow(2, h + 1) - 1;
    var start = peakPos - mSize + 1;
    if(start <= pos && pos <= peakPos) return i;
  }
  return -1;
}

/* Bottom-up sibling path from targetPos up to (but excluding) the mountain
 * root at rootPos (height `height`). Mirrors core.py's _locate_path. */
function locatePath(rootPos, height, targetPos){
  var topDown = [];
  var curRoot = rootPos, curHeight = height;
  while(curHeight > 0 && curRoot !== targetPos){
    var parentPos = curRoot;
    var leftSize = Math.pow(2, curHeight) - 1;
    var leftChildRoot = curRoot - leftSize - 1;
    var rightChildRoot = curRoot - 1;
    var step;
    if(targetPos <= leftChildRoot){
      step = {siblingPos: rightChildRoot, targetIsRight: false, parentPos: parentPos};
      curRoot = leftChildRoot;
    }else{
      step = {siblingPos: leftChildRoot, targetIsRight: true, parentPos: parentPos};
      curRoot = rightChildRoot;
    }
    topDown.push(step);
    curHeight -= 1;
  }
  topDown.reverse();
  return topDown;
}

/* Pure, total-order-stable inclusion verification. Never throws -- any
 * malformed input resolves to false. */
async function verifyInclusion(rootHex, size, leafIndex, bodyDigestHex, proof, leafFormat){
  try{
    var root = hexToBytes(rootHex);
    var bodyDigest = hexToBytes(bodyDigestHex);
    assertDigest(root, "root");
    assertDigest(bodyDigest, "body_digest");
    if(!proof || proof.v !== 1 || proof.kind !== "inclusion") return false;
    if(proof.size !== size || proof.leaf_index !== leafIndex) return false;
    if(!isNonNegInt(size) || size >= MAX_MMR_SIZE) return false;
    if(!isNonNegInt(leafIndex)) return false;
    if(!Array.isArray(proof.witness) || !Array.isArray(proof.peaks_left) || !Array.isArray(proof.peaks_right)){
      return false;
    }

    var lc = leafCountFromSize(size);
    if(leafIndex >= lc) return false;

    var leafPos = leafIndexToPos(leafIndex);
    var pks = peaks(size);
    var peakIdx = findContainingPeak(leafPos, pks);
    if(peakIdx === -1) return false;

    var peakPos = pks[peakIdx];
    var peakHeight = heightAt(peakPos);
    var path = locatePath(peakPos, peakHeight, leafPos);

    if(proof.witness.length !== path.length) return false;
    if(proof.peaks_left.length !== peakIdx) return false;
    if(proof.peaks_right.length !== pks.length - peakIdx - 1) return false;

    var witnessBytes = proof.witness.map(parseDigestHex);
    var peaksLeftBytes = proof.peaks_left.map(parseDigestHex);
    var peaksRightBytes = proof.peaks_right.map(parseDigestHex);

    var acc = await leafValue(leafFormat, leafIndex, bodyDigest);
    for(var i = 0; i < path.length; i++){
      var step = path[i], sib = witnessBytes[i];
      acc = step.targetIsRight
        ? await interiorHash(sib, acc, step.parentPos)
        : await interiorHash(acc, sib, step.parentPos);
    }

    var allPeaks = peaksLeftBytes.concat([acc]).concat(peaksRightBytes);
    var computedRoot = await rootFromPeaks(allPeaks);
    return bytesEqual(computedRoot, root);
  }catch(e){
    return false;
  }
}

/* Pure consistency verification. Never throws. */
async function verifyConsistency(rootAHex, sizeA, rootBHex, sizeB, proof){
  try{
    var rootA = hexToBytes(rootAHex);
    var rootB = hexToBytes(rootBHex);
    assertDigest(rootA, "root_a");
    assertDigest(rootB, "root_b");
    if(!proof || proof.v !== 1 || proof.kind !== "consistency") return false;
    if(proof.size_a !== sizeA || proof.size_b !== sizeB) return false;
    if(!isNonNegInt(sizeA)) return false;
    if(!isNonNegInt(sizeB) || sizeB < sizeA) return false;
    if(!Array.isArray(proof.old_peaks) || !Array.isArray(proof.new_peaks) || !Array.isArray(proof.witness)){
      return false;
    }

    var oldPeakPositions = peaks(sizeA);
    var newPeakPositions = peaks(sizeB);

    if(proof.old_peaks.length !== oldPeakPositions.length) return false;
    if(proof.new_peaks.length !== newPeakPositions.length) return false;
    if(proof.witness.length !== oldPeakPositions.length) return false;

    var oldPeaksBytes = proof.old_peaks.map(parseDigestHex);
    var newPeaksBytes = proof.new_peaks.map(parseDigestHex);

    var computedRootA = await rootFromPeaks(oldPeaksBytes);
    if(!bytesEqual(computedRootA, rootA)) return false;
    var computedRootB = await rootFromPeaks(newPeaksBytes);
    if(!bytesEqual(computedRootB, rootB)) return false;

    for(var i = 0; i < oldPeakPositions.length; i++){
      var p = oldPeakPositions[i];
      var containingIdx = findContainingPeak(p, newPeakPositions);
      if(containingIdx === -1) return false;

      var newPeakPos = newPeakPositions[containingIdx];
      var newPeakHeight = heightAt(newPeakPos);
      var path = locatePath(newPeakPos, newPeakHeight, p);

      var w = proof.witness[i];
      if(!Array.isArray(w) || w.length !== path.length) return false;
      var wBytes = w.map(parseDigestHex);

      var acc = oldPeaksBytes[i];
      for(var j = 0; j < path.length; j++){
        var step = path[j], sib = wBytes[j];
        acc = step.targetIsRight
          ? await interiorHash(sib, acc, step.parentPos)
          : await interiorHash(acc, sib, step.parentPos);
      }
      if(!bytesEqual(acc, newPeaksBytes[containingIdx])) return false;
    }

    return true;
  }catch(e){
    return false;
  }
}

/* Byte-identical port of cll.checkpoint.core._reconstruct_range_subtree
 * (checkpointed-local-log). Rebuilds the hash of the subtree rooted at
 * `pos` (height `height`, covering leaf indices
 * [leafStart, leafStart + 2**height - 1]) from `bodyDigestsByIndex` for
 * any leaf inside [lo, hi] and one witness hash per maximal subtree
 * wholly outside [lo, hi] -- recursing into any subtree the range only
 * partially covers. `cursor` is a one-element array used as a mutable
 * int (JS has no pass-by-reference for numbers). */
async function reconstructRangeSubtree(pos, height, leafStart, lo, hi, bodyDigestsByIndex, witnessBytes, cursor, leafFormat){
  var leafEnd = leafStart + Math.pow(2, height) - 1;
  if(leafEnd < lo || leafStart > hi){
    if(cursor[0] >= witnessBytes.length) throw new MmrError("range proof witness exhausted");
    var w = witnessBytes[cursor[0]];
    cursor[0] += 1;
    return w;
  }
  if(height === 0){
    return await leafValue(leafFormat, leafStart, bodyDigestsByIndex[leafStart]);
  }
  var half = Math.pow(2, height - 1);
  var left = await reconstructRangeSubtree(pos - Math.pow(2, height), height - 1, leafStart, lo, hi, bodyDigestsByIndex, witnessBytes, cursor, leafFormat);
  var right = await reconstructRangeSubtree(pos - 1, height - 1, leafStart + half, lo, hi, bodyDigestsByIndex, witnessBytes, cursor, leafFormat);
  return interiorHash(left, right, pos);
}

/* Pure range verification. Never throws. Byte-identical port of
 * cll.checkpoint.index.verify_range / cll.checkpoint.core.verify_range
 * (checkpointed-local-log). Rebuilds every peak the range touches from
 * `bodyDigestHexes` (one per leaf, bodyDigestHexes[i] for seq
 * fromSeq + i) folded with `proof`'s witness hashes -- an altered,
 * deleted, or replaced interior leaf changes the peak it falls under and
 * is caught here, unlike a two-boundary inclusion check that never looks
 * at any leaf strictly between the two endpoints. */
async function verifyRange(rootHex, fromSeq, toSeq, bodyDigestHexes, proof, leafFormat){
  try{
    var root = hexToBytes(rootHex);
    assertDigest(root, "root");
    if(!proof || proof.from_seq !== fromSeq || proof.to_seq !== toSeq) return false;
    if(fromSeq < 1 || toSeq < fromSeq) return false;
    if(leafCountFromSize(proof.size) !== toSeq) return false;

    var size = proof.size;
    var fromIndex = proof.from_index, toIndex = proof.to_index;
    if(fromIndex !== fromSeq - 1 || toIndex !== toSeq - 1) return false;
    if(!Array.isArray(proof.witness)) return false;
    if(!Array.isArray(bodyDigestHexes)) return false;
    if(bodyDigestHexes.length !== toIndex - fromIndex + 1) return false;

    var bodyDigestsByIndex = {};
    for(var i = 0; i < bodyDigestHexes.length; i++){
      var d = hexToBytes(bodyDigestHexes[i]);
      assertDigest(d, "body_digest");
      bodyDigestsByIndex[fromIndex + i] = d;
    }

    var witnessBytes = proof.witness.map(parseDigestHex);

    var pks = peaks(size);
    var cursor = [0];
    var leafStart = 0;
    var reconstructedPeaks = [];
    for(var pi = 0; pi < pks.length; pi++){
      var p = pks[pi];
      var h = heightAt(p);
      reconstructedPeaks.push(await reconstructRangeSubtree(p, h, leafStart, fromIndex, toIndex, bodyDigestsByIndex, witnessBytes, cursor, leafFormat));
      leafStart += Math.pow(2, h);
    }

    if(cursor[0] !== witnessBytes.length) return false; // unconsumed witnesses -- malformed/oversized proof

    var computedRoot = await rootFromPeaks(reconstructedPeaks);
    return bytesEqual(computedRoot, root);
  }catch(e){
    return false;
  }
}

return {
  DIGEST_LEN: DIGEST_LEN,
  MAX_MMR_SIZE: MAX_MMR_SIZE,
  hexToBytes: hexToBytes,
  bytesToHex: bytesToHex,
  leafHash: leafHash,
  interiorHash: interiorHash,
  rootFromPeaks: rootFromPeaks,
  heightAt: heightAt,
  nodeCount: nodeCount,
  peaks: peaks,
  leafCountFromSize: leafCountFromSize,
  leafIndexToPos: leafIndexToPos,
  verifyInclusion: verifyInclusion,
  verifyConsistency: verifyConsistency,
  verifyRange: verifyRange
};
})();
if(typeof globalThis !== "undefined"){ globalThis.MMR = MMR; }
"""


#: Extra CSS for the bundle page — reuses _PAGE_CSS's variables and
#: _CAPSULE_CSS's .ritual-stages/.records-table/.pltable/.anchor-banner
#: classes (same visual language as the single-capsule verify page).
_BUNDLE_CSS = """
.records-tree,.records-tree ul{list-style:none;margin:0;padding-left:0}
.records-tree ul{margin-left:10px;border-left:1px solid var(--line);padding-left:14px}
.records-tree li{margin:4px 0;line-height:1.7}
.rt-kind{font-size:10px;font-weight:700;text-transform:uppercase;padding:1px 6px;border-radius:5px;margin-right:6px}
.rt-aggregate{background:#ece3ff;color:#6b3fd0}.rt-report{background:#dff0ff;color:#1e6fb0}.rt-interaction{background:#eef0f4;color:#555}.rt-missing{background:#fbeecb;color:#8a6d1a}
.rt-at{color:var(--muted);font-size:12px}.rt-note{font-size:12px}.rt-cycle,.rt-missing{color:var(--muted);font-style:italic}
.share-row{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:20px}
.share-row .mono{font-size:11.5px;color:var(--muted);word-break:break-all}
.share-row .btnrow{display:flex;gap:10px;flex-shrink:0}
.completeness-card{border:1px solid var(--line);border-radius:12px;padding:16px 20px;margin-bottom:20px}
.completeness-card.status-pass{background:var(--pass-soft);border-color:var(--pass)}
.completeness-card.status-fail{background:var(--fail-soft);border-color:var(--fail)}
.completeness-card.status-skip{background:var(--paper-2);color:var(--muted)}
.completeness-title{font-family:var(--mono);font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase;margin-bottom:6px}
.completeness-card.status-pass .completeness-title{color:var(--pass)}
.completeness-card.status-fail .completeness-title{color:var(--fail)}
.completeness-card.status-skip .completeness-title{color:var(--muted)}
.completeness-detail{font-size:13.5px;color:var(--ink)}
.witness-lists{display:flex;flex-direction:column;gap:6px;font-size:13.5px;margin-bottom:12px}
.witness-lists .mono{font-size:11.5px;color:var(--muted)}
.witness-rows{margin-top:12px}
.witness-row{display:flex;gap:10px;font-size:13px;padding:6px 0;border-top:1px solid var(--line)}
.witness-row .ritual-mark{flex-shrink:0;width:16px}
.witness-row-name{font-weight:600;flex-shrink:0;min-width:150px}
.witness-row-detail{word-break:break-word}
.bundle-empty{border:1px dashed var(--line);border-radius:12px;padding:28px;text-align:center;color:var(--muted);font-size:14px;margin-bottom:20px}
"""

#: Bundle-viewer client controller — served at ``/static/bundle.js``.
#:
#: This is the "Bundle-open page" from the task: a recipient-side viewer for
#: ``capsule bundle`` output (capsule-ledger's ``capsule_ledger/cli/bundle_cmd.py``).
#: Bundle JSON travels in the URL fragment only (never sent to this server —
#: see ``render_bundle_page``); the offline single-file mode inlines the same
#: data as ``window.__BUNDLE_FRAGMENT_B64U__`` instead of a URL fragment (a
#: downloaded file has no server to carry a fragment to, but the file itself
#: can still embed one) — either way this script never performs a network
#: request with bundle content in it.
#:
#: ``isH64``/``sh``/``safe``/``KNOWN_TYPES``/``parseAac``/
#: ``findChainGaps``/``annotateRecords`` below are a **verbatim port** of the
#: same-named functions in ``CAPSULE_JS`` (the existing single-capsule verify
#: page) — copied, not reinvented, because a ledger bundle's ``records`` are
#: the exact same AAC capsule shape ``CAPSULE_JS`` already parses structurally
#: (digest recompute, chain-gap detection). ``tests/test_capsule_view.py``'s
#: ``test_bundle_js_shared_helpers_match_capsule_js`` pins byte-for-byte
#: equality against ``CAPSULE_JS`` so this can never silently drift.
#:
#: The range membership check (``checkCompleteness``, kept its original
#: name -- only the claim it renders changed) verifies a bundle's MMR
#: range/consistency proof (if present) via ``MMR.verifyRange``/
#: ``MMR.verifyConsistency`` from ``mmr.js``: every record in the claimed
#: range participates, not just the two boundary records -- see the
#: completeness_certificate schema comment below.
BUNDLE_JS = r"""
/* === PORTED FROM CAPSULE_JS (verbatim) — see test_bundle_js_shared_helpers_match_capsule_js === */
var KNOWN_TYPES={"capsule":1,"offer_terms":1,"wicket_manifest":1,"response":1,
  "gate_checks":1,"subject":1,"bilateral_subject":1,"compute_attestation":1,
  "agent_input":1,"agent_output":1};
function isH64(s){return typeof s==="string"&&s.length===64&&/^[0-9a-f]+$/i.test(s);}
/* Disclosure Envelope unwrap: {"capsule":{...unmodified...},"disclosures":{...}} ->
 * the unmodified capsule. A bare capsule (no "capsule" wrapper key, or a
 * bilateral binding with buyer_capsule/seller_capsule) passes through unchanged. */
function unwrapEnvelope(item){return(item&&typeof item==="object"&&item.capsule&&typeof item.capsule==="object")?item.capsule:item;}
function sh(d){return d.slice(0,8)+"…"+d.slice(-4);}
function safe(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}

/* ---------- disclosed-payload rendering (shared helper — same canonicalization as
 * the digest recompute; see test_bundle_js_shared_helpers_match_capsule_js). The
 * bytes hashed against the committed digest and the bytes shown to the reader MUST
 * come from the same function -- a display that re-serializes by a different rule
 * than the RFC 8785 JCS canonicalization canonicalPayloadText uses could show
 * content that doesn't match what was actually verified. In particular a
 * `JSON.stringify(p, Object.keys(p).sort())` key-allow-list replacer drops every
 * nested-object key (rendering nested objects as `{}`); that is the bug this
 * helper replaced, not the rule to restore. */
var PAYLOAD_TRUNCATE_BYTES=8192;
function canonicalPayloadText(payload){
  return AacCrypto.canonicalPayloadText(payload);
}
function payloadPreview(payload){
  var t=canonicalPayloadText(payload);
  return t.length>80?t.slice(0,80)+"…":t;
}
function payloadCellHtml(entry,recomputedDigest){
  if(entry.withheld||entry._revPayload==null||entry.matchOk!==true)return"";
  var full=typeof entry._revPayload==="string"
    ?entry._revPayload
    :canonicalPayloadText(entry._revPayload);
  var bytes=new TextEncoder().encode(full);
  var truncated=bytes.length>PAYLOAD_TRUNCATE_BYTES;
  var shown=truncated?new TextDecoder("utf-8").decode(bytes.slice(0,PAYLOAD_TRUNCATE_BYTES)):full;
  var note=truncated?"<p class='pl-payload-truncated'>truncated for display, full payload is in the URL fragment</p>":"";
  return"<details class='pl-payload-details'><summary><code>"+safe(payloadPreview(entry._revPayload))+"</code></summary>"
    +"<div class='pl-payload-full'><pre>"+safe(shown)+"</pre>"+note
    +"<div class='pl-payload-digests'><div>committed <code>"+safe(entry.digest)+"</code></div>"
    +"<div>recomputed <code>"+safe(recomputedDigest||"")+"</code></div></div></div></details>";
}

/* === PORTED FROM CAPSULE_JS (verbatim) — capsule_id recompute (RFC 8785 JCS
 * + SHA-256), see test_bundle_js_shared_helpers_match_capsule_js === */
async function computeCapsuleId(capsule){
  return await AacCrypto.computeCapsuleId(capsule);
}

/* The library rejects with ComputationFailedError when a digest could not be
 * computed and nothing else proves the record invalid, and returns its negative
 * result otherwise. So a returned negative result is believed as it is, and a
 * computation failure is "not checked": never invalid and never a match. */
async function verifyCapsuleId(cap){
  var c=unwrapEnvelope(cap);
  if(isBinding(c))return bindingResult(await Promise.all([c.buyer_capsule,c.seller_capsule].map(function(side){
    return idOnlySide(side)||verifyCapsuleId(side);
  })));
  var stated=(c&&c.capsule_id)||"";
  var format=unsupportedFormat(c);
  if(format!==null)return{ok:null,stated:stated,recomputed:null,unsupported:format};
  if(!isH64(stated))return{ok:null,stated:stated,recomputed:null};
  if(holdsDisallowedNumber(c))return{ok:false,stated:stated,recomputed:null,invalid:NUMBER_NOT_ALLOWED};
  if(typeof crypto==="undefined"||!crypto.subtle)return{ok:null,stated:stated,recomputed:null,unchecked:true};
  var class1;
  try{
    class1=await AacCrypto.verifyClass1(c);
  }catch(ex){
    if(AacCrypto.isComputationFailure(ex))return{ok:null,stated:stated,recomputed:null,unchecked:true,digestFailed:true};
    return{ok:false,stated:stated,recomputed:null,invalid:ex.message};
  }
  var errors=(class1.findings||[]).filter(function(f){return f.severity==="error";});
  var recomputed=class1.capsuleId||null;
  /* a match is only ever one this page's library computed */
  if(class1.ok&&recomputed===stated)return{ok:true,stated:stated,recomputed:recomputed};
  /* a capsule_id in capitals is malformed, whatever the body: the page says
   * which of the two it is, from the id the body has, when that is known */
  if(stated!==stated.toLowerCase()){
    if(recomputed===null)try{recomputed=await computeCapsuleId(c);}catch(ex){recomputed=null;}
    if(recomputed!==null&&recomputed===stated.toLowerCase())
      return{ok:false,stated:stated,recomputed:recomputed,invalid:"capsule_id is not lowercase hex"};
    /* the body is not the one the capitals name: a mismatch, as for lowercase */
    if(recomputed!==null)return{ok:false,stated:stated,recomputed:recomputed};
  }
  if(errors.some(function(f){return f.code==="capsule_id_mismatch";}))return{ok:false,stated:stated,recomputed:recomputed};
  var why=errors.map(function(f){return f.detail||f.code;})[0];
  return{ok:false,stated:stated,recomputed:recomputed,invalid:why||"it fails the record checks"};
}

function parseAac(data){
  try{
    return readAac(data);
  }catch(ex){
    console.error("record not read",ex);
    return{nodes:[],edges:[],privlog:[],unk:[],isB:false,failed:true};
  }
}
function readAac(data){
  var nodes=[],edges=[],privlog=[],unk=[],seen={};
  var isB=!!(data.buyer_capsule&&data.seller_capsule);

  function addN(id,type,label,withheld,payload){
    if(seen[id])return false;seen[id]=true;
    var k=!!KNOWN_TYPES[type];
    if(!k&&unk.indexOf(type)<0)unk.push(type);
    nodes.push({id:id,type:type,label:label,digest:id,isKnown:k,withheld:withheld!==false,payload:payload||null});
    return true;
  }
  function addArt(digest,type,label,ctx){
    if(!isH64(digest)||!addN(digest,type,label,true,null))return;
    privlog.push({id:label,type:type,digest:digest,withheld:true,isKnown:!!KNOWN_TYPES[type],matchOk:null,ctx:ctx});
  }
  function addEdge(f,t,lbl){
    var k="_e_"+f+"_"+t+"_"+lbl;if(seen[k])return;seen[k]=true;
    edges.push({from:f,to:t,label:lbl});
  }
  /* disclosures: the Disclosure Envelope's out-of-band {agent_input, agent_output}
   * object for this capsule (draft-mih-scitt-agent-action-capsule-disclosure-envelope-00).
   * NEVER read from cap.model_attestation.compute_attestation — that region is
   * digest-committed, so embedding a payload there would change capsule_id. */
  function extractCap(cap,capId,pfx,disclosures){
    disclosures=disclosures||{};
    var p=pfx?pfx+".":"";
    var chain=cap.chain||{};
    var prior=chain.parent_capsule_id||"";
    if(isH64(prior)&&addN(prior,"capsule","prior capsule "+sh(prior),false,null))
      addEdge(capId,prior,"chains_to");
    var ma=cap.model_attestation||{},ca=ma.compute_attestation||{},subj=ca.subject_digest||"";
    if(isH64(subj)){addArt(subj,"subject","subject",p+"compute_attestation.subject_digest");addEdge(capId,subj,"attests_over");}
    var _actxW=p+"compute_attestation — payload not carried in the record";
    var _actxR="payload carried in fragment; not compared"; /* until compareDisclosed says otherwise */
    var other=unsupportedFormat(cap)!==null,first=privlog.length;
    var ai=ca.agent_input_digest||"",aiPre=disclosures.agent_input,aiRev=Object.prototype.hasOwnProperty.call(disclosures,"agent_input");
    if(isH64(ai)&&(addN(ai,"agent_input","agent input "+sh(ai),!aiRev,aiRev?aiPre:null)||aiRev)){
      privlog.push({id:"agent input",type:"agent_input",digest:ai,withheld:!aiRev,isKnown:true,matchOk:null,
                    ctx:aiRev?_actxR:_actxW,_revPayload:aiRev?aiPre:null});addEdge(capId,ai,"attests_over");}
    var ao=ca.agent_output_digest||"",aoPre=disclosures.agent_output,aoRev=Object.prototype.hasOwnProperty.call(disclosures,"agent_output");
    if(isH64(ao)&&(addN(ao,"agent_output","agent output "+sh(ao),!aoRev,aoRev?aoPre:null)||aoRev)){
      privlog.push({id:"agent output",type:"agent_output",digest:ao,withheld:!aoRev,isKnown:true,matchOk:null,
                    ctx:aoRev?_actxR:_actxW,_revPayload:aoRev?aoPre:null});addEdge(capId,ao,"attests_over");}
    var eff=cap.effect||{},resp=eff.response_digest||"";
    if(isH64(resp)){addArt(resp,"response","response",p+"effect.response_digest");addEdge(capId,resp,"effect_response");}
    (Array.isArray(cap.constraints)?cap.constraints:[]).forEach(function(c){
      var ev=(c&&c.evidence_digest)||"",cid=c&&typeof c.id==="string"&&c.id||"constraint";
      if(isH64(ev)){addArt(ev,"wicket_manifest","manifest ["+cid+"]",p+"constraints["+cid+"].evidence_digest");addEdge(capId,ev,"commits_to");}
    });
    if(other)privlog.slice(first).forEach(function(e){e.unsupported=true;});
  }

  if(isB){
    var bc=data.buyer_capsule||{},sc=data.seller_capsule||{};
    var bid=bc.capsule_id||"",sid=sc.capsule_id||"",sth=data.sealed_terms_hash||"",terms=data.terms;
    var bDisc=(data.disclosures&&data.disclosures.buyer)||{},sDisc=(data.disclosures&&data.disclosures.seller)||{};
    if(isH64(bid))addN(bid,"capsule","buyer capsule "+sh(bid),false,null);
    if(isH64(sid))addN(sid,"capsule","seller capsule "+sh(sid),false,null);
    if(isH64(sth)){
      var rev=terms!=null;
      addN(sth,"offer_terms","offer terms "+sh(sth),!rev,rev?terms:null);
      privlog.push({id:"sealed_terms_hash",type:"offer_terms",digest:sth,withheld:!rev,
                    isKnown:true,matchOk:null,ctx:"binding.sealed_terms_hash",_revPayload:rev?terms:null});
      if(isH64(bid))addEdge(bid,sth,"attests_over");
      if(isH64(sid))addEdge(sid,sth,"attests_over");
    }
    if(isH64(bid)&&isH64(sid))addEdge(sid,bid,"chains_to");
    if(isH64(bid))extractCap(bc,bid,"buyer",bDisc);
    if(isH64(sid))extractCap(sc,sid,"seller",sDisc);
  }else{
    /* Disclosure Envelope wrapper: {"capsule":{...unmodified...},"disclosures":{...}}.
     * A bare capsule (no "capsule" wrapper key) is the legacy/WITHHELD-only shape —
     * still fully supported, just with no disclosures to read. */
    var envCap=(data.capsule&&typeof data.capsule==="object")?data.capsule:data;
    var envDisc=(data.capsule&&typeof data.capsule==="object")?(data.disclosures||{}):{};
    var cid=envCap.capsule_id||"";
    if(isH64(cid)){addN(cid,"capsule","capsule "+sh(cid),false,null);extractCap(envCap,cid,"",envDisc);}
  }
  return{nodes:nodes,edges:edges,privlog:privlog,unk:unk,isB:isB};
}

function findChainGaps(capsules){
  /* Unwrap first: a Disclosure-Envelope-wrapped bundle item carries capsule_id
   * and chain nested under "capsule", not at the top level — without this,
   * every envelope-wrapped item is invisible to gap detection. */
  var caps=capsules.map(unwrapEnvelope);
  var ids={};
  caps.forEach(function(c){if(isH64(c.capsule_id))ids[c.capsule_id]=true;});
  var gaps=[];
  for(var i=1;i<caps.length;i++){
    var parent=((caps[i].chain)||{}).parent_capsule_id||"";
    if(isH64(parent)&&!ids[parent])gaps.push({beforeIdx:i-1,afterIdx:i,missingParent:parent});
  }
  return gaps;
}

function annotateRecords(capsules,integrity){
  /* Same unwrap as findChainGaps. */
  var caps=capsules.map(unwrapEnvelope);
  var alteredIds={};
  capsules.forEach(function(c,i){
    var cid=idOf(caps[i]);
    if(!isH64(cid))return;
    var idr=integrity&&integrity[i];
    /* a disclosed value that differs leaves the cited body as it was; a body
     * refused for a number was never compared, so it is not taken as it was */
    if(bodyDiffers(idr)||(idr&&idr.invalid===NUMBER_NOT_ALLOWED))alteredIds[cid]=true;
  });
  var byId={};
  caps.forEach(function(c){if(isH64(c.capsule_id))byId[c.capsule_id]=c;});
  return caps.map(function(cap){
    var cid=idOf(cap);
    if(alteredIds[cid])return{note:"digest_mismatch",isAltered:true,citesAltered:false};
    var cites=false,seen={},cur=cap;
    while(true){
      var parent=((cur.chain)||{}).parent_capsule_id||"";
      if(!isH64(parent)||seen[parent])break;
      seen[parent]=true;
      if(alteredIds[parent]){cites=true;break;}
      cur=byId[parent];if(!cur)break;
    }
    return{note:cites?"cites an altered record":"verifies",isAltered:false,citesAltered:cites};
  });
}
/* === END PORTED FROM CAPSULE_JS === */

/* Everything from here down to the render/DOM section is pure (no
 * document/window access) and directly callable from a Node harness --
 * see tests/js_harness_bundle.mjs / tests/test_bundle_page.py. */

/* ---------- base64url fragment codec ----------
 * capsule-ledger's `capsule bundle` encodes the fragment as
 * base64.urlsafe_b64encode(json.dumps(bundle, separators=(",",":"), sort_keys=True)).rstrip("=")
 * -- URL-safe alphabet, no padding. Not the same alphabet plain atob/btoa use,
 * so this is decoded/encoded explicitly rather than reusing capsule.js's
 * plain-base64 helpers. */
function b64uToStd(s){return s.replace(/-/g,"+").replace(/_/g,"/");}
function stdToB64u(s){return s.replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
function decodeFragment(hash){
  var std=b64uToStd(hash);
  var pad=std.length%4; if(pad)std+="=".repeat(4-pad);
  var bin=atob(std);
  var bytes=new Uint8Array(bin.length);
  for(var i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
  return parsePageJson(new TextDecoder("utf-8").decode(bytes));
}
function encodeFragment(obj){
  var bytes=new TextEncoder().encode(pageStringify(obj));
  var bin="";
  for(var i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);
  return stdToB64u(btoa(bin));
}

/* ---------- a dropped file: its Evidence Bundle ----------
 * A bundle (.json), or a report page (.html) embedding one as
 * `window.__BUNDLE__ = <JSON>;<\/script>`. Pure: the bootstrap section below
 * reads the file (FileReader) and hands the text here. */
var DROPPED_MAX_BYTES=16*1024*1024;
var DROPPED_KEY="aac.droppedFile";
function extractDroppedBundle(text){
  if(typeof text!=="string")throw new Error("the file could not be read as text");
  if(text.length>DROPPED_MAX_BYTES)throw new Error("larger than 16 MiB; not read");
  var t=text.replace(/^\uFEFF/,"").trim();
  var value;
  if(t.charAt(0)==="{"){
    value=parsePageJson(t);
  }else{
    var marker="window.__BUNDLE__ = ";
    var i=t.indexOf(marker);
    if(i<0)throw new Error("this file has no Evidence Bundle in it: drop a report page (.html) or a bundle (.json)");
    var rest=t.slice(i+marker.length);
    var j=rest.indexOf(";<\/script>"); /* "<\/" is "</": a literal close tag would end this script when inlined */
    if(j<0)throw new Error("the report page's embedded bundle is cut off");
    value=parsePageJson(rest.slice(0,j));
  }
  if(!value||typeof value!=="object"||Array.isArray(value))throw new Error("the bundle is not a JSON object");
  return value;
}

/* ---------- range membership certificate ----------
 * Optional bundle field this viewer knows how to check (capsule-ledger's
 * `capsule bundle` does not populate it yet as of this viewer shipping --
 * a bundle without one is handled honestly as "not available", never a
 * fabricated pass. Schema, mirroring cll.checkpoint.index.MmrLedger's own
 * RangeProof/ConsistencyProof shapes 1:1 so a future capsule-ledger CLI
 * change can populate it directly from that module's own output:
 *
 * completeness_certificate: {
 *   v: 1,
 *   range_proof: {from_seq, to_seq, size, from_index, to_index, witness: [hex, ...]},
 *   range_root: "<hex>",         // MMR root at `range_proof.size` (the tree as it stood right after to_seq)
 *   checkpoint_size: <int>,      // MMR node_count(checkpoint.tree_size); omitted/equal to range_proof.size if no growth since
 *   checkpoint_root: "<hex>",    // MMR root at checkpoint_size
 *   consistency_proof: <ConsistencyProof> | null   // bridges range_root/size -> checkpoint_root/size; null if they coincide
 * }
 *
 * `range_proof` is exactly the JSON shape cll.checkpoint.index.RangeProof
 * serializes to -- see mmr.js's verifyRange, a byte-identical port of
 * cll.checkpoint.core.verify_range (checkpointed-local-log, the
 * reference): every leaf in [from_seq, to_seq] participates in rebuilding
 * the root via the bundle's own record capsule_ids, not just the two
 * boundary leaves, so a deleted or replaced interior record fails this
 * check. <ConsistencyProof> is exactly the JSON shape
 * cll.checkpoint.core.ConsistencyProof serializes to (v, kind, size_a,
 * size_b, old_peaks, witness, new_peaks) -- see mmr.js's
 * verifyConsistency. Body digests are the bundle's own record capsule_ids
 * (hex) -- MmrLedger indexes leaf i's body_digest as
 * bytes.fromhex(record.capsule_id), so no extra data is needed beyond
 * what bundle.records already carries. */
/* An Evidence Bundle v2 is checked by the library, which rejects with
 * ComputationFailedError when a digest could not be computed and returns its own
 * negative result otherwise (see verifyCapsuleId). The legacy certificate is
 * checked by this page's own proof code, where a digest that fails reads as a
 * proof that does not verify: only a negative result is lowered there, and only
 * to "not checked". */
var COMPLETENESS_NOT_COMPARED={status:"skip",detail:"not checked — a digest could not be computed here, so the range membership certificate was not compared"};
async function checkCompleteness(bundle){
  if(bundle&&bundle.bundle_kind==="evidence-bundle/v2"){
    try{return await checkCompletenessUnguarded(bundle);}
    catch(ex){if(AacCrypto.isComputationFailure(ex))return COMPLETENESS_NOT_COMPARED;throw ex;}
  }
  var before=AacCrypto.digestFailures(),r;
  var lost=function(){return AacCrypto.digestFailures()!==before||!AacCrypto.digestWatched();};
  try{r=await checkCompletenessUnguarded(bundle);}
  catch(ex){if(!lost())throw ex;r={status:"fail"};}
  if(r.status!=="fail"||!lost())return r;
  return COMPLETENESS_NOT_COMPARED;
}
async function checkCompletenessUnguarded(bundle){
  /* Evidence Bundle v2 owns graph closure, interval coverage and every
   * record's membership independently.  Keep the legacy certificate path
   * below only for already-issued capsule-ledger bundles. */
  if(bundle&&bundle.bundle_kind==="evidence-bundle/v2"){
    var verified=await AacCrypto.verifyBundle(bundle);
    var interval=verified.intervalCoverage, members=verified.perRecordMembership, graph=verified.graphClosure;
    /* The library evaluates these over format "4" records only: it drops any
     * other, so its failures here may be no more than that. A membership
     * finding that names a format "4" record, and no other, still stands. */
    var listed=(Array.isArray(bundle.records)?bundle.records:[]).filter(function(r){return r&&typeof r==="object";});
    var others=listed.filter(function(r){return unsupportedFormat(r)!==null;});
    if(others.length){
      var names=function(f){return function(r){return isH64(r.capsule_id)&&String(f).indexOf(r.capsule_id)>=0;};};
      var stands=(members.findings||[]).filter(function(f){
        return members.status==="fail"&&listed.some(function(r){return unsupportedFormat(r)===null&&names(f)(r);})&&!others.some(names(f));
      });
      /* these are decided on the certificate and checkpoint alone */
      [].concat(interval.findings||[],members.findings||[]).forEach(function(f){
        if(/^(completeness_certificate_invalid|range_proof_invalid|checkpoint_authentication_invalid|leaf_format_invalid)$/.test(f)&&stands.indexOf(f)<0)stands.push(f);
      });
      if(stands.length)return{status:"fail",detail:"evidence-bundle completeness verification failed: "+stands.join(", ")};
      return{status:"skip",detail:formatDetail(others.map(unsupportedFormat))+
        ", so graph closure, interval coverage and per-record membership were not evaluated"};
    }
    /* The records match the checkpoint's root, but this check did not
     * authenticate the checkpoint (the signature check is the "Signed
     * checkpoint" row below): never "verified" on that alone. */
    var unsigned=(interval.findings||[]).concat(members.findings||[]).indexOf("checkpoint_unverified")>=0;
    var earlier=(interval.findings||[]).concat(members.findings||[]).indexOf("checkpoint_earlier_form")>=0?
      "; the checkpoint is in the earlier form of draft -01, so it is not verified under the current checkpoint format":"";
    var all=[graph,interval,members];
    var passed=all.every(function(c){return c.status==="pass";});
    if(passed&&unsigned)
      return{status:"skip",detail:"the checkpoint signature is not verified by this check: the records match the checkpoint's root, "+
        "and whether that checkpoint is genuinely signed is checked under Signed checkpoint · Witness"+earlier};
    if(passed)
      return{status:"pass",detail:"interval endpoints verified — graph closure and per-record membership are independently verified; "+
        "the checkpoint signature verifies under the key the checkpoint names, and who holds that key is checked under Signed checkpoint · Witness"+earlier};
    if(!all.some(function(c){return c.status==="fail";}))
      return{status:"skip",detail:"completeness evidence withheld — "+
        [["graph closure",graph],["interval coverage",interval],["per-record membership",members]]
          .filter(function(c){return c[1].status!=="pass";}).map(function(c){return c[0];}).join(", ")+
        ": not cryptographically proven here"+earlier};
    return{status:"fail",detail:"evidence-bundle completeness verification failed: "+[].concat(graph.findings||[],interval.findings||[],members.findings||[]).join(", ")};
  }
  var cc=bundle.completeness_certificate;
  var records=bundle.records||[];
  if(!records.length)return{status:"skip",detail:"empty bundle — nothing to certify"};
  var uncompared=records.map(function(r){return unsupportedFormat(unwrapEnvelope(r));}).filter(function(v){return v!==null;});
  if(!cc){
    return{status:"skip",detail:"no range membership certificate in this bundle — the claimed record "+
      "range and checkpoint are producer-asserted only, not cryptographically proven here."+
      " Whether each record present matches its capsule_id is checked under Integrity, above."};
  }
  try{
    var rp=cc.range_proof;
    if(!rp||!Array.isArray(rp.witness))return{status:"fail",detail:"malformed range membership certificate: missing range_proof"};
    if(records.length!==rp.to_seq-rp.from_seq+1){
      return{status:"fail",detail:"bundle holds "+records.length+" records but the range proof claims "+
        (rp.to_seq-rp.from_seq+1)+" (seq "+rp.from_seq+"–"+rp.to_seq+")"};
    }
    /* the capsule_id of the record Integrity checks, inside its envelope */
    var bodyDigests=records.map(function(r){return unwrapEnvelope(r).capsule_id;});
    /* Evidence Bundle -05 "The leaf of an entry": the older leaf when the
     * certificate names none, and no other value than the two formats. */
    var named=Object.prototype.hasOwnProperty.call(cc,"leaf");
    var leaf=named?cc.leaf:"cll-02";
    if(leaf!=="cll-02"&&leaf!=="mmr-profile-01")return{status:"fail",detail:"leaf_format_invalid: the certificate names a leaf format this page does not know"};
    var okRange=await MMR.verifyRange(cc.range_root,rp.from_seq,rp.to_seq,bodyDigests,rp,leaf);
    if(!okRange){
      return{status:"fail",detail:"range proof did not verify — this bundle's claimed records "+
        rp.from_seq+"–"+rp.to_seq+" are not provably present under its cited root (checked the "+leaf+" leaf"+
        (named?"":", as the certificate names none")+")"};
    }
    if(cc.consistency_proof){
      var okC=await MMR.verifyConsistency(cc.range_root,rp.size,cc.checkpoint_root,cc.checkpoint_size,cc.consistency_proof);
      if(!okC){
        return{status:"fail",detail:"checkpoint consistency proof did not verify — the cited checkpoint "+
          "does not provably extend this range's root"};
      }
    }
    if(uncompared.length)return{status:"skip",detail:"the range proof holds for the capsule_ids listed here; "+
      formatDetail(uncompared)+", so their bodies were not compared"};
    var ckpt=bundle.checkpoint||{};
    return{status:"pass",detail:"records "+rp.from_seq+"–"+rp.to_seq+" are in the log by capsule_id, bound to checkpoint "+
      cc.range_root.slice(0,12)+"…"+(cc.consistency_proof?(" · extends to checkpoint #"+(ckpt.tree_size!=null?ckpt.tree_size:cc.checkpoint_size)):"")+
      "; this row alone does not show that no other records exist, and their bodies are checked under Integrity"};
  }catch(e){
    return{status:"fail",detail:"range membership certificate malformed or unverifiable: "+e.message};
  }
}

/* ---------- cross-check against the verification report the bundle carries ----------
 * `capsule bundle` embeds a verdict per record in bundle.verification[id]. No
 * signature covers it, so it is the bundle's report, not the producer's. The one
 * check it shares with this page is the capsule_id recompute (disclosures are
 * Integrity's job), so only that is compared, and only for a signed record. An
 * ok:false verdict also covers things this page does not recompute (a missing
 * parent, say), so it is counted apart and decides nothing. */
async function crossCheckSelfReport(bundle,records,integrity,grades){
  var report=bundle.verification||{};
  if(!Object.keys(report).length)return{status:"skip",detail:"this bundle carries no verification report to compare"};
  integrity=integrity||await Promise.all(records.map(verifyCapsuleId));
  grades=grades||await gradeProducerSignatures(records);
  var matched=0,differed=0,failing=0,undone=0;
  records.forEach(function(record,i){
    var c=unwrapEnvelope(record),cid=c&&c.capsule_id,idr=integrity[i];
    /* a record whose digest could not be computed is one the report was not compared for */
    if(((idr&&idr.digestFailed&&grades[i]==="signed")||(grades.digestFailed&&grades.digestFailed[i]))
      &&isH64(cid)&&report[cid]&&typeof report[cid].ok==="boolean")undone++;
    /* an id in capitals is invalid, not another digest */
    if(grades[i]!=="signed"||!isH64(cid)||!idr||!idr.recomputed||(idr.invalid&&idr.recomputed!==idr.stated))return;
    var entry=report[cid];
    if(!entry||typeof entry.ok!=="boolean")return;
    if(!entry.ok)failing++;
    else if(idr.recomputed===idr.stated)matched++;
    else differed++;
  });
  function count(n){return n+" record"+(n===1?"":"s");}
  var marks="the report carried in this bundle marks ";
  var apart=failing?count(failing)+" as failing, not compared here: the report's verdict covers checks this page does not run":"";
  if(differed)return{status:"fail",detail:marks+count(differed)+" ok that this page's recomputed capsule_id does not match"+(apart?"; it marks "+apart:"")};
  if(undone)return{status:"skip",detail:"not checked — a digest could not be computed here for "+count(undone)+", so the report carried in this bundle was not compared with them"+(matched?"; the "+count(matched)+" compared match":"")};
  if(matched)return{status:"pass",detail:marks+count(matched)+" ok, and this page's recomputed capsule_id matches"+(matched>1?" for each of them":"")+(apart?"; it marks "+apart:"")};
  return{status:"skip",detail:apart?marks+apart:"no signed record here could be compared with the report carried in this bundle"};
}

/* ---------- plain-language summary (renders on EVERY bundle) ----------
 * The ritual answers "does this verify". It does not answer "what happened",
 * and until now a clean bundle said almost nothing — four terse stage lines and
 * no prose. A stranger handed a permalink could see green checks without ever
 * learning what the records claim, or which claims carry weaker assurance.
 * This states, in English, what the records say AND what they don't establish.
 * It never asserts more than the fields carry. */
function describeBundle(capsules,partial){
  var caps=capsules.map(function(record){
    var c=drawn(record),own=unwrapEnvelope(record);
    /* an errored record that states no effect: whether it happened is not known */
    c.effectUnknown=(c.disposition||{}).verdict_class==="errored"&&!Object.prototype.hasOwnProperty.call(own,"effect");
    return c;
  }).filter(function(c){return c.capsule_id;});
  if(!caps.length)return null;
  var n=caps.length,parts=[];

  var ts=caps.map(function(c){return c.timestamp;}).filter(Boolean).sort();
  var when=ts.length?(ts[0]===ts[ts.length-1]?("at "+ts[0]):("between "+ts[0]+" and "+ts[ts.length-1])):null;
  var ops={};caps.forEach(function(c){if(c.operator)ops[c.operator]=1;});
  var opNames=Object.keys(ops);
  parts.push(n+" record"+(n===1?"":"s")+(when?", "+when:"")
    +(opNames.length===1?", from operator “"+opNames[0]+"”":
      opNames.length>1?", from "+opNames.length+" operators":"")+".");

  var kinds={};caps.forEach(function(c){var t=c.action_type||"unspecified";kinds[t]=(kinds[t]||0)+1;});
  var kindBits=Object.keys(kinds).map(function(k){
    var label=k==="fyi"?"informational":k==="decide"?"decision":k==="act"?"action":k;
    return kinds[k]+" "+label+(kinds[k]===1?"":"s");
  });
  if(kindBits.length)parts.push(kindBits.join(", ")+".");

  var accepted=0,rejected=0,human=0;
  caps.forEach(function(c){
    var d=c.disposition||{};
    if(d.decision==="accept")accepted++;
    else if(d.decision==="reject"||d.decision==="deny")rejected++;
    if(d.human_disposed===true)human++;
  });
  if(rejected)parts.push(rejected+" of "+n+" "+(rejected===1?"was":"were")+" refused.");
  if(accepted===n&&n>0)parts.push(partial?"All records counted here were accepted.":"All were accepted.");
  parts.push(human===0
    ? "No human approved any of them — every disposition was made by policy."
    : human+" of "+n+" carried a recorded human disposition.");

  /* Assurance is the part a reader cannot infer and most needs. */
  var selfAtt=0,unconfirmed=0,unknown=0;
  caps.forEach(function(c){
    var a=c.assurance||{};
    if(a.attestation_mode==="self_attested")selfAtt++;
    if(c.effectUnknown)unknown++;
    else if(a.effect_mode==="dispatched_unconfirmed")unconfirmed++;
  });
  if(unknown)parts.push(unknown+" record"+(unknown===1?" reports":"s report")
    +" an error and no effect — whether the action took effect is not known, and it may have happened in part.");
  if(unconfirmed)parts.push(unconfirmed+" record"+(unconfirmed===1?"":"s")+" report"+(unconfirmed===1?"s":"")
    +" the effect as dispatched but unconfirmed — the runtime says it sent the action; nothing here confirms it landed.");
  if(selfAtt===n&&n>0)parts.push("Every record"+(partial?" counted here":"")+" is self-attested: the same party took the action and wrote the record.");

  var withheld=0;
  caps.forEach(function(c){
    var ca=((c.model_attestation||{}).compute_attestation)||{};
    if(ca.agent_input_digest||ca.agent_output_digest)withheld++;
  });
  if(withheld)parts.push("Inputs and outputs are committed as digests only — the payloads are not in "
    +(withheld===n?"these records":"all of these records")+", so their contents cannot be read here, only matched if someone later discloses them.");

  return{code:"summary",label:"What these records say",text:parts.join(" "),
    meta:"plain-language summary of the fields carried; it adds no check of its own"};
}

@@SIGNATURE_JS@@
/* ---------- ritual: Integrity / Sequence / Range membership / Cross-check ---------- */
async function evaluateBundleRitual(records,completeness,crossCheck,integrity,disclosures,grades){
  var stages=[],finding=null;
  var alteredIds={},firstMismatch=null,firstMismatchIsBody=false;
  disclosures=disclosures||{};
  integrity=integrity||await Promise.all(records.map(verifyCapsuleId));
  await compareDisclosures(records,integrity,disclosures);
  for(var idx=0;idx<records.length;idx++){
    var c=unwrapEnvelope(records[idx]);
    var idr=integrity[idx];
    if(!isH64(c.capsule_id)&&!idr.binding)continue;
    if(idr.ok===false){
      alteredIds[c.capsule_id||idr.stated]=true;
      if(!firstMismatch||(firstMismatch.invalid&&!idr.invalid)){firstMismatch=idr;firstMismatchIsBody=true;}
    }
    if(idr.differs){alteredIds[c.capsule_id||"record "+(idx+1)]=true;if(!firstMismatch){firstMismatch=idr.differs;firstMismatchIsBody=false;}}
  }
  var unusable=unusableIdDetail(records);
  if(Object.keys(alteredIds).length){
    if(firstMismatchIsBody&&firstMismatch.invalid){
      stages.push({name:"Integrity",status:"fail",detail:invalidDetail(firstMismatch)});
      finding={code:"record_invalid",label:"The finding",text:invalidDetail(firstMismatch),
        meta:"failed stage: record_invalid · stated capsule_id "+firstMismatch.stated};
    }else if(firstMismatchIsBody){
      stages.push({name:"Integrity",status:"fail",
        detail:"capsule_id does not match the recomputed digest of its own body — stated "+sh(firstMismatch.stated)+", recomputed "+(firstMismatch.recomputed?sh(firstMismatch.recomputed):"(could not be computed)")});
      finding={label:"The finding",
        text:"This capsule's content does not hash to its stated capsule_id. The body has been altered after the id was assigned — they no longer content-address to each other.",
        meta:"failed stage: capsule_id_mismatch · stated capsule_id "+firstMismatch.stated+" · recomputed "+(firstMismatch.recomputed||"(error)")};
    }else{
      var failure=disclosureFailure(firstMismatch);
      stages.push({name:"Integrity",status:"fail",detail:failure.detail});
      finding={label:"The finding",text:failure.text,meta:failure.meta};
    }
  }else{
    stages.push(unusable?{name:"Integrity",status:"fail",detail:unusable}:unfailedIntegrityStage(records,integrity));
  }
  if(unusable&&Object.keys(alteredIds).length)stages[0].detail+=" · "+unusable;

  grades=grades||await gradeProducerSignatures(records);
  stages.push(signatureStage(grades));

  /* Same three-valued Sequence as the capsule surface: a bundle where nothing
   * declares a parent must not render as "unbroken". See CAPSULE_JS. */
  var _capsForSeq=records.map(unwrapEnvelope);
  var _declared=0;
  _capsForSeq.forEach(function(c){
    if(isH64(((c.chain)||{}).parent_capsule_id||""))_declared++;
  });
  var _expectedLinks=Math.max(0,_capsForSeq.length-1);

  var gaps=checkedGaps(findChainGaps(records),integrity);
  if(_capsForSeq.length<2){
    stages.push({name:"Sequence",status:"skip",detail:"single record — nothing to sequence"});
  }else if(_declared===0){
    stages.push({name:"Sequence",status:"skip",
      detail:"not checked — no record here declares a parent, so the order shown is presentation order, not an attested sequence"});
  }else if(gaps.length){
    var g0=gaps[0];
    stages.push({name:"Sequence",status:"fail",
      detail:"gap between record "+(g0.beforeIdx+1)+" and record "+(g0.afterIdx+1)+" — record "+(g0.afterIdx+1)+" names a parent that is not here"});
    if(!finding){
      finding={label:"The finding",
        text:"Whatever sits between record "+(g0.beforeIdx+1)+" and record "+(g0.afterIdx+1)+" is not in this bundle.",
        meta:"failed stage: chain_gap · missing parent "+g0.missingParent.slice(0,8)+"…"};
    }
  }else if(_declared<_expectedLinks){
    stages.push({name:"Sequence",status:"skip",
      detail:"partial — "+_declared+" of "+_expectedLinks+" expected links declared; the undeclared positions are not attested as adjacent"});
  }else if(notComparedStage(integrity)){
    stages.push({name:"Sequence",status:"skip",detail:"not checked — the links are declared by records this page could not check"});
  }else{
    stages.push({name:"Sequence",status:"pass",detail:"unbroken — every record names the one before it"});
  }

  stages.push({name:"Range membership",status:completeness.status,detail:completeness.detail});
  stages.push({name:"Cross-check",status:crossCheck.status,detail:crossCheck.detail});

  return{stages:stages,finding:finding,summary:summarizeBundle(records,grades,integrity)};
}

/* ---------- privilege log (aggregated across every record) ----------
 * Awaits verifyCapsuleDigests per record first, so every REVEALED row's
 * matchOk is already resolved true/false by the time this returns — the
 * displayed log and the ritual/cross-check verdicts read the same, single
 * digest-verification pass, never two independent (and divergent) ones. */
async function buildBundlePrivlog(records,disclosures){
  var rows=[];
  disclosures=disclosures||{};
  for(var i=0;i<records.length;i++){
    var g=await checkRecordDisclosures(records[i],disclosures);
    g.privlog.forEach(function(e){
      rows.push({record_index:i,capsule_id:idOf(records[i]),entry:e});
    });
  }
  return rows;
}

/* What the page says about a witness check (WitnessCheck.checkWitnessEvidence's
 * result): the level this page CHECKED, never one it only found present. */
function describeWitness(r,listName){
  var rows=[],cp=r.checkpoint||{};
  rows.push({status:cp.status,name:"Signed checkpoint",detail:cp.status==="pass"?
    "Verified: log "+cp.logId+" at size "+cp.size+", signed by key "+sh(cp.kid)+
    " (the key the checkpoint names; this page does not decide whether to trust it)":cp.reason});
  if(r.chain)rows.push({status:r.chain.status,name:"Chain to the witnessed checkpoint",detail:r.chain.reason});
  (r.receipts||[]).forEach(function(x){ rows.push({status:x.status,name:"Receipt",detail:x.witness+": "+x.reason}); });
  var present=(r.receipts||[]).length;
  var v;
  if(r.status==="fail"){
    v={status:"fail",label:"Witness check FAILED",text:"Something the bundle carries does not verify: "+
      (rows.filter(function(x){return x.status==="fail";}).map(function(x){return x.name+" ("+x.detail+")";}).join("; "))+"."};
  }else if(r.digestFailed){
    v={status:"skip",label:"Witness evidence not checked",text:"A digest could not be computed here, so the signed checkpoint and its receipts were not checked."};
  }else if(cp.unchecked){
    v={status:"skip",label:"Checkpoint signature not checked",text:"This browser cannot verify Ed25519 signatures, so the signed checkpoint and its receipts were not checked."};
  }else if(cp.status!=="pass"){
    v={status:"skip",label:"No signed checkpoint",text:"The bundle carries no signed checkpoint, so there is nothing here for a witness to hold."};
  }else if(r.rung==="witnessed_in_part"){
    v={status:"pass",label:"Checked: witnessed in part",text:"A witness on "+listName+" holds an earlier checkpoint of this log, covering the first "+
      r.stepsWitnessed+" of "+r.steps+" entries, and this page verified that the bundle's checkpoint extends it. "+
      (r.stepsWitnessed+1===r.steps?"Entry "+r.steps+" is":"Entries "+(r.stepsWitnessed+1)+" to "+r.steps+" are")+" signed by the log's key only."};
  }else if(r.rung==="witnessed"){
    v={status:"pass",label:"Checked: witnessed",text:"A witness on "+listName+" holds this checkpoint; this page verified its receipt."};
  }else if(present){
    v={status:"skip",label:"Found present, not checked",text:"The bundle carries "+present+" witness receipt(s), none checked under a key from a witness list you chose"+
      (listName?" ("+listName+")":"")+". Until one is, this checkpoint reads as signed by the log's key only."};
  }else{
    v={status:"skip",label:"Signed only",text:"The checkpoint is signed by the key it names; the bundle carries no witness receipt."};
  }
  return {verdict:v,rows:rows};
}

/* ---------- render/DOM section: everything below touches document/window --------- */
(function(){"use strict";

function $(id){return document.getElementById(id);}

function renderPrivlog(rows){
  var el=$("privlogContent");if(!el)return;
  if(!rows.length){el.innerHTML="<p style='color:var(--muted);font-size:13px'>No committed artifacts found across these records.</p>";return;}
  var h="<table class='pltable'><thead><tr><th>#</th><th>artifact</th><th>type</th><th>digest</th><th>status</th><th>payload</th><th>context</th></tr></thead><tbody>";
  rows.forEach(function(r,idx){
    var e=r.entry;
    var st=e.withheld?"<span class='pl-withheld'>WITHHELD</span>":
            revealedStatusHtml(e);
    h+="<tr data-idx='"+idx+"' data-dig='"+safe(e.digest)+"'><td>"+(r.record_index+1)+"</td><td>"+safe(e.id)+"</td>"+
      "<td>"+safe(e.type)+(e.isKnown?"":' <em class="opaque-badge">OPAQUE</em>')+"</td>"+
      "<td><code>"+safe(e.digest.slice(0,16))+"…</code></td><td class='pl-st'>"+st+"</td>"+
      "<td class='pl-payload'>"+payloadCellHtml(e,e._recomputedDigest)+"</td><td class='pl-ctx'>"+safe(e.ctx)+"</td></tr>";
  });
  h+="</tbody></table>";
  el.innerHTML=h;
  $("privlogSection").style.display="block";
  // matchOk is already resolved (buildBundlePrivlog awaits
  // verifyCapsuleDigests before this is called) -- no second, independent
  // digest pass here; the table above already reflects the real verdict.
}

function renderRecordsTable(records,integrity,bundle,grades){
  var el=$("recordsTableContent");if(!el)return;
  var notes=annotateRecords(records,integrity);
  // Render the records as a PROVENANCE TREE from the bundle root, following each
  // record's references[] (acted_on) and chain parent, rather than a flat list.
  var views=records.map(drawn);
  var byId=Object.create(null),noteFor=Object.create(null),chosen=Object.create(null);
  var rowNotes=records.map(function(cap,i){
    var idr=integrity&&integrity[i];
    if(lacksUsableId(unwrapEnvelope(cap)))return NO_ID_NOTE;
    return integrityNote(idr)||rowNote(grades[i],notes[i].citesAltered);
  });
  /* Two records may state one id: each keeps its own note. */
  var copies=Object.create(null);
  records.forEach(function(cap,i){
    var id=idOf(views[i]);
    (copies[id]=copies[id]||[]).push(i);
  });
  Object.keys(copies).forEach(function(id){
    var own=copies[id];
    /* the tree's type and references come from a copy whose body is its id's
     * content, whatever was disclosed beside it; failing that, one this page
     * could not compare, before one that differs */
    var body=function(i){var r=integrity&&integrity[i];return!r||bodyVerdict(r)===true?0:bodyVerdict(r)===false?2:1;};
    var sound=own.slice().sort(function(a,b){return body(a)-body(b);});
    chosen[id]=sound[0];
    byId[id]=views[chosen[id]];
    noteFor[id]=own.length===1?rowNotes[own[0]]:
      own.map(function(i){return "record "+(i+1)+" "+safe(views[i].action_type||"")+": "+rowNotes[i];}).join("; ");
  });
  function kindOf(id){
    var r=byId[id]&&integrity&&integrity[chosen[id]];
    var ai=r&&bodyVerdict(r)===true&&r.matched&&r.matched.agent_input?r.matched.agent_input.value:null;
    var sv=ai&&typeof ai.spec_version==="string"?ai.spec_version:"";
    return sv.indexOf("evaluation-summary")===0?"aggregate":sv.indexOf("evaluation-report")===0?"report":byId[id]?"interaction":"missing";
  }
  function children(id){
    var c=byId[id];if(!c)return [];var kids=[];
    (c.references||[]).forEach(function(r){if(r.digest&&r.type==="agent-action-capsule")kids.push(r.digest);});
    if(c.chain&&c.chain.parent_capsule_id)kids.push(c.chain.parent_capsule_id);
    return kids;
  }
  function node(id,seen){
    var cap=byId[id],k=kindOf(id);
    var label="<span class='rt-kind rt-"+k+"'>"+k+"</span> <code>"+safe(id.slice(0,16))+"…</code>";
    if(cap)label+=" <span class='rt-at'>"+(copies[id].length===1?safe(cap.action_type||""):"")+"</span> <span class='rt-note'>"+(noteFor[id]||"")+"</span>";
    else label+=" <span class='rt-missing'>declared missing</span>";
    if(seen[id])return "<li>"+label+" <span class='rt-cycle'>(shown above)</span></li>";
    seen[id]=true;
    var kids=cap?children(id):[],h="<li>"+label;
    if(kids.length){h+="<ul>";kids.forEach(function(c){h+=node(c,seen);});h+="</ul>";}
    return h+"</li>";
  }
  function flat(indexes){
    return "<ul class='records-tree'>"+indexes.map(function(i){
      var cap=views[i];
      return "<li><code>"+safe(idOf(cap).slice(0,16))+"…</code> <span class='rt-at'>"+safe(cap.action_type||"")+"</span> <span class='rt-note'>"+rowNotes[i]+"</span></li>";
    }).join("")+"</ul>";
  }
  var all=records.map(function(_,i){return i;});
  var root=bundle&&bundle.root;
  if(root&&byId[root]){
    var seen=Object.create(null);
    var html="<ul class='records-tree'>"+node(root,seen)+"</ul>";
    var outside=all.filter(function(i){return !seen[idOf(views[i])];});
    if(outside.length)html+="<p class='rt-cycle'>Not reached from the root:</p>"+flat(outside);
    el.innerHTML=html;
  }else{
    // no resolvable root (e.g. a flat slice): fall back to a simple list
    el.innerHTML=flat(all);
  }
}

function renderRitual(summary){
  var mount=$("ritualMount");if(!mount)return;
  var marks={pass:"✓",fail:"✕",skip:"–"};
  var h="<div class='ritual-stages'>";
  summary.stages.forEach(function(s){
    h+="<div class='ritual-stage ritual-"+s.status+"'><span class='ritual-mark'>"+marks[s.status]+"</span>"+
      "<span class='ritual-name'>"+safe(s.name)+"</span><span class='ritual-detail'>"+safe(s.detail)+"</span></div>";
  });
  h+="</div>";
  if(summary.summary){
    var sm=summary.summary;
    h+="<div class='finding-panel finding-summary'><div class='finding-label'>"+safe(sm.label)+"</div>"+
      "<p class='finding-text'>"+safe(sm.text)+"</p><div class='finding-meta'>"+safe(sm.meta)+"</div></div>";
  }
  if(summary.finding){
    var f=summary.finding;
    h+="<div class='finding-panel finding-fail'><div class='finding-label'>"+safe(f.label)+"</div>"+
      "<p class='finding-text'>"+safe(f.text)+"</p><div class='finding-meta'>"+safe(f.meta)+"</div></div>";
  }
  mount.innerHTML=h;
}

function renderCompletenessCard(c){
  var mount=$("completenessMount");if(!mount)return;
  var label=c.status==="pass"?"Range membership — verified":c.status==="fail"?"Range membership — FAILED":"Range membership — not available";
  mount.innerHTML="<div class='completeness-card status-"+c.status+"'><div class='completeness-title'>"+safe(label)+
    "</div><div class='completeness-detail'>"+safe(c.detail)+"</div></div>";
}

/* ---------- signed checkpoint + witness ----------
 * WitnessCheck (witness-check.js) does the checking; the witness list is the
 * reader's choice: none, the published list shipped with this page, or a
 * file of their own. Nothing is fetched. */
var _witnessList=null,_witnessListName="";

function renderWitness(){
  var mount=$("witnessMount");if(!mount||!_bundleData)return;
  if(typeof WitnessCheck==="undefined"||typeof MMR==="undefined"){
    mount.innerHTML="<div class='completeness-card status-skip'><div class='completeness-title'>Witness check not available</div>"+
      "<div class='completeness-detail'>This copy of the page lacks its witness checker.</div></div>";
    return;
  }
  var data=_bundleData,list=_witnessList,name=_witnessListName;
  WitnessCheck.checkWitnessEvidence(data,MMR,list).then(function(r){
    if(data!==_bundleData||list!==_witnessList)return;
    var d=describeWitness(r,name),marks={pass:"✓",fail:"✕",withheld:"–",skip:"–"};
    var h="<div class='completeness-card status-"+d.verdict.status+"'><div class='completeness-title'>"+safe(d.verdict.label)+
      "</div><div class='completeness-detail'>"+safe(d.verdict.text)+"</div></div><div class='witness-rows'>";
    d.rows.forEach(function(x){
      h+="<div class='witness-row ritual-"+(x.status==="withheld"?"skip":x.status)+"'><span class='ritual-mark'>"+(marks[x.status]||"–")+
        "</span><span class='witness-row-name'>"+safe(x.name)+"</span><span class='witness-row-detail'>"+safe(x.detail||"")+"</span></div>";
    });
    mount.innerHTML=h+"</div>";
  });
}

function useWitnessList(list,name){
  _witnessList=list;_witnessListName=name;
  $("witnessListErr")&&($("witnessListErr").textContent="");
  renderWitness();
}
(function wireWitnessLists(){
  var pub=(typeof PUBLISHED_WITNESS_LIST!=="undefined")?PUBLISHED_WITNESS_LIST:null;
  var src=$("publishedListSource");
  if(src&&pub)src.textContent="("+pub.source.url+" at "+pub.source.commit.slice(0,12)+", "+pub.source.date+")";
  $("witnessListNone")&&$("witnessListNone").addEventListener("change",function(){ useWitnessList(null,""); });
  $("witnessListPublished")&&$("witnessListPublished").addEventListener("change",function(){
    if(!pub){ $("witnessListErr").textContent="This copy of the page carries no published list."; return; }
    useWitnessList(WitnessCheck.parseWitnessList(JSON.stringify(pub.list)),"the published list");
  });
  function readOwn(file){
    if(!file)return;
    var reader=new FileReader();
    reader.onload=function(){
      try{ useWitnessList(WitnessCheck.parseWitnessList(String(reader.result)),"your list ("+file.name+")"); $("witnessListOwn")&&($("witnessListOwn").checked=true); }
      catch(ex){ $("witnessListErr")&&($("witnessListErr").textContent="Witness list: "+ex.message); }
    };
    reader.readAsText(file);
  }
  $("witnessListFile")&&$("witnessListFile").addEventListener("change",function(e){ readOwn(e.target.files&&e.target.files[0]); });
  $("witnessListOwn")&&$("witnessListOwn").addEventListener("change",function(){
    var f=$("witnessListFile");
    if(f&&f.files&&f.files[0])readOwn(f.files[0]); else if(f)f.click();
  });
})();

/* ---------- load + permalink + offline download ---------- */
var _bundleData=null,_fragmentB64u=null;
/* Each input takes a number as it arrives (a dropped file before it is read).
 * One that has been checked and drawn is accepted, and nothing older writes
 * after it; a refused one takes nothing from a load under way. */
var _inputSeq=0,_acceptedSeq=0;

function permalinkBase(){
  if(location.protocol==="file:"||location.protocol==="blob:")return "https://verify.agentactioncapsule.org/bundle";
  return location.origin+location.pathname;
}

var UNREADABLE_BUNDLE="this page could not read it.";
/* detail: the technical cause, kept out of the line and behind "more". */
function refuseBundle(why,detail){
  var err=$("parseErr");
  if(!err)return;
  err.textContent="Bundle not loaded: "+why;
  if(detail&&err.appendChild){
    var more=document.createElement("details"),summary=document.createElement("summary"),text=document.createElement("div");
    summary.textContent="more";text.textContent=String(detail.message||detail);
    if(more.appendChild){more.appendChild(summary);more.appendChild(text);err.appendChild(more);}
  }
  if(err.scrollIntoView)err.scrollIntoView({block:"center"});
}

/* Everything is checked first and then written in one step, so until then the
 * page, its links and its address stay those of the bundle loaded before. */
async function loadBundle(data,fragmentB64u,ticket){
  var err=$("parseErr");
  /* Refused before anything is written: what is not a list has no record count. */
  if(!data||!Array.isArray(data.records)){ refuseBundle('"records" is missing or is not a list.'); return; }
  if(data.records.indexOf(null)>=0){ refuseBundle('"records" holds a null entry.'); return; }
  if(data.records.some(isAmbiguousRecord)){ refuseBundle("a record in it cannot be shown: "+AMBIGUOUS_DETAIL+"."); return; }
  var fragment=fragmentB64u||encodeFragment(data);
  var seq=ticket||++_inputSeq;
  if(err)err.textContent="";
  var records=data.records.map(displayable);
  var range=data.range||[0,-1];
  var ckpt=data.checkpoint||{};
  /* A v2 bundle's header shows its records alone: it need not carry a range or
   * a tree size. */
  var v2=data.bundle_kind==="evidence-bundle/v2";

  var integrity,grades,privlog,completeness,ritual,heading;
  try{
    integrity=await Promise.all(records.map(verifyCapsuleId));
    grades=await gradeProducerSignatures(records);
    privlog=await buildBundlePrivlog(records,data.disclosures);
    completeness=await checkCompleteness(data);
    var crossCheck=await crossCheckSelfReport(data,records,integrity,grades);
    ritual=await evaluateBundleRitual(records,completeness,crossCheck,integrity,data.disclosures,grades);
    var without=grades.filter(function(g){return g!=="signed";}).length;
    heading=records.length+" record"+(records.length===1?"":"s")+
      (without?" ("+without+" without a verified producer signature)":"")+
      (v2?"":" · range "+range[0]+"–"+range[1]+
      " · checkpoint #"+(ckpt.tree_size!=null?ckpt.tree_size:"?"));
  }catch(ex){
    console.error("bundle not checked",ex);
    if(seq===_inputSeq)refuseBundle(UNREADABLE_BUNDLE,ex);
    return;
  }
  if(seq<_acceptedSeq)return;

  /* the results are drawn first: if one cannot be, the page is put back */
  var mounts=["privlogContent","recordsTableContent","completenessMount","ritualMount"].map($).filter(Boolean);
  var before=mounts.map(function(m){return m.innerHTML;});
  var section=$("privlogSection"),shown=section&&section.style.display;
  try{
    /* renderPrivlog shows the section only when it has rows to show */
    if(section)section.style.display="none";
    renderPrivlog(privlog);
    renderRecordsTable(records,integrity,data,grades);
    renderCompletenessCard(completeness);
    renderRitual(ritual);
  }catch(ex){
    mounts.forEach(function(m,i){m.innerHTML=before[i];});
    if(section)section.style.display=shown;
    console.error("bundle not drawn",ex);
    if(seq===_inputSeq)refuseBundle(UNREADABLE_BUNDLE,ex);
    return;
  }
  _acceptedSeq=seq;
  _bundleData=data;
  _fragmentB64u=fragment;
  /* the witness card fills in later: none of the last bundle's stays up */
  $("witnessMount")&&($("witnessMount").innerHTML="");
  $("emptyState")&&($("emptyState").style.display="none");
  $("pasteSection")&&($("pasteSection").style.display="none");

  $("bundleSummary")&&($("bundleSummary").textContent=heading);
  var permalinkEl=$("permalinkText");
  if(permalinkEl)permalinkEl.textContent=permalinkBase()+"#"+_fragmentB64u.slice(0,24)+"…";
  var dl=$("downloadBtn");if(dl){dl.disabled=false;dl.style.opacity="1";}
  var cp=$("copyLinkBtn");if(cp){cp.disabled=false;cp.style.opacity="1";}

  renderWitness();

  try{ history.replaceState(null,"",location.pathname+location.search+"#"+_fragmentB64u); }catch(ex){}
}

/* ---------- a dropped file ----------
 * A bundle (.json), or a report page (.html) that embeds one as
 * `window.__BUNDLE__ = <JSON>;<\/script>` (the self-contained page a producer
 * writes; its JSON is script-safe: <, > and & are \u-escaped). Read with
 * FileReader and checked here: nothing is uploaded. The landing page hands a
 * file it was given over in sessionStorage (same origin, this tab only). */
function loadDroppedText(text,ticket){
  var value;
  try{ value=extractDroppedBundle(text); }
  catch(ex){ $("parseErr")&&($("parseErr").textContent="Dropped file: "+ex.message); return; }
  $("parseErr")&&($("parseErr").textContent="");
  loadBundle(value,undefined,ticket);
}
function readDroppedFile(file){
  if(!file)return;
  if(file.size>DROPPED_MAX_BYTES){ $("parseErr")&&($("parseErr").textContent="Dropped file: larger than 16 MiB; not read"); return; }
  var reader=new FileReader(),ticket=++_inputSeq;
  /* a read that ends after a newer input was accepted says nothing */
  reader.onload=function(){ if(ticket>_acceptedSeq)loadDroppedText(String(reader.result),ticket); };
  reader.onerror=function(){ if(ticket>_acceptedSeq&&$("parseErr"))$("parseErr").textContent="Dropped file: could not be read"; };
  reader.readAsText(file);
}
if(typeof document!=="undefined"&&document.addEventListener){
  /* A file dropped anywhere on the page is read, never opened by the browser. */
  document.addEventListener("dragover",function(e){ if(e&&e.preventDefault)e.preventDefault(); });
  document.addEventListener("drop",function(e){
    if(!e||!e.dataTransfer||!e.dataTransfer.files||!e.dataTransfer.files.length)return;
    e.preventDefault(); readDroppedFile(e.dataTransfer.files[0]);
  });
}
$("bundleFile")&&$("bundleFile").addEventListener("change",function(e){ readDroppedFile(e.target.files&&e.target.files[0]); });
$("bundleDrop")&&$("bundleDrop").addEventListener("click",function(){ $("bundleFile")&&$("bundleFile").click(); });

function bootstrapLoad(){
  try{
    var stashed=(typeof sessionStorage!=="undefined")?sessionStorage.getItem(DROPPED_KEY):null;
    if(stashed!==null){ sessionStorage.removeItem(DROPPED_KEY); loadDroppedText(stashed); return; }
  }catch(e){ /* storage unavailable: nothing was handed over */ }
  if(typeof window!=="undefined"&&window.__BUNDLE_FRAGMENT_B64U__&&window.__BUNDLE_FRAGMENT_B64U__!=="@@BUNDLE_FRAGMENT@@"){
    try{
      var frag=window.__BUNDLE_FRAGMENT_B64U__;
      loadBundle(decodeFragment(frag),frag);
      return;
    }catch(ex){ $("parseErr")&&($("parseErr").textContent="Embedded bundle decode error: "+ex.message); }
  }
  var hash=location.hash.slice(1);
  if(hash){
    try{ loadBundle(decodeFragment(hash),hash); return; }
    catch(ex){ $("parseErr")&&($("parseErr").textContent="Fragment decode error: "+ex.message); }
  }
  $("emptyState")&&($("emptyState").style.display="block");
}

$("loadBtn")&&$("loadBtn").addEventListener("click",function(){
  var txt=$("bundleJson").value.trim();
  try{ loadBundle(parsePageJson(txt)); }
  catch(ex){ $("parseErr").textContent="JSON error: "+ex.message; }
});

$("copyLinkBtn")&&$("copyLinkBtn").addEventListener("click",function(){
  if(!_fragmentB64u||!navigator.clipboard)return;
  navigator.clipboard.writeText(permalinkBase()+"#"+_fragmentB64u).then(function(){
    var b=$("copyLinkBtn");var old=b.textContent;b.textContent="Copied!";setTimeout(function(){b.textContent=old;},2000);
  });
});

$("downloadBtn")&&$("downloadBtn").addEventListener("click",function(){
  /* the bundle shown at the click, whatever loads while the shell is fetched */
  var fragment=_fragmentB64u;
  if(!fragment)return;
  fetch("/bundle/offline-shell").then(function(r){return r.text();}).then(function(html){
    var out=html.replace("@@BUNDLE_FRAGMENT@@",fragment);
    var blob=new Blob([out],{type:"text/html"});
    var a=document.createElement("a");
    a.href=URL.createObjectURL(blob);
    a.download="bundle-viewer.html";
    document.body.appendChild(a);a.click();document.body.removeChild(a);
    URL.revokeObjectURL(a.href);
  }).catch(function(){
    var b=$("downloadBtn");if(b){var old=b.textContent;b.textContent="Offline copy unavailable";setTimeout(function(){b.textContent=old;},2500);}
  });
});

bootstrapLoad();
})();
""".replace("@@SIGNATURE_JS@@\n", MANDATE_JS + SIGNATURE_JS)


def _referrer_domain(referer: str) -> str | None:
    """Extract eTLD+1 from Referer header; None for same-origin/missing."""
    if not referer:
        return None
    try:
        from urllib.parse import urlparse
        host = urlparse(referer).hostname or ""
        # Both hostnames are live (dual domain mapping onto the same service, same
        # pattern as witness/anchor) -- recognizing only one as same-origin miscounts
        # same-site navigation on the other as an external referral.
        if not host or host in (
            "verify.agentactioncapsule.org",
            "verify.actionstate.ai",
            "localhost",
            "127.0.0.1",
        ):
            return None
        parts = host.rstrip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host
    except Exception:  # noqa: BLE001
        return None


def _instrument_capsule_view(referer: str = "") -> None:
    """Increment anonymous counters only — no content retained."""
    _CAPSULE_VIEW_COUNTER[0] += 1
    domain = _referrer_domain(referer)
    if domain:
        _REFERRER_COUNTER[domain] = _REFERRER_COUNTER.get(domain, 0) + 1


def _ed25519_hex_to_pem(raw_hex: str) -> str:
    """Wrap a raw 32-byte Ed25519 key (hex) in PEM SubjectPublicKeyInfo."""
    raw = bytes.fromhex(raw_hex)
    # SubjectPublicKeyInfo header for OID 1.3.101.112 (Ed25519)
    spki = bytes.fromhex("302a300506032b6570032100") + raw
    b64 = base64.b64encode(spki).decode()
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"


def _anchor_proxy_json(capsule_id: str) -> dict:
    """Fetch anchor status and verify receipt for *capsule_id* (server-side, avoids CORS).

    Calls ``GET /v1/inclusion/{capsule_id}`` on the anchor — a read-only resolve
    endpoint added in capsule-anchor PR #11.  200 → anchored; 404 → not found.
    The returned bundle contains ``receipt_b64`` and ``entry_hash`` so we can
    verify the RFC 9162 inclusion proof locally without a second round-trip.

    Returns a JSON-serialisable dict; ``error`` key is set on failure.
    Live against anchor.agentactioncapsule.org — RFC 9162 SHA-256 inclusion proof.
    """
    import urllib.error
    import urllib.request

    result: dict = {
        "capsule_id": capsule_id,
        "anchored": False,
        "receipt_verified": False,
        "log_index": None,
        "logged_at": None,
        "leaf_index": None,
        "tree_size": None,
        "error": None,
        # Anchoring-evidence rung (docs/ledger-grade.md §4 twin, same five-value
        # vocabulary as agent_action_capsule.history.RUNGS). This surface talks
        # to ONE anchor and reports only what THAT anchor knows: "standalone"
        # here means "not found at this anchor", never a claim about a
        # capsule's full cross-party state. None on a real transport error —
        # not found and unreachable are different things.
        "rung": "standalone",
    }

    def _fetch_json(url: str) -> object:
        req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(req, timeout=8) as r:  # noqa: S310
            return json.loads(r.read())

    try:
        # GET /v1/inclusion/{capsule_id} — 200 present / 404 absent (PR #11)
        inclusion = _fetch_json(f"{_ANCHOR_BASE}/v1/inclusion/{capsule_id}")

        result["anchored"] = True
        result["leaf_index"] = inclusion.get("leaf_index")
        result["tree_size"] = inclusion.get("tree_size")
        # log_index == leaf_index for this log (sequential, 0-based)
        result["log_index"] = inclusion.get("leaf_index")
        # _ANCHOR_BASE is this deployment's public transparency service, so a
        # found entry defaults to publicly-anchored; an inclusion response MAY
        # override with an explicit visibility hint (same vocabulary as the
        # library's inclusion_proofs), never grading ABOVE what it states.
        result["rung"] = _VISIBILITY_TO_RUNG.get(inclusion.get("visibility"), "publicly-anchored")

        receipt_b64 = inclusion.get("receipt_b64", "")
        entry_hash = inclusion.get("entry_hash", "")

        if receipt_b64 and entry_hash:
            try:
                pubkey_data = _fetch_json(f"{_ANCHOR_BASE}/anchor/authority-pubkey")
                pubkey_hex = pubkey_data.get("pubkey_hex", "")
                log_pem = _ed25519_hex_to_pem(pubkey_hex) if len(pubkey_hex) == 64 else None

                if log_pem:
                    receipt_bytes = base64.b64decode(receipt_b64 + "==")
                    vr = verify_receipt(
                        receipt_bytes,
                        leaf_entry_hex=entry_hash,
                        log_public_key_pem=log_pem.encode(),
                    )
                    result["receipt_verified"] = vr.ok
                    if not vr.ok:
                        result["receipt_errors"] = list(vr.errors)
            except Exception as exc:  # noqa: BLE001
                result["receipt_verify_error"] = str(exc)

    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            # capsule_id not found in log — not an error, just not anchored
            return result
        result["error"] = f"anchor returned HTTP {exc.code}"
        result["rung"] = None   # unreachable/errored is not the same claim as "not found"
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
        result["rung"] = None

    return result


def _capsule_id_from_path(path: str, prefix: str) -> str | None:
    """Extract the 64-hex capsule_id from a path like /v/<id> or /anchor-status/<id>."""
    stripped = path.lstrip("/")
    if not stripped.startswith(prefix.lstrip("/")):
        return None
    tail = stripped[len(prefix.lstrip("/")):]
    cid = tail.strip("/")
    if len(cid) == 64 and all(c in "0123456789abcdefABCDEF" for c in cid):
        return cid.lower()
    return None


#: URL for the regulatory crosswalk document (public repo path).
_REG_CROSSWALK_URL = (
    "https://github.com/action-state-group/agent-action-capsule"
    "/blob/main/docs/regulatory-crosswalk.md"
)

#: Crosswalk rows by property — (regulation, article_summary, property_id).
#: Rendered in the regulatory-context panel on the capsule permalink page.
#: Property IDs drive panel gating: tamper-evident-log (receipt), human-oversight
#: (disposition+human_disposed), disclosure-transparency (withheld commitments).
_CROSSWALK_ROWS: tuple[tuple[str, str, str], ...] = (
    # tamper-evident-log rows (shown when anchor receipt present)
    ("EU AI Act Art 12(1)", "Automatic logging capabilities for high-risk AI systems", "tamper-evident-log"),
    ("EU AI Act Art 12(2)", "Level of traceability appropriate to the system's purpose", "tamper-evident-log"),
    ("DORA Art 9(4)", "ICT security policies — logging and monitoring", "tamper-evident-log"),
    ("DORA Art 10(1)-(2)", "Detection of anomalous activity", "tamper-evident-log"),
    ("DORA Art 17(3)(b)", "ICT incident records", "tamper-evident-log"),
    ("SEC Rule 17a-4(f)(2)(ii)(A)", "Non-rewriteable, non-erasable electronic records", "tamper-evident-log"),
    ("FINRA Rule 4511(c)", "17a-4 format compliance", "tamper-evident-log"),
    ("NSA CSI U/OO/6030316-26 (May 2026)", "Structured audit records of all MCP tool interactions", "tamper-evident-log"),
    ("ASD ACSC et al. (May 2026)", "Comprehensive logging and audit trails for all agent actions and decisions", "tamper-evident-log"),
    # human-oversight-record rows (shown when disposition + human_disposed present)
    ("EU AI Act Art 50(2)/(3)", "Notice and disclosure to persons subject to AI interaction", "human-oversight-record"),
    ("MAS SAFR (Jul 2026)", "Human oversight and decision review", "human-oversight-record"),
    ("FCA AI accountability (FS23/5)", "Transparency of AI decision-making", "human-oversight-record"),
    ("NIST AI RMF MANAGE 1.3", "High-priority risk response planning and documentation", "human-oversight-record"),
    ("NSA CSI U/OO/6030316-26 (May 2026)", "Approval workflows for agentic capability and data-access changes", "human-oversight-record"),
    ("ASD ACSC et al. (May 2026)", "Mandatory human approval for high-impact agentic decisions", "human-oversight-record"),
    # disclosure-transparency-record rows (shown when withheld commitments present)
    ("EU AI Act Art 50(1)", "Machine-readable AI-content marking", "disclosure-transparency-record"),
    ("NIST AI RMF MEASURE 2.8", "Transparency and accountability risks", "disclosure-transparency-record"),
    ("prEN 18229-1", "Transparency documentation requirements for AI systems", "disclosure-transparency-record"),
    ("NSA CSI U/OO/6030316-26 (May 2026)", "Filter and validate tool output before downstream consumption", "disclosure-transparency-record"),
    ("ASD ACSC et al. (May 2026)", "Trust classification of all external and tool-provided content", "disclosure-transparency-record"),
    # per-action-attribution rows — always shown (capsule_id + operator + developer are always present)
    ("EU AI Act Art 26(6)", "Deployer log retention", "per-action-attribution"),
    ("DORA Art 17(3)(b)", "ICT incident records — attribution", "per-action-attribution"),
    ("NIST AI RMF GOVERN 1.1", "Risk management policies and practices", "per-action-attribution"),
    ("FCA AI accountability (FS23/5)", "Accountability and audit trails", "per-action-attribution"),
    ("NSA CSI U/OO/6030316-26 (May 2026)", "Message signing, expiration timestamps, and replay-protection metadata", "per-action-attribution"),
    ("ASD ACSC et al. (May 2026)", "Cryptographically anchored per-agent identity and delegation chain traceability", "per-action-attribution"),
)

_PROP_LABELS: dict[str, str] = {
    "tamper-evident-log": "tamper-evident-log",
    "human-oversight-record": "human-oversight-record",
    "disclosure-transparency-record": "disclosure-transparency-record",
    "per-action-attribution": "per-action-attribution",
}


def _is_hex64(s: object) -> bool:
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


def _unwrap_envelope(data: dict) -> dict:
    """Python mirror of ``CAPSULE_JS``'s ``unwrapEnvelope()``.

    Unwraps a Disclosure Envelope (``{"capsule": {...}, "disclosures": {...}}``)
    to the underlying capsule. A bare capsule (no "capsule" key) passes through
    unchanged.
    """
    inner = data.get("capsule") if isinstance(data, dict) else None
    return inner if isinstance(inner, dict) else data


def _capsule_has_hitl(cap: dict) -> bool:
    """Python mirror of ``CAPSULE_JS``'s ``checkHitl()`` — kept in parity by tests.

    §5.4/5.5: ``human_disposed`` lives INSIDE the ``disposition`` block, not at
    the capsule top level; ``disposition.approver == "human"`` independently
    signals human-oversight per the regulatory crosswalk (both cited for
    ``human-oversight-record``). Unwraps a Disclosure Envelope first — for
    ``{"capsule": {...}, "disclosures": {...}}``, disposition lives at
    ``data.capsule.disposition``, not at the top level.
    """
    cap = _unwrap_envelope(cap)
    disposition = cap.get("disposition") if isinstance(cap, dict) else None
    if not disposition:
        return False
    return disposition.get("human_disposed") is True or disposition.get("approver") == "human"


def _capsule_has_sd(cap: dict) -> bool:
    """Python mirror of ``CAPSULE_JS``'s ``checkSd()`` — kept in parity by tests.

    Same envelope-unwrap as ``_capsule_has_hitl``: a Disclosure-Envelope-wrapped
    fragment carries ``model_attestation``/``constraints``/``withheld_commitments``
    at ``data.capsule.*``, not at the top level.
    """
    cap = _unwrap_envelope(cap)
    if not isinstance(cap, dict):
        return False
    ca = ((cap.get("model_attestation") or {}).get("compute_attestation")) or {}
    return bool(
        cap.get("withheld_commitments")
        or any(c.get("evidence_digest") for c in (cap.get("constraints") or []))
        or _is_hex64(ca.get("agent_input_digest", ""))
        or _is_hex64(ca.get("agent_output_digest", ""))
    )


def _render_reg_panel(has_receipt: bool, has_hitl: bool, has_withheld: bool) -> str:
    """Return HTML for the regulatory-context collapsible panel.

    Property-driven: rows are filtered by which structural properties are
    detected in the capsule.  No scores, no checkmarks against regulations.

    Args:
        has_receipt:  True if an anchor receipt is present (tamper-evident-log).
        has_hitl:     True if disposition + human_disposed fields are present
                      (human-oversight-record).
        has_withheld: True if withheld commitments (SD) block is present
                      (disclosure-transparency-record).
    """
    # per-action-attribution is always shown — capsule_id + operator + developer
    # are structural invariants of every capsule.
    active_props: set[str] = {"per-action-attribution"}
    if has_receipt:
        active_props.add("tamper-evident-log")
    if has_hitl:
        active_props.add("human-oversight-record")
    if has_withheld:
        active_props.add("disclosure-transparency-record")

    rows_html = "\n".join(
        f"<tr><td>{_esc(reg)}</td><td>{_esc(summary)}</td>"
        f"<td><span class='reg-prop'>{_esc(prop_id)}</span></td></tr>"
        for reg, summary, prop_id in _CROSSWALK_ROWS
        if prop_id in active_props
    )

    props_shown = ", ".join(sorted(active_props))
    crosswalk_url = _esc(_REG_CROSSWALK_URL)

    return f"""<details class="reg-panel" open>
  <summary>Regulatory context (informational) <span style="font-weight:400;font-size:12px;color:var(--muted);margin-left:8px">properties detected: {_esc(props_shown)}</span></summary>
  <div class="reg-panel-body">
    <p class="reg-disclaimer">This panel identifies structural properties of this record. It is not legal advice. Consult the <a href="{crosswalk_url}" target="_blank" rel="noopener noreferrer">full crosswalk</a> for instrument citations and limits.</p>
    <table class="reg-table">
      <thead>
        <tr><th>Regulation / Article</th><th>Summary</th><th>Property</th></tr>
      </thead>
      <tbody>
{rows_html}
      </tbody>
    </table>
  </div>
</details>"""


def render_capsule_page(capsule_id: str) -> str:
    """Return the HTML for ``GET /v/<capsule_id>`` — the AAC capsule verification page."""
    short_id = f"{capsule_id[:8]}…{capsule_id[-4:]}"
    cid = _esc(capsule_id)
    sid = _esc(short_id)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Capsule {sid} — Agent Action Capsule Verifier</title>
<style>
{_PAGE_CSS}
{_CAPSULE_CSS}
</style>
</head>
<body data-capsule-id="{cid}">
<nav>
  <div class="nav-in">
    <a class="brand" href="https://agentactioncapsule.org">
      <span class="glyph"></span> Agent Action Capsule <span class="svc">Verifier</span>
    </a>
    <div class="nav-links">
      <a href="https://agentactioncapsule.org">Standard</a>
      <a href="https://witness.agentactioncapsule.org">Transparency Log</a>
      <a href="/" class="active">Verifier</a>
      <a href="https://agentactioncapsule.org/docs/">Docs</a>
    </div>
  </div>
</nav>

<div class="wrap" style="padding:32px 0 16px">
  <div class="pill">capsule · Agent Action Capsule profile</div>
  <h1 style="margin-top:12px">Capsule <code class="mono" style="font-size:1.1rem">{sid}</code></h1>
  <p class="mono" style="font-size:11.5px;word-break:break-all;color:var(--muted);margin-top:6px">{cid}</p>
  {_fixed_note()}
</div>

<div class="wrap" style="margin-bottom:8px">
  <div class="anchor-banner anchor-loading" id="anchorBanner">Checking anchor status…</div>
</div>

<section id="ritualSection" class="band" style="display:none">
  <div class="wrap">
    <div class="sec-eyebrow">Verification ritual</div>
    <h2 class="sec-title">Integrity · Sequence · Authenticity · Witness</h2>
    <p style="font-size:14px;color:var(--muted);margin-bottom:16px">
      Failure is precise: the stage that failed is named, the finding has a location,
      and everything that still verifies keeps its verdict. Unreachable is never rendered as disproven.
    </p>
    <div id="ritualMount"></div>
  </div>
</section>

<section id="chainNav" class="band" style="display:none">
  <div class="wrap">
    <div class="sec-eyebrow">Capsule Chain</div>
    <h2 class="sec-title">Chain navigation</h2>
    <div id="chainTableContent"></div>
    <div class="chain-nav-btns">
      <button id="chainPrevBtn" class="verify-btn" style="opacity:.5" disabled>&#x2190; Previous</button>
      <span class="chain-pos" id="chainPos"></span>
      <button id="chainNextBtn" class="verify-btn" style="opacity:.5" disabled>Next &#x2192;</button>
    </div>
  </div>
</section>

<section id="graphSection" class="band" style="display:none">
  <div class="wrap">
    <div class="sec-eyebrow">Digest Graph</div>
    <h2 class="sec-title">Artifact nodes and typed references</h2>
    <div id="graphContent"></div>
  </div>
</section>

<section id="privlogSection" class="band" style="display:none">
  <div class="wrap">
    <div class="sec-eyebrow">Privilege Log</div>
    <h2 class="sec-title">Disclosed vs. withheld artifacts</h2>
    <p style="font-size:14px;color:var(--muted);margin-bottom:16px">
      WITHHELD = digest committed in the capsule; payload not provided here.<br>
      REVEALED = payload provided; hash recomputed and checked against the committed digest.
    </p>
    <div id="privlogContent"></div>
  </div>
</section>

<section id="inclusionSection" class="band" style="display:none">
  <div class="wrap">
    <div class="sec-eyebrow">Witnessed Entry</div>
    <h2 class="sec-title">Entry witnessed in transparency log</h2>
    <table class="etable" style="max-width:640px;margin-bottom:16px">
      <tbody>
        <tr><td>digest</td><td><code id="inclDigest" style="word-break:break-all;font-size:12px"></code></td></tr>
        <tr><td>leaf</td><td id="inclLeaf"></td></tr>
        <tr><td>tree-size</td><td id="inclTree"></td></tr>
        <tr><td>receipt</td><td id="inclReceipt"></td></tr>
        <tr><td>format</td><td style="color:var(--muted)">unrecognised — opaque bytes</td></tr>
      </tbody>
    </table>
    <p class="opaque-note">
      This entry's payload is in an unrecognised format. The witnessing is verified;
      the bytes are untouched and not displayed here.
      Your format, witnessed, untouched.
    </p>
  </div>
</section>

<section id="pasteSection" class="band">
  <div class="wrap">
    <div class="sec-eyebrow">Capsule data</div>
    <h2 class="sec-title">Paste capsule JSON to render the graph and privilege log</h2>
    <p style="font-size:14px;color:var(--muted);margin-bottom:16px">
      The JSON goes into the URL fragment only — never sent to this server.<br>
      <strong>Unknown artifact types render VERIFIED-BUT-OPAQUE</strong>: verification is
      uniform across all types; only the rendering is profile-specific.
    </p>
    <div class="tool">
      <div class="tool-body">
        <div class="field">
          <label>Capsule JSON
            <span class="opt">bilateral binding or single capsule</span>
          </label>
          <textarea id="capsuleJson" style="min-height:120px"
            placeholder='{{"buyer_capsule": {{...}}, "seller_capsule": {{...}}, "sealed_terms_hash": "...", "terms": {{...}}}}'></textarea>
        </div>
        <p id="parseErr" style="color:var(--fail);font-family:var(--mono);font-size:12px;margin:8px 0;min-height:18px"></p>
        <div class="actions">
          <button class="verify-btn" id="loadBtn">Load capsule &#x2192;</button>
          <button class="verify-btn" id="linkBtn" disabled style="opacity:.5">Copy permalink</button>
        </div>
      </div>
    </div>
    <div class="note" style="margin-top:16px">
      <strong>Permalink:</strong> paste JSON → Load → Copy permalink.
      The link embeds the full capsule JSON in the URL fragment so anyone can re-verify
      without trusting this server.
    </div>
  </div>
</section>

<section id="regPanelSection" class="band" style="display:none">
  <div class="wrap">
    <div id="regPanelMount"></div>
  </div>
</section>

<footer>
  <div class="wrap">
    <div class="foot-in">
      <div class="foot-brand">
        <a class="brand" href="https://agentactioncapsule.org">
          <span class="glyph"></span> Agent Action Capsule <span class="svc">Verifier</span>
        </a>
        <p>Stateless public verification surface for Agent Action Capsule records.
        Witness: <a href="https://witness.agentactioncapsule.org">witness.agentactioncapsule.org</a>.</p>
      </div>
      <div class="foot-cols">
        <div class="foot-col">
          <h5>Standard</h5>
          <a href="https://agentactioncapsule.org">Overview</a>
          <a href="https://agentactioncapsule.org/docs/">Docs</a>
          <a href="https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/">Internet-Draft &#x2197;</a>
        </div>
        <div class="foot-col">
          <h5>Services</h5>
          <a href="https://witness.agentactioncapsule.org">Transparency Log</a>
          <a href="/">Verifier</a>
        </div>
        <div class="foot-col">
          <h5>Privacy</h5>
          <a href="{_esc(REPO_URL)}/blob/main/docs/verification-trust-model.md">Trust model &#x2197;</a>
          <a href="/instrumentation-policy">Instrumentation policy</a>
          <a href="{_esc(REPO_URL)}">Source &#x2197;</a>
        </div>
      </div>
    </div>
    <div class="foot-note">Stateless &#xb7; retains nothing &#xb7; Apache-2.0 &#xb7; Action State Group</div>
  </div>
</footer>

<script src="/static/aac-crypto.js"></script>
<script src="/static/capsule.js"></script>
</body>
</html>
"""


def render_landing_page() -> str:
    """The human-facing landing page (``GET /`` with ``Accept: text/html``).

    Interactive verify widget: tabbed receipt / statement panels, file-to-base64
    upload, same-origin POST /verify, verdict rendering. JS is served separately
    at /static/verify.js (script-src 'self'; no unsafe-inline). Sections are
    data-driven from the same Python constants the JSON capabilities response
    carries — the page and the API cannot drift apart. Boundary table, privacy
    posture, and "verify locally" honesty are all on the page, not in docs.
    """
    rows = "\n".join(
        "<tr><th>{d}</th><td>{v}</td><td>{t}</td></tr>".format(
            d=_esc(r["dimension"]),
            v=_esc(r["verifier"]),
            t=_esc(r["transparency_service"]),
        )
        for r in BOUNDARY_TABLE["rows"]
    )
    does = "\n".join(f"<li>{_esc(x)}</li>" for x in CAPABILITIES["does"])
    does_not = "\n".join(f"<li>{_esc(x)}</li>" for x in CAPABILITIES["does_not"])
    privacy = "\n".join(f"<li>{_esc(x)}</li>" for x in PRIVACY)
    draft = _esc(DRAFT_TRACKING_NOTICE)
    summary = _esc(SUMMARY)
    repo = _esc(REPO_URL)
    operated_by = _esc(ATTRIBUTION["operated_by"])
    license_ = _esc(ATTRIBUTION["license"])
    foundation = _esc(ATTRIBUTION["foundation_intent"])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SCITT/COSE Verifier — verify a receipt or signed statement, stateless</title>
<meta name="description" content="A free, stateless verifier for SCITT receipts and signed statements. Paste or upload a receipt or signed statement, get valid, invalid or not checked, with reasons. Nothing is stored. It verifies; it issues nothing.">
<style>
{_PAGE_CSS}
</style>
</head>
<body>

<nav>
  <div class="nav-in">
    <a class="brand" href="https://agentactioncapsule.org"><span class="glyph"></span> Agent Action Capsule <span class="svc">Verifier</span></a>
    <div class="nav-links">
      <a href="https://agentactioncapsule.org">Standard</a>
      <a href="https://witness.agentactioncapsule.org">Transparency Log</a>
      <a class="active" href="/">Verifier</a>
      <a href="https://agentactioncapsule.org/docs/">Docs</a>
      <a class="nav-ghost" href="https://github.com/action-state-group">Source ↗</a>
      <a href="https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/">Draft (IETF) ↗</a>
    </div>
  </div>
</nav>

<header class="hero">
  <div class="wrap">
    <div class="pill">Stateless · nothing stored · verifies nothing on faith</div>
    <h1>Verify a SCITT receipt or signed statement.</h1>
    <p>{summary} Your bytes are verified in memory and discarded — nothing is stored or logged.</p>

    <div class="tool">
      <div class="tool-head">
        <button class="tab active" data-panel="p-receipt">Verify a receipt</button>
        <button class="tab" data-panel="p-statement">Verify a signed statement</button>
      </div>
      <div class="tool-body">

        <div class="panel active" id="p-receipt">
          <div class="field">
            <label>COSE Receipt <span class="opt">base64</span></label>
            <textarea id="receipt_b64" placeholder="base64 of the COSE receipt the log returned…"></textarea>
            <div class="filerow"><button class="fbtn" data-target="receipt_b64">Upload .cose…</button><span class="fname" id="fn-receipt_b64"></span></div>
          </div>
          <div class="field">
            <label>Log public key <span class="opt">PEM</span></label>
            <textarea id="log_pubkey_pem" placeholder="-----BEGIN PUBLIC KEY-----&#10;…the transparency log’s public key…&#10;-----END PUBLIC KEY-----"></textarea>
            <div class="hint">From the log’s <code class="mono">/.well-known/did.json</code>. Required to verify a receipt.</div>
          </div>
          <div class="field">
            <label>Leaf entry <span class="opt">hex</span></label>
            <textarea id="leaf_entry_hex" style="min-height:48px" placeholder="hex of the leaf digest the receipt proves (SHA-256 of the statement bytes)"></textarea>
          </div>
        </div>

        <div class="panel" id="p-statement">
          <div class="field">
            <label>Signed Statement <span class="opt">base64</span></label>
            <textarea id="statement_b64" placeholder="base64 of the COSE_Sign1 signed statement…"></textarea>
            <div class="filerow"><button class="fbtn" data-target="statement_b64">Upload .cose…</button><span class="fname" id="fn-statement_b64"></span></div>
          </div>
          <div class="field">
            <label>Statement public key <span class="opt">PEM · optional</span></label>
            <textarea id="statement_pubkey_pem" placeholder="-----BEGIN PUBLIC KEY-----&#10;…issuer’s public key, to check the signature…&#10;-----END PUBLIC KEY-----"></textarea>
            <div class="hint">Without a key the statement’s fields are reported but the signature is not checked (verdict stays invalid until a key verifies it).</div>
          </div>
        </div>

        <div class="actions">
          <button class="verify-btn" id="verifyBtn">Verify <span class="mono">→</span></button>
          <button class="clear-btn" id="clearBtn">Clear</button>
        </div>

        <div class="verdict" id="verdict">
          <div class="vhead"><span class="badge" id="vbadge">—</span><span class="vtext" id="vtext"></span></div>
          <div class="vbody" id="vbody"></div>
        </div>

      </div>
    </div>
    <p style="font-size:12.5px;color:var(--muted-2);font-family:var(--mono)">POST /verify · stateless · max 1 MB · the endpoint retains nothing but an anonymous request count.</p>
  </div>
</header>

<section class="band" id="dropFile">
  <div class="wrap">
    <div class="sec-eyebrow">Check a file in your browser</div>
    <h2 class="sec-title">Drop a report page or an Evidence Bundle.</h2>
    <div id="rootBundleDrop" tabindex="0" style="border:2px dashed var(--line);border-radius:10px;padding:28px 20px;text-align:center;color:var(--muted);font-size:14px;cursor:pointer">
      Drop a report page (<code class="mono">.html</code>) or an Evidence Bundle (<code class="mono">.json</code>) here, or <label for="rootBundleFile" style="color:var(--accent);cursor:pointer;text-decoration:underline">choose it</label>.
      It is read and checked in this browser, in the bundle verifier; it is never uploaded.
    </div>
    <input type="file" id="rootBundleFile" accept=".json,.html,.htm,application/json,text/html" style="display:none">
    <p id="rootBundleErr" style="color:var(--fail);font-family:var(--mono);font-size:12px;margin:8px 0;min-height:18px"></p>
  </div>
</section>

<section class="band" id="how">
  <div class="wrap">
    <div class="sec-eyebrow">The boundary</div>
    <h2 class="sec-title">This is a verifier — NOT a Transparency Service.</h2>
    <table class="boundary">
      <thead><tr><th></th><th>This service · verifier</th><th>A Transparency Service · separate concern</th></tr></thead>
      <tbody>
{rows}
      </tbody>
    </table>
    <p style="font-size:14px;color:var(--muted);margin-top:14px">A verifier that starts storing submissions, issuing receipts, or anchoring has silently become a Transparency Service with all of its obligations. This one has no write path, no persistence, and no key custody — by construction. To run a real log, see <a href="https://witness.agentactioncapsule.org" style="color:var(--accent)">the transparency service ↗</a>.</p>
  </div>
</section>

<section class="band">
  <div class="wrap">
    <div class="twocol">
      <div class="lst does">
        <h5>What it does</h5>
        <ul>
{does}
        </ul>
      </div>
      <div class="lst dont">
        <h5>What it does not do</h5>
        <ul>
{does_not}
        </ul>
      </div>
    </div>
    <div class="note"><strong>You don't need this service.</strong> The verifier is open source — <code>pip install scitt-cose</code> — and runs anywhere. This endpoint runs the identical library; the result is the same. For maximal privacy, verify locally: <a href="{repo}" style="color:var(--accent)">source ↗</a>.</div>
  </div>
</section>

<section class="band">
  <div class="wrap">
    <div class="sec-eyebrow">Privacy posture</div>
    <h2 class="sec-title">What this endpoint retains — and does not retain.</h2>
    <ul class="privacy-lst">
{privacy}
    </ul>
  </div>
</section>

<section class="band">
  <div class="wrap">
    <div class="sec-eyebrow">Standards status</div>
    <div class="note">{draft}</div>
  </div>
</section>

<footer>
  <div class="wrap">
    <div class="foot-in">
      <div class="foot-brand">
        <a class="brand" href="https://agentactioncapsule.org"><span class="glyph"></span> Agent Action Capsule <span class="svc">Verifier</span></a>
        <p>An open profile on IETF SCITT for verifiable records of agent actions. Neutral substrate for the agent ecosystem, stewarded by Action State Group.</p>
      </div>
      <div class="foot-cols">
        <div class="foot-col">
          <h5>Standard</h5>
          <a href="https://agentactioncapsule.org">Overview</a>
          <a href="https://agentactioncapsule.org/docs/">Docs</a>
          <a href="https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/">Internet-Draft ↗</a>
        </div>
        <div class="foot-col">
          <h5>Services</h5>
          <a href="https://witness.agentactioncapsule.org">Transparency Log</a>
          <a href="/">Verifier</a>
        </div>
        <div class="foot-col">
          <h5>Source</h5>
          <a href="https://github.com/action-state-group">GitHub ↗</a>
          <a href="https://github.com/ietf-wg-scitt/examples">Test vectors ↗</a>
          <a href="{repo}/blob/main/docs/verification-trust-model.md">Trust model ↗</a>
        </div>
      </div>
    </div>
    <div class="foot-note">Stateless SCITT/COSE verifier · {license_} · operated by {operated_by} · {foundation}</div>
  </div>
</footer>

<script src="/static/verify.js"></script>
</body>
</html>
"""


#: Token replaced client-side (``BUNDLE_JS``'s download button) or by a
#: producer-side embed (capsule-ledger's ``--with-viewer``, shipped in its #28;
#: flag — see the PR description) with the real base64url bundle fragment.
#: Chosen with an ``@`` so it can never collide with real base64url content.
_BUNDLE_FRAGMENT_PLACEHOLDER = "@@BUNDLE_FRAGMENT@@"


def _bundle_page_body(*, embed_placeholder: bool) -> str:
    """The DOM shared by both delivery modes of the bundle-open page —
    ``render_bundle_page``'s hosted mode (``GET /bundle``, script src tags,
    loads from the URL fragment) and its offline mode (``GET
    /bundle/offline-shell``, JS inlined, loads from an embedded fragment).
    Carries no bundle data either way — ``BUNDLE_JS`` fills everything in
    client-side from whichever source it finds (embedded global, else
    ``location.hash``); this function never receives or touches bundle bytes.
    """
    embed_script = (
        f'<script>window.__BUNDLE_FRAGMENT_B64U__={json.dumps(_BUNDLE_FRAGMENT_PLACEHOLDER)};</script>\n'
        if embed_placeholder
        else ""
    )
    return f"""{embed_script}<nav>
  <div class="nav-in">
    <a class="brand" href="https://agentactioncapsule.org">
      <span class="glyph"></span> Agent Action Capsule <span class="svc">Verifier</span>
    </a>
    <div class="nav-links">
      <a href="https://agentactioncapsule.org">Standard</a>
      <a href="https://witness.agentactioncapsule.org">Transparency Log</a>
      <a href="/">Verifier</a>
      <a href="/bundle" class="active">Bundle</a>
      <a href="https://agentactioncapsule.org/docs/">Docs</a>
    </div>
  </div>
</nav>

<div class="wrap" style="padding:32px 0 16px">
  <div class="pill">ledger bundle · range membership certificate</div>
  <h1 style="margin-top:12px">Ledger bundle verifier</h1>
  <p class="mono" id="bundleSummary" style="font-size:13px;color:var(--muted);margin-top:6px">No bundle loaded yet.</p>
  {_fixed_note()}
</div>

<div class="wrap">
  <div class="share-row">
    <span class="mono" id="permalinkText">(open a bundle to see its permalink)</span>
    <span class="btnrow">
      <button class="verify-btn" id="copyLinkBtn" disabled style="opacity:.5;padding:9px 16px;font-size:13px">Copy permalink</button>
      <button class="verify-btn" id="downloadBtn" disabled style="opacity:.5;padding:9px 16px;font-size:13px">Download self-contained copy</button>
    </span>
  </div>
</div>

<div class="wrap" id="emptyState" style="display:none">
  <div class="bundle-empty">No bundle data in this URL. Open the full shared link (the part after
    <code class="mono">#</code>) that <code class="mono">capsule bundle</code> printed, or paste bundle
    JSON below — this viewer never fetches bundle data from a server.</div>
</div>

<div class="wrap" id="completenessMount"></div>

<section id="witnessSection" class="band" style="padding-top:16px">
  <div class="wrap">
    <div class="sec-eyebrow">Signed checkpoint · Witness</div>
    <h2 class="sec-title">Who signed the checkpoint, and which witness holds it</h2>
    <p style="font-size:14px;color:var(--muted);margin-bottom:16px">
      This page checks the checkpoint's signature and the bundle's witness receipts itself, in your
      browser. A receipt is checked only under a key from a witness list you choose, never a key the
      bundle supplies. With no list chosen, a receipt is reported as present, not checked. The page
      states which level it checked and which it only found present.
    </p>
    <div class="witness-lists">
      <label><input type="radio" name="witnessList" id="witnessListNone" value="none" checked> No witness list</label>
      <label><input type="radio" name="witnessList" id="witnessListPublished" value="published"> The published list shipped with this page
        <span class="mono" id="publishedListSource"></span></label>
      <label><input type="radio" name="witnessList" id="witnessListOwn" value="file"> My own list (JSON):
        <input type="file" id="witnessListFile" accept=".json,application/json"></label>
    </div>
    <p class="mono" id="witnessListErr" style="font-size:12px;color:var(--fail)"></p>
    <div id="witnessMount"></div>
  </div>
</section>

<section id="ritualSection" class="band" style="padding-top:16px">
  <div class="wrap">
    <div class="sec-eyebrow">Verification ritual</div>
    <h2 class="sec-title">Integrity · Sequence · Range membership · Cross-check</h2>
    <p style="font-size:14px;color:var(--muted);margin-bottom:16px">
      Failure is precise: the stage that failed is named, and everything that still verifies keeps its
      verdict. A missing range membership certificate is reported honestly as unavailable, never as a
      pass -- and a present one proves only that the claimed records are intact, not that no other
      records exist.
    </p>
    <div id="ritualMount"></div>
    <div style="margin-top:16px" id="recordsTableContent"></div>
  </div>
</section>

<section id="privlogSection" class="band" style="display:none">
  <div class="wrap">
    <div class="sec-eyebrow">Privilege Log</div>
    <h2 class="sec-title">Disclosed vs. withheld artifacts — all records</h2>
    <p style="font-size:14px;color:var(--muted);margin-bottom:16px">
      WITHHELD = digest committed in the record; payload not provided here.<br>
      REVEALED = payload provided; hash recomputed and checked against the committed digest.
    </p>
    <div id="privlogContent"></div>
  </div>
</section>

<section class="band">
  <div class="wrap">
    <div class="sec-eyebrow">Bundle data</div>
    <h2 class="sec-title">Drop a file, or paste bundle JSON</h2>
    <p style="font-size:14px;color:var(--muted);margin-bottom:16px">
      A dropped file or pasted JSON is read and checked in this browser — never sent to this server.
    </p>
    <div class="tool">
      <div class="tool-body">
        <div class="field">
          <label>File <span class="opt">a report page (.html) with an embedded Evidence Bundle, or a bundle (.json)</span></label>
          <div id="bundleDrop" tabindex="0" style="border:2px dashed var(--line);border-radius:10px;padding:20px;text-align:center;color:var(--muted);font-size:14px;cursor:pointer">
            Drop the file here, or <label for="bundleFile" style="color:var(--accent);cursor:pointer;text-decoration:underline">choose it</label>. It is never uploaded.
          </div>
          <input type="file" id="bundleFile" accept=".json,.html,.htm,application/json,text/html" style="display:none">
        </div>
        <div class="field">
          <label>Bundle JSON <span class="opt">output of <code>capsule bundle</code></span></label>
          <textarea id="bundleJson" style="min-height:120px"
            placeholder='{{"bundle_version":"1","records":[...],"range":[1,4],"checkpoint":{{"tree_size":4}}}}'></textarea>
        </div>
        <p id="parseErr" style="color:var(--fail);font-family:var(--mono);font-size:12px;margin:8px 0;min-height:18px"></p>
        <div class="actions">
          <button class="verify-btn" id="loadBtn">Load bundle &#x2192;</button>
        </div>
      </div>
    </div>
  </div>
</section>

<footer>
  <div class="wrap">
    <div class="foot-in">
      <div class="foot-brand">
        <a class="brand" href="https://agentactioncapsule.org">
          <span class="glyph"></span> Agent Action Capsule <span class="svc">Verifier</span>
        </a>
        <p>Stateless public verification surface for capsule-ledger bundles.
        Free and neutral for any capsule-ledger installation — self-hosted or hosted, no account, no gating.</p>
      </div>
      <div class="foot-cols">
        <div class="foot-col">
          <h5>Standard</h5>
          <a href="https://agentactioncapsule.org">Overview</a>
          <a href="https://agentactioncapsule.org/docs/">Docs</a>
        </div>
        <div class="foot-col">
          <h5>Services</h5>
          <a href="https://witness.agentactioncapsule.org">Transparency Log</a>
          <a href="/">Verifier</a>
        </div>
        <div class="foot-col">
          <h5>Privacy</h5>
          <a href="{_esc(REPO_URL)}/blob/main/docs/verification-trust-model.md">Trust model &#x2197;</a>
          <a href="{_esc(REPO_URL)}">Source &#x2197;</a>
        </div>
      </div>
    </div>
    <div class="foot-note">Stateless &#xb7; retains nothing &#xb7; Apache-2.0 &#xb7; Action State Group</div>
  </div>
</footer>"""


def render_bundle_page(*, offline: bool = False) -> str:
    """Return the HTML for the bundle-open page — the recipient-side viewer
    for a ``capsule bundle`` export (capsule-ledger's
    ``capsule_ledger/cli/bundle_cmd.py``).

    Two delivery modes, one codebase (this function, ``MMR_JS``, ``BUNDLE_JS``):

    * ``offline=False`` — served at ``GET /bundle`` (the exact path
      capsule-ledger's ``bundle_cmd.DEFAULT_VERIFY_BASE_URL`` points its
      permalinks at). Scripts are ``<script src=...>`` tags so the page can
      carry the same CSP (``script-src 'self'``, no ``unsafe-inline``) as
      every other page this module serves. Loads bundle data from
      ``location.hash`` only — the server never sees it (see
      ``docs/hosted-verifier-design.md``'s stateless/payload-opaque design
      constraints; this route reads no request body at all).
    * ``offline=True`` — served at ``GET /bundle/offline-shell``: the exact
      same DOM and JS, but inlined (no external requests at all, mirroring
      capsule-ledger's own ``report/render.py`` zero-network HTML-shell
      pattern) with a placeholder token in place of the fragment.
      ``BUNDLE_JS``'s download button fetches this once, replaces the
      placeholder with the currently-loaded bundle's fragment, and offers
      it as a single self-contained downloadable file — no build step,
      trivially embeddable by a future producer-side ``--with-viewer`` flag.
    """
    names = ("aac-crypto.js", "mmr.js", "witness-check.js", "witness-list.js", "bundle.js")
    bodies = (AAC_CRYPTO_JS, MMR_JS, WITNESS_CHECK_JS, WITNESS_LIST_JS, BUNDLE_JS)
    scripts = "\n".join(
        f"<script>{body}</script>" if offline else f'<script src="/static/{name}"></script>'
        for name, body in zip(names, bodies)
    )
    body = _bundle_page_body(embed_placeholder=offline)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Ledger bundle verifier — capsule-ledger</title>
<style>
{_PAGE_CSS}
{_CAPSULE_CSS}
{_BUNDLE_CSS}
</style>
</head>
<body>
{body}
{scripts}
</body>
</html>
"""


_B64_FIELDS = ("statement_b64", "receipt_b64")
_B64_SHAPE = re.compile(r"(?:[A-Za-z0-9+/]*|[A-Za-z0-9_-]*)(={0,2})")


def _b64(value: str) -> bytes:
    """Decode standard or URL-safe base64, with or without padding; ASCII
    whitespace (wrapped lines) is ignored. Raises ``ValueError`` on anything
    else, a mix of the two alphabets included: no character is ever dropped."""
    s = re.sub(r"[ \t\r\n\f\v]+", "", value)
    if not s:
        raise ValueError("empty")
    shape = _B64_SHAPE.fullmatch(s)
    if not shape:
        raise ValueError("not base64 (one alphabet, standard or URL-safe, then optional padding)")
    if shape.group(1) and len(s) % 4:
        raise ValueError("wrong base64 padding")
    s = s.rstrip("=")
    return base64.b64decode(
        s.translate(str.maketrans("-_", "+/")) + "=" * (-len(s) % 4), validate=True
    )


def _tree_head_from_request(request: dict[str, Any]):
    """The optional trusted tree head of a request: ``(head, error)``."""
    root, size = request.get("tree_head_root_hex"), request.get("tree_head_size")
    if root is None and size is None:
        return None, None
    if (
        isinstance(root, str)
        and len(root) == 64
        and all(c in "0123456789abcdefABCDEF" for c in root)
        and type(size) is int
        and size > 0
    ):
        return TreeHead(root.lower(), size), None
    return None, (
        "tree_head_root_hex (64 hex characters) and tree_head_size "
        "(positive integer) must be given together"
    )


class _NotChecked(Exception):
    """An ML-DSA signature this server's backend cannot verify (never a pass)."""


def verify_payload(request: dict[str, Any]) -> dict[str, Any]:
    """Verify a statement and/or receipt described by ``request`` (pure, stateless).

    ``request`` keys (all optional except that at least one of ``statement_b64`` /
    ``receipt_b64`` must be present):

    * ``statement_b64``        — base64 of the COSE_Sign1 Signed Statement
    * ``statement_pubkey_pem`` — PEM public key to check the statement signature
    * ``receipt_b64``          — base64 of the COSE Receipt
    * ``log_pubkey_pem``       — PEM public key of the transparency log
    * ``leaf_entry_hex``       — hex of the leaf the receipt proves
    * ``tree_head_root_hex`` / ``tree_head_size`` — optional, given together: a
      trusted ``(root, tree_size)`` the caller already authenticated for the
      log's RFC 9162 tree. The receipt's proof must then have exactly that
      size and rebuild exactly that root, else the receipt fails.

    Returns a JSON-able verdict dict. Never raises for input problems — they land
    in ``reasons`` with ``valid: false``.
    """
    reasons: list[str] = []
    statement_report: dict | None = None
    receipt_report: dict | None = None

    # Both base64 fields are decoded here, before anything else is required, so
    # a bad one is a malformed request (400), never a failed verification.
    decoded: dict[str, bytes] = {}
    for field in _B64_FIELDS:
        value = request.get(field)
        if value is None or value == "":
            continue
        try:
            if not isinstance(value, str):
                raise ValueError("not a string")
            decoded[field] = _b64(value)
        except ValueError as exc:
            return {
                "valid": False,
                "bad_request": True,
                "reasons": [f"{field}: {exc}"],
                "capabilities": CAPABILITIES,
            }

    has_statement = "statement_b64" in decoded
    has_receipt = "receipt_b64" in decoded
    if not has_statement and not has_receipt:
        # bad_request marks a malformed *transport* (HTTP wrappers answer 400);
        # 200 + valid:false is reserved for well-formed-but-failed verification.
        return {
            "valid": False,
            "bad_request": True,
            "reasons": ["supply at least one of statement_b64 or receipt_b64"],
            "capabilities": CAPABILITIES,
        }

    if has_statement:
        try:
            stmt = decoded["statement_b64"]
            pub = request.get("statement_pubkey_pem")
            pub_bytes = pub.encode() if isinstance(pub, str) else pub
            # An ML-DSA statement this server's backend cannot verify is
            # "not checked", not a bad signature; overall `valid` stays false.
            not_checked = ml_dsa_not_checked(stmt)
            if not_checked:
                raise _NotChecked(not_checked)
            parsed = parse_signed_statement(stmt, public_key_pem=pub_bytes)
            # Strip the payload bytes from the response — payload-opaque, and we
            # do not echo the submitter's data back.
            payload = parsed.get("payload")
            statement_report = {
                "issuer": parsed.get("issuer"),
                "subject": parsed.get("subject"),
                "content_type": parsed.get("content_type"),
                "alg": parsed.get("alg"),
                "signature_verified": parsed.get("signature_verified"),
                "payload_len": len(payload) if payload is not None else None,
            }
            if parsed.get("signature_verified") is False:
                reasons.append("statement signature did not verify")
            elif parsed.get("signature_verified") is None:
                reasons.append("statement signature not checked (no statement_pubkey_pem)")
        except _NotChecked as exc:
            statement_report = {"signature_verified": None}
            reasons.append(f"statement: {exc}")
        except CoseError as exc:
            statement_report = {"signature_verified": False}
            reasons.append(f"statement: {exc}")
        except Exception as exc:  # noqa: BLE001
            statement_report = {"signature_verified": False}
            reasons.append(f"statement: malformed input ({type(exc).__name__})")

    if has_receipt:
        log_pub = request.get("log_pubkey_pem")
        leaf = request.get("leaf_entry_hex")
        head, head_error = _tree_head_from_request(request)
        if not log_pub or not leaf:
            # Nothing was run: say which input to add, not that the receipt failed.
            missing = " and ".join(
                what for what, value in (("no log key", log_pub), ("no leaf", leaf)) if not value
            )
            receipt_report = {"ok": False, "not_checked": f"not checked: {missing} submitted"}
            reasons.append(f"receipt: {receipt_report['not_checked']}")
        elif head_error:
            receipt_report = {"ok": False}
            reasons.append(head_error)
        else:
            try:
                receipt = decoded["receipt_b64"]
                log_bytes = log_pub.encode() if isinstance(log_pub, str) else log_pub
                not_checked = ml_dsa_not_checked(receipt, payload="detached")
                if not_checked:
                    receipt_report = {"ok": False, "not_checked": not_checked}
                    reasons.append(f"receipt: {not_checked}")
                    raise _NotChecked(not_checked)
                res = verify_receipt(
                    receipt,
                    leaf_entry_hex=leaf,
                    log_public_key_pem=log_bytes,
                    trusted_tree_head=head,
                )
                receipt_report = {
                    "ok": res.ok,
                    "root": res.root,
                    "tree_size": res.tree_size,
                    "leaf_index": res.leaf_index,
                    "position_authenticated": res.position_authenticated,
                    "failed_at": res.failed_at,
                    "errors": list(res.errors),
                }
                if res.failed_at == "hash":
                    # The platform could not hash: not a finding about the
                    # receipt, so it reads "not checked", as for ML-DSA.
                    receipt_report["not_checked"] = res.errors[-1]
                if not res.ok:
                    reasons.extend(res.errors)
            except _NotChecked:
                pass  # reported above; `ok` stays false, so `valid` is false
            except Exception as exc:  # noqa: BLE001
                receipt_report = {"ok": False}
                reasons.append(f"receipt: malformed input ({type(exc).__name__})")

    # Fail closed: `valid` is true only when EVERY component the request carried
    # was affirmatively verified, and at least one real check ran. A statement
    # with no key (signature_verified is None) was NOT checked, so it does not
    # count as success — it makes the request invalid, with a reason. This is the
    # M1 fix: the old default-true logic returned valid for an unverified
    # statement that merely happened not to be an explicit False.
    components: list[bool] = []
    if statement_report is not None:
        components.append(statement_report.get("signature_verified") is True)
    if receipt_report is not None:
        components.append(receipt_report.get("ok") is True)
    valid = bool(components) and all(components)

    return {
        "valid": valid,
        "statement": statement_report,
        "receipt": receipt_report,
        "reasons": reasons,
        "draft_tracking": DRAFT_TRACKING_NOTICE,
    }


def verify_request_bytes(body: bytes) -> dict[str, Any]:
    """Parse a JSON request body and verify it. Stateless; nothing is retained."""
    try:
        request = json.loads(body.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {
            "valid": False,
            "bad_request": True,
            "reasons": [f"request body is not valid JSON ({exc})"],
        }
    if not isinstance(request, dict):
        return {
            "valid": False,
            "bad_request": True,
            "reasons": ["request body must be a JSON object"],
        }
    return verify_payload(request)


# --- Optional stdlib HTTP wrapper (for local/demo; deployment is by design) ---


class _RateGate:
    """Anonymous fixed-window rate backstop for ``POST /verify``.

    The *edge* (gateway / load balancer) is the abuse front line per the design
    doc; this is the in-process backstop so a bare deployment is never wide
    open. Deliberately anonymous: one global counter + window start, no per-IP
    state, no submission data — the only state the design permits.
    """

    def __init__(self, per_minute: int | None = None) -> None:
        import os

        if per_minute is None:
            per_minute = int(os.environ.get("SCITT_VERIFY_RPM", "600"))
        self.per_minute = per_minute
        self._window_start = 0.0
        self._count = 0

    def allow(self) -> bool:
        if self.per_minute <= 0:  # 0 disables the backstop (edge-only setups)
            return True
        import time

        now = time.monotonic()
        if now - self._window_start >= 60.0:
            self._window_start = now
            self._count = 0
        self._count += 1
        return self._count <= self.per_minute


_RATE_LIMITED = {"valid": False, "reasons": ["rate limited; try again shortly"]}


def make_handler(verify_rpm: int | None = None):
    """Build a stdlib ``BaseHTTPRequestHandler`` serving the verifier.

    GET ``/``        -> capabilities (what it does / does not do).
    GET ``/health`` (alias ``/healthz``) -> liveness probe (200, no body
    inspection, no count). ``/health`` is the canonical probe path: Google's
    frontend intercepts ``/healthz`` on run.app domains and 404s it before
    the container ever sees the request.
    POST ``/verify`` -> verify a JSON request body, return the verdict.

    The handler keeps no state across requests and logs only the verdict boolean
    and an anonymous counter (overridable). It never logs request bodies.
    """
    from http.server import BaseHTTPRequestHandler

    gate = _RateGate(verify_rpm)

    class VerifyHandler(BaseHTTPRequestHandler):
        server_version = "scitt-cose-verifier/stateless"
        request_count = 0  # anonymous count only; class-level, no per-request data

        def _send_json(self, code: int, obj: dict) -> None:
            body = json.dumps(obj, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in SECURITY_HEADERS:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, code: int, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in SECURITY_HEADERS:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_js(self, code: int, content: str) -> None:
            body = content.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in SECURITY_HEADERS:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            if self.path.rstrip("/") in ("/health", "/healthz"):
                self._send_json(200, {"ok": True})
            elif self.path == "/static/verify.js":
                self._send_js(200, VERIFY_JS)
            elif self.path == "/static/aac-crypto.js":
                self._send_js(200, AAC_CRYPTO_JS)
            elif self.path == "/static/capsule.js":
                self._send_js(200, CAPSULE_JS)
            elif self.path == "/static/mmr.js":
                self._send_js(200, MMR_JS)
            elif self.path == "/static/bundle.js":
                self._send_js(200, BUNDLE_JS)
            elif self.path == "/static/witness-check.js":
                self._send_js(200, WITNESS_CHECK_JS)
            elif self.path == "/static/witness-list.js":
                self._send_js(200, WITNESS_LIST_JS)
            elif self.path.rstrip("/") == "/bundle":
                self._send_html(200, render_bundle_page())
            elif self.path == "/bundle/offline-shell":
                self._send_html(200, render_bundle_page(offline=True))
            elif self.path.rstrip("/") in ("", "/verify"):
                # Browsers get the landing page (boundary table on the page
                # itself); API clients get the same data as JSON.
                if "text/html" in (self.headers.get("Accept") or ""):
                    self._send_html(200, render_landing_page())
                else:
                    self._send_json(
                        200, {"service": "stateless SCITT/COSE verifier", **CAPABILITIES}
                    )
            elif self.path == "/instrumentation-policy":
                self._send_json(200, INSTRUMENTATION_POLICY)
            elif (cid := _capsule_id_from_path(self.path, "v/")) is not None:
                referer = self.headers.get("Referer") or ""
                _instrument_capsule_view(referer)
                self._send_html(200, render_capsule_page(cid))
            elif (cid := _capsule_id_from_path(self.path, "anchor-status/")) is not None:
                self._send_json(200, _anchor_proxy_json(cid))
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            if self.path.rstrip("/") != "/verify":
                self._send_json(404, {"error": "POST /verify"})
                return
            if not gate.allow():
                self._send_json(429, dict(_RATE_LIMITED))
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 1_000_000:  # cap request size; abuse-surface control
                self._send_json(413, {"valid": False, "reasons": ["request too large"]})
                return
            body = self.rfile.read(length)
            verdict = verify_request_bytes(body)
            type(self).request_count += 1
            self._send_json(400 if verdict.get("bad_request") else 200, verdict)

        def log_message(self, fmt, *args):  # noqa: A003
            # Anonymous: method + status only, NEVER the body/path query/keys.
            pass

    return VerifyHandler


def make_asgi_app(verify_rpm: int | None = None):
    """Build a minimal, framework-free **ASGI** app exposing the verifier.

    ASGI is just an async-callable protocol — no web framework is imported, so the
    package stays stdlib-only. This is the "ride-along" entry point: any ASGI host
    (FastAPI/Starlette/uvicorn) can mount it, e.g.::

        app.mount("/scitt-verify", make_asgi_app())

    so a stateless SCITT/COSE verifier can share an existing service's deployment
    without that service's code leaking into this neutral package. Routes mirror
    the stdlib handler: ``GET /`` -> capabilities, ``GET /health`` (alias
    ``/healthz``; see ``make_handler`` on why) -> liveness, ``POST /verify``
    -> verdict.
    """
    gate = _RateGate(verify_rpm)

    async def app(scope, receive, send):  # noqa: ANN001
        if scope["type"] == "lifespan":
            # Drain lifespan events so hosts that send them don't hang.
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return

        sec_headers = [
            (name.lower().encode(), value.encode()) for name, value in SECURITY_HEADERS
        ]

        async def send_json(status: int, obj: dict) -> None:
            body = json.dumps(obj, default=str).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"cache-control", b"no-store"),
                    *sec_headers,
                ],
            })
            await send({"type": "http.response.body", "body": body})

        async def send_html(status: int, html: str) -> None:
            await send({
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"text/html; charset=utf-8"),
                    (b"cache-control", b"no-store"),
                    *sec_headers,
                ],
            })
            await send({"type": "http.response.body", "body": html.encode("utf-8")})

        async def send_js(status: int, content: str) -> None:
            await send({
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/javascript; charset=utf-8"),
                    (b"cache-control", b"no-store"),
                    *sec_headers,
                ],
            })
            await send({"type": "http.response.body", "body": content.encode("utf-8")})

        def _accepts_html() -> bool:
            for name, value in scope.get("headers", []):
                if name == b"accept" and b"text/html" in value:
                    return True
            return False

        method = scope.get("method", "GET")
        # When mounted, ASGI hosts (Starlette/FastAPI) leave the mount prefix in
        # scope["path"] and set scope["root_path"] to it; strip it so routing is
        # identical whether mounted or served standalone.
        path = scope.get("path", "/")
        root = scope.get("root_path", "")
        if root and path.startswith(root):
            path = path[len(root):]
        path = path.rstrip("/") or "/"

        if method == "GET" and path in ("/health", "/healthz"):
            await send_json(200, {"ok": True})
            return
        if method == "GET" and path == "/static/verify.js":
            await send_js(200, VERIFY_JS)
            return
        if method == "GET" and path == "/static/aac-crypto.js":
            await send_js(200, AAC_CRYPTO_JS)
            return
        if method == "GET" and path == "/static/capsule.js":
            await send_js(200, CAPSULE_JS)
            return
        if method == "GET" and path == "/static/mmr.js":
            await send_js(200, MMR_JS)
            return
        if method == "GET" and path == "/static/bundle.js":
            await send_js(200, BUNDLE_JS)
            return
        if method == "GET" and path == "/static/witness-check.js":
            await send_js(200, WITNESS_CHECK_JS)
            return
        if method == "GET" and path == "/static/witness-list.js":
            await send_js(200, WITNESS_LIST_JS)
            return
        if method == "GET" and path == "/bundle":
            await send_html(200, render_bundle_page())
            return
        if method == "GET" and path == "/bundle/offline-shell":
            await send_html(200, render_bundle_page(offline=True))
            return
        if method == "GET" and path in ("/", "/verify"):
            # Browsers get the landing page (boundary table on the page itself);
            # API clients get the same data as JSON.
            if _accepts_html():
                await send_html(200, render_landing_page())
            else:
                await send_json(200, {"service": "stateless SCITT/COSE verifier", **CAPABILITIES})
            return
        if method == "GET" and path == "/instrumentation-policy":
            await send_json(200, INSTRUMENTATION_POLICY)
            return
        if method == "GET":
            cid = _capsule_id_from_path(path, "v/")
            if cid is not None:
                referer = ""
                for hname, hval in scope.get("headers", []):
                    if hname == b"referer":
                        referer = hval.decode("utf-8", errors="replace")
                _instrument_capsule_view(referer)
                await send_html(200, render_capsule_page(cid))
                return
            cid = _capsule_id_from_path(path, "anchor-status/")
            if cid is not None:
                await send_json(200, _anchor_proxy_json(cid))
                return
        if method != "POST" or path != "/verify":
            await send_json(404, {"error": "POST /verify"})
            return
        if not gate.allow():
            await send_json(429, dict(_RATE_LIMITED))
            return

        # Read (and cap) the request body; nothing is retained beyond this scope.
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if len(body) > 1_000_000:
                await send_json(413, {"valid": False, "reasons": ["request too large"]})
                return
            if not message.get("more_body", False):
                break

        verdict = verify_request_bytes(body)
        await send_json(400 if verdict.get("bad_request") else 200, verdict)

    return app


def serve(host: str = "127.0.0.1", port: int = 8080):  # pragma: no cover - demo only
    """Run the stateless verifier locally. NOT a deployment entry point.

    Deployment is intentionally out of scope for this pass — see
    ``docs/hosted-verifier-design.md`` for the proposed shape.
    """
    from http.server import HTTPServer

    httpd = HTTPServer((host, port), make_handler())
    print(f"stateless SCITT/COSE verifier on http://{host}:{port}  (read-only, retains nothing)")
    httpd.serve_forever()


__all__ = [
    "ATTRIBUTION",
    "SECURITY_HEADERS",
    "BOUNDARY_TABLE",
    "CAPABILITIES",
    "PRIVACY",
    "REPO_URL",
    "SUMMARY",
    "VERIFY_JS",
    "CAPSULE_JS",
    "MMR_JS",
    "BUNDLE_JS",
    "WITNESS_CHECK_JS",
    "WITNESS_LIST_JS",
    "INSTRUMENTATION_POLICY",
    "render_landing_page",
    "render_capsule_page",
    "render_bundle_page",
    "_capsule_has_hitl",
    "_capsule_has_sd",
    "_unwrap_envelope",
    "_render_reg_panel",
    "verify_payload",
    "verify_request_bytes",
    "make_handler",
    "make_asgi_app",
    "serve",
    # instrumentation
    "_CAPSULE_VIEW_COUNTER",
    "_REFERRER_COUNTER",
]
