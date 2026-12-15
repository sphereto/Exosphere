#!/usr/bin/env python3
"""Rebuilds crates/exosphere-web/ui/{index.html,app.css} from the design export.
Usage: python3 tools/ui-build.py <folder with the .dc.html files>"""
import pathlib, re, sys
src = pathlib.Path(sys.argv[1])
out = pathlib.Path(__file__).parent.parent / "crates/exosphere-web/ui"
read = lambda n: (src / f"{n}.dc.html").read_text()
body = lambda n: read(n).split("</helmet>")[1].split("</x-dc>")[0]
names = ["Servers", "Login", "TwoFactor", "Main", "Files", "Editor"]  # each page has its own rules
css = "\n".join(dict.fromkeys(line for n in names for line in read(n).split("<style>")[1].split("</style>")[0].strip().splitlines()))
(out / "app.css").write_text(css + "\na.btn{display:inline-flex;align-items:center;text-decoration:none}td .btn{margin-left:8px}\n[hidden]{display:none!important}\n")
servers = re.sub(r"<article.*</article>", "", body("Servers"), flags=re.S)  # no sample data
pages = {"login": body("Login").replace(' value="alex.m"', ""), "code": body("TwoFactor"), "servers": servers}
def clean(name, *cuts):
    s = body(name)
    for pattern, keep in cuts + ((r'<div[^>]*><span class="lbl"[^>]*>SFTP.*?</div>', ""), (r"alex\.m|survival-smp|Survival SMP|play\.survivalsmp[^<]*", "")):
        s = re.sub(pattern, keep, s, flags=re.S)
    assert not re.search("gamepanel|ketchup|server\\.properties|paper-global", s), name
    return s
pages["console"] = clean("Main", (r'<section class="col".*?</section>', ""), (r'(<pre class="log mono"[^>]*>).*?</pre>', r"\1</pre>"), (r'class="grid"', 'class="grid" style="grid-template-columns:1fr"'))
pages["files"] = clean("Files", (r"<tbody>.*</tbody>", "<tbody></tbody>"))
pages["editor"] = clean("Editor", (r"<strong[^>]*>server\.properties</strong>", ""), (r'<section class="card pane"[^>]*>.*?</section>\s*(?=<section)', ""), (r"(<pre[^>]*>).*?</pre>", r"\1</pre>"), (r"(<textarea[^>]*>).*?</textarea>", r"\1</textarea>"), (r'class="grid"', 'class="grid" style="grid-template-columns:1fr"'))
(out / "index.html").write_text(
    '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>Exosphere</title>'
    '<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/app.css"></head><body><div id="root"></div>'
    + "".join(f'<template id="{k}">{v}</template>' for k, v in pages.items())
    + '<script src="/app.js"></script><script src="/server.js"></script></body></html>\n')
