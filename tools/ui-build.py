#!/usr/bin/env python3
"""Rebuilds crates/exosphere-web/ui/{index.html,app.css} from the design export.
Usage: python3 tools/ui-build.py <folder with the .dc.html files>"""
import pathlib, re, sys
src = pathlib.Path(sys.argv[1])
out = pathlib.Path(__file__).parent.parent / "crates/exosphere-web/ui"
read = lambda n: (src / f"{n}.dc.html").read_text()
body = lambda n: read(n).split("</helmet>")[1].split("</x-dc>")[0]
css = read("Servers").split("<style>")[1].split("</style>")[0]
(out / "app.css").write_text(css.strip() + "\n[hidden]{display:none!important}\n")
servers = re.sub(r"<article.*</article>", "", body("Servers"), flags=re.S)  # no sample data
pages = {"login": body("Login").replace(' value="alex.m"', ""), "code": body("TwoFactor"), "servers": servers}
(out / "index.html").write_text(
    '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>Exosphere</title>'
    '<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/app.css"></head><body><div id="root"></div>'
    + "".join(f'<template id="{k}">{v}</template>' for k, v in pages.items())
    + '<script src="/app.js"></script></body></html>\n')
