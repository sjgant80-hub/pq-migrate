// Neutral filler lines per language. Deliberately free of crypto vocabulary,
// so the only crypto-looking lines in a file are the planted ones and the decoys.
const FILL = {
  js: ['// request handling', 'const log = require("./log");', 'function noop() {}', 'module.exports = { run };', ''],
  py: ['# request handling', 'import logging', 'log = logging.getLogger(__name__)', 'def run():', '    pass'],
  go: ['// Package main wires the service.', 'import "log"', 'func main() {', '\tlog.Println("start")', '}'],
  java: ['// service wiring', 'import java.util.List;', '    private final Map<String, Object> cfg;', '    // TODO tidy up', ''],
  rs: ['// service wiring', 'use std::collections::HashMap;', 'fn helper(x: u32) -> u32 { x + 1 }', ''],
  cs: ['// service wiring', 'using System;', '    private readonly int _retries = 3;', ''],
  c: ['/* service wiring */', '#include <stdio.h>', 'static int retries = 3;', ''],
  rb: ['# service wiring', 'require "json"', 'def helper(x) x + 1 end', ''],
  php: ['// service wiring', 'namespace App;', '    private $retries = 3;', ''],
  sh: ['# service wiring', 'set -eu', 'echo "step ok"', ''],
  yaml: ['# managed by platform team', '  replicas: 2', '  labels:', '    team: platform', ''],
  conf: ['# managed by platform team', 'worker_processes auto;', 'access_log off;', ''],
  hcl: ['# managed by platform team', 'variable "region" { default = "eu-west-2" }', '', ''],
  ini: ['# managed by platform team', '[general]', 'log_level = info', ''],
  md: ['Notes for maintainers.', 'See the runbook for details.', ''],
  dk: ['# base image', 'WORKDIR /srv', 'ENV TZ=UTC', ''],
  mk: ['# build helpers', '.PHONY: all clean', 'clean:', '\trm -rf out', ''],
  swift: ['// service wiring', 'import Foundation', 'let retries = 3', ''],
  kt: ['// service wiring', 'import java.io.File', 'val retries = 3', ''],
  json: ['{', '  "version": 1,', '  "owner": "platform"', '}'],
  xml: ['<!-- service wiring -->', '<settings>', '  <retries>3</retries>', '</settings>'],
};

export function fill(rng, lang, n) {
  const out = [];
  const pool = FILL[lang];
  for (let i = 0; i < n; i++) out.push(rng.pick(pool));
  return out;
}
