"""Bring EXISTING Elasticsearch indices up to the repo's index templates.

es-setup installs the templates on every `up`, but a template only applies to
indices created afterwards. An index that already exists (one restored from a
backup, or created before a template change) keeps its old strict mapping, and
Elasticsearch rejects every document that carries a newer field. This is the
`PUT _mapping` step that docs/deployment.md asks for after a template change.

It only ADDS fields: PUT _mapping never removes or retypes one, so no data is
touched. A field that exists with a different type is reported and left alone.

Usage:  python elasticsearch/sync_mappings.py [--dry-run]
Runs on the host and talks to Elasticsearch through `docker exec`, so the
elastic password stays inside the container and is never printed.
"""
import argparse
import fnmatch
import glob
import json
import os
import subprocess
import sys

CONTAINER = os.environ.get("ES_CONTAINER", "osint-lab-elasticsearch-1")
TEMPLATES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates", "*.json")


def es(method, path, body=None):
    cmd = ["docker", "exec", "-i", CONTAINER, "sh", "-c",
           'curl -s -w "\\n%{http_code}" -u "elastic:$ELASTIC_PASSWORD" -X ' + method +
           ' "http://localhost:9200' + path + '" -H "Content-Type: application/json" --data-binary @-']
    out = subprocess.run(cmd, input=(json.dumps(body) if body is not None else "").encode(),
                         capture_output=True, check=False).stdout.decode()
    text, _, code = out.rpartition("\n")
    return int(code or 0), text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    failed = 0
    for path in sorted(glob.glob(TEMPLATES)):
        tpl = json.load(open(path, encoding="utf-8"))
        want = tpl.get("template", {}).get("mappings", {})
        patterns = tpl.get("index_patterns", [])
        code, text = es("GET", "/_cat/indices?h=index&format=json")
        if code != 200:
            print(f"cannot list indices (HTTP {code})"); return 1
        names = [i["index"] for i in json.loads(text) if any(fnmatch.fnmatch(i["index"], p) for p in patterns)]
        for name in names:
            code, text = es("GET", f"/{name}/_mapping")
            have = json.loads(text)[name]["mappings"].get("properties", {})
            missing = {k: v for k, v in want.get("properties", {}).items() if k not in have}
            retyped = [k for k, v in want.get("properties", {}).items()
                       if k in have and have[k].get("type") != v.get("type")]
            note = f" (type differs, left alone: {', '.join(retyped)})" if retyped else ""
            if not missing:
                print(f"  ok       {name}: up to date{note}"); continue
            if args.dry_run:
                print(f"  would add {name}: {', '.join(sorted(missing))}{note}"); continue
            code, text = es("PUT", f"/{name}/_mapping", {"properties": missing})
            if code == 200:
                print(f"  added    {name}: {', '.join(sorted(missing))}{note}")
            else:
                failed += 1; print(f"  FAILED   {name} -> HTTP {code}: {text[:200]}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
