"""Deploy the OSINT ingestion flow into NiFi over the REST API.

Idempotent: an existing process group with the same name is removed and
rebuilt, so this is the single source of truth for the flow rather than
whatever someone last dragged onto the canvas.

  python nifi/build_flow.py            # build and start
  python nifi/build_flow.py --stop     # stop only
  python nifi/build_flow.py --delete   # remove the group

Reads NIFI_*/MINIO_*/ELASTIC_*/MONGO_* from .env. Nothing is hardcoded.
"""
import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ssl._create_default_https_context = ssl._create_unverified_context

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def _load_datamode():
    # by path: this runs on the host, where the ingestion package's own imports are missing
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "datamode", os.path.join(ROOT, "ingestion", "datamode.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


datamode = _load_datamode()

PG_NAME = "OSINT Ingestion"

S3_REGION = "us-east-1"          # MinIO ignores it, the AWS client still demands one
MONGO_COLLECTION = "ingest_events"
BENIGN_FILE = os.path.join(ROOT, "nifi", "benign-values.txt")

# threat context carried by the records that have it (the mock collector's);
# confidence is the one numeric field and is handled on its own
CONTEXT_STRINGS = ("severity", "threat_actor", "malware", "campaign", "mitre_technique")


def _string_or_null(attr):
    """EL giving the attribute as a JSON string, or null when it is empty."""
    return ("${%s:isEmpty():ifElse('null', ${%s:escapeJson():prepend('\"'):append('\"')})}"
            % (attr, attr))


def observable_document(real=False, tlp=None):
    """ReplaceText template for one ti-observables (or ti-real-observables) document.

    Matches the strict mapping in elasticsearch/templates/ti-observables.json
    (ti-real-observables.json adds `tlp`) field for field. The context fields are optional, so a missing one is
    written as null: an empty string would add a blank bucket to every
    dashboard panel, and for confidence ES would reject the document.
    """
    doc = {
        "observable_id": "${event_id}", "type": "${ioc_type}",
        "value": "${value_normalized:escapeJson()}",
        "first_seen": "${first_seen}", "last_seen": "${first_seen}",
        "source": "${source:escapeJson()}", "collector": "${collector:escapeJson()}",
        "sightings": 1,
        # the gateway's ingestion time from the envelope rather than NiFi's clock,
        # so the full re-read after a flow redeploy does not rewrite it
        "ingested_at": "${ingestion_timestamp:isEmpty():ifElse(${nifi_ingested_at},"
                       "${ingestion_timestamp})}",
        "tags": "@@tags@@", "lab": not real,
        **({"tlp": tlp} if real else {}),
        "confidence": "@@confidence@@",
        **{f: f"@@{f}@@" for f in CONTEXT_STRINGS},
    }
    text = json.dumps(doc).replace('"@@tags@@"', "${tags_json}")
    text = text.replace('"@@confidence@@"',
                        "${confidence:matches('[0-9]{1,3}'):ifElse(${confidence},'null')}")
    for f in CONTEXT_STRINGS:
        text = text.replace(f'"@@{f}@@"', _string_or_null(f))
    return text


def load_env():
    env = {}
    with open(os.path.join(ROOT, ".env"), encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    return env


ENV = load_env()
NAMES = datamode.stores(ENV)     # lab or real data: never the same stores
REAL = NAMES["mode"] == "real"
RAW_BUCKET = NAMES["raw_bucket"]
ES_INDEX = NAMES["observables_index"]


# --------------------------------------------------------------------------
# the gates
# --------------------------------------------------------------------------

def lab_gate():
    """Only RFC 5737 / RFC 2606 reserved values may be stored in the lab."""
    return {"valid": (
        "${ioc_type:equals('ipv4'):and(${value_normalized:matches("
        "'^(192\\.0\\.2|198\\.51\\.100|203\\.0\\.113)\\.([0-9]{1,3})$')})"
        ":or(${ioc_type:equals('domain'):and(${value_normalized:matches("
        "'^.*\\.(example|test|example\\.com)$')})})"
        ":or(${ioc_type:equals('email'):and(${value_normalized:matches("
        "'^[^@]+@.*\\.(example|test|example\\.com)$')})})"
        ":or(${ioc_type:equals('url'):and(${value_normalized:matches("
        "'^\\w+://[^/]*\\.(example|test|example\\.com)(/.*)?$')})})"
        ":or(${ioc_type:equals('sha256'):and(${value_normalized:matches("
        "'^[a-f0-9]{64}$')})})"
        ":or(${ioc_type:equals('md5'):and(${value_normalized:matches("
        "'^[a-f0-9]{32}$')})})}")}


def _alternation(values):
    return "|".join(v.replace(".", "\\.") for v in values)


def load_benign(path=BENIGN_FILE):
    """(IPv4 addresses, domains, hashes) from benign-values.txt."""
    ips, domains, hashes = [], [], []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            v = line.split("#", 1)[0].strip().lower()
            if not v:
                continue
            if all(part.isdigit() for part in v.split(".")) and v.count(".") == 3:
                ips.append(v)
            elif all(c in "0123456789abcdef" for c in v) and len(v) in (32, 64):
                hashes.append(v)
            else:
                domains.append(v)
    return ips, domains, hashes


IPV4 = "((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
HOST = "([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{1,62}"
# private, loopback, link-local, shared, documentation, benchmark, multicast, reserved
NOT_PUBLIC_IPV4 = ("^(0|10|127|22[4-9]|2[3-5][0-9])\\..*|^169\\.254\\..*"
                   "|^172\\.(1[6-9]|2[0-9]|3[01])\\..*|^192\\.168\\..*"
                   "|^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\..*"
                   "|^192\\.0\\.[02]\\..*|^198\\.51\\.100\\..*|^203\\.0\\.113\\..*"
                   "|^198\\.1[89]\\..*")
RESERVED_TLD = "example|test|invalid|localhost|local|internal|lan|arpa"


def real_gate():
    """The real-data gate (docs/team-deployment.md §7.4), as three exclusive routes.

    synthetic  lab data that reached real stores: refused, to dead-letter
    benign     known-benign or not public (private IPs, public resolvers, big
               platforms, the source's own site): filtered, no alert
    valid      a well-formed indicator: stored, with the environment's TLP
    anything else (malformed) goes to dead-letter.
    """
    ips, domains, hashes = load_benign()
    synthetic = ("threat_actor:startsWith('LAB-'):or(${malware:startsWith('LAB-')})"
                 ":or(${campaign:startsWith('LAB-')}):or(${source:startsWith('lab-')})")
    host_benign = (f"value_host:matches('^(.*\\.)?({_alternation(domains)})$')"
                   f":or(${{value_host:matches('^(.*\\.)?({RESERVED_TLD})$')}})"
                   # an RSS post linking to its own blog is not an indicator
                   ":or(${source_host:isEmpty():not():and(${value_host:equals(${source_host})"
                   ":or(${value_host:endsWith(${source_host:prepend('.')})})})})")
    benign = (f"ioc_type:equals('ipv4'):and(${{value_normalized:matches('{NOT_PUBLIC_IPV4}')"
              f":or(${{value_normalized:matches('^({_alternation(ips)})$')}})}})"
              f":or(${{ioc_type:in('domain','url','email'):and(${{{host_benign}}})}})"
              f":or(${{ioc_type:in('md5','sha256'):and(${{value_normalized:matches('^({'|'.join(hashes)})$')}})}})")
    valid = (f"ioc_type:equals('ipv4'):and(${{value_normalized:matches('^{IPV4}$')}})"
             f":or(${{ioc_type:equals('domain'):and(${{value_normalized:matches('^{HOST}$')}})}})"
             f":or(${{ioc_type:equals('email'):and(${{value_normalized:matches('^[^@ ]+@{HOST}$')}})}})"
             f":or(${{ioc_type:equals('url'):and(${{value_normalized:matches('^(https?|ftp)://{HOST}(:[0-9]+)?([/?#].*)?$')}})}})"
             ":or(${ioc_type:equals('sha256'):and(${value_normalized:matches('^[a-f0-9]{64}$')})})"
             ":or(${ioc_type:equals('md5'):and(${value_normalized:matches('^[a-f0-9]{32}$')})})")
    return {
        "synthetic": "${" + synthetic + "}",
        "benign": "${" + synthetic + ":not():and(${" + benign + "})}",
        "valid": "${" + synthetic + ":not():and(${" + benign + ":not()}):and(${" + valid + "})}",
    }
BASE = f"https://127.0.0.1:{ENV['NIFI_WEB_PORT']}/nifi-api"
_TOKEN = None


def call(method, path, body=None):
    global _TOKEN
    if _TOKEN is None:
        d = urllib.parse.urlencode({"username": ENV["NIFI_USERNAME"],
                                    "password": ENV["NIFI_PASSWORD"]}).encode()
        _TOKEN = urllib.request.urlopen(BASE + "/access/token", d).read().decode()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Authorization": "Bearer " + _TOKEN,
                                          "Content-Type": "application/json"})
    try:
        raw = urllib.request.urlopen(req).read().decode()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path} -> {e.code}: {e.read().decode()[:400]}") from None
    return json.loads(raw) if raw else {}


get, post, put, delete = (lambda p: call("GET", p),
                          lambda p, b: call("POST", p, b),
                          lambda p, b: call("PUT", p, b),
                          lambda p: call("DELETE", p))


# --------------------------------------------------------------------------
# flow definition
# --------------------------------------------------------------------------

def s3_common(creds_id):
    return {"Region": S3_REGION,
            "Endpoint Override URL": "http://" + (os.environ.get("MINIO_ENDPOINT")
                                                  or ENV.get("MINIO_ENDPOINT", "minio:9000")),
            "AWS Credentials Provider Service": creds_id,
            # the endpoint is a bare hostname (minio, seaweedfs), so the bucket
            # cannot be a subdomain of it
            "Use Path Style Access": "true"}


def processors(creds_id, es_id, mongo_id):
    """(key, type, name, position, properties, scheduling, auto-terminate)"""
    s3 = s3_common(creds_id)
    return [
        ("list", "org.apache.nifi.processors.aws.s3.ListS3",
         "1 - List raw batches", (0, 0),
         dict(s3, Bucket=RAW_BUCKET, Prefix="raw/"),
         {"schedulingPeriod": "30 sec"}, []),

        ("fetch", "org.apache.nifi.processors.aws.s3.FetchS3Object",
         "2 - Fetch batch", (0, 200),
         dict(s3, Bucket="${s3.bucket}", **{"Object Key": "${filename}"}),
         {}, []),

        ("split", "org.apache.nifi.processors.standard.SplitJson",
         "3 - Split into events", (0, 400),
         {"JsonPath Expression": "$.events"},
         {}, ["original"]),

        ("extract", "org.apache.nifi.processors.standard.EvaluateJsonPath",
         "4 - Extract envelope fields", (0, 600),
         {"Destination": "flowfile-attribute",
          "Path Not Found Behavior": "ignore",
          "event_id": "$.event_id",
          "dedup_key": "$.dedup_key",
          "data_type": "$.data_type",
          "collector": "$.collector",
          "source": "$.source",
          "collection_timestamp": "$.collection_timestamp",
          "ingestion_timestamp": "$.ingestion_timestamp",
          "ioc_type": "$.raw_data.ioc_type",
          "ioc_value": "$.raw_data.value",
          "first_seen": "$.raw_data.first_seen",
          "raw_object": "$.provenance.raw_object",
          "batch_id": "$.provenance.batch_id",
          # threat context; only some records carry it (see observable_document)
          "confidence": "$.raw_data.confidence",
          **{f: f"$.raw_data.{f}" for f in CONTEXT_STRINGS}},
         {}, []),

        # tags is an array, which a scalar return type cannot carry, so it gets
        # its own extraction that keeps the JSON form
        ("extract_tags", "org.apache.nifi.processors.standard.EvaluateJsonPath",
         "4b - Extract tags (JSON)", (0, 700),
         {"Destination": "flowfile-attribute",
          "Return Type": "json",
          "Path Not Found Behavior": "ignore",
          "raw_tags": "$.raw_data.tags"},
         {}, []),

        ("route_type", "org.apache.nifi.processors.standard.RouteOnAttribute",
         "5 - Route by data type", (0, 800),
         {"Routing Strategy": "Route to Property name",
          "IOC": "${data_type:equals('IOC')}",
          # the content collectors (rss/ahmia/torbot/paste/telegram) emit the page
          # itself; it is kept and made queryable rather than only parked, while
          # the indicators found inside it arrive separately as IOC events
          "CONTENT": "${data_type:in('WEB_CONTENT','ONION_CONTENT','RSS_ITEM',"
                     "'PASTE_ITEM','TELEGRAM_MESSAGE')}"},
         {}, []),

        ("enrich", "org.apache.nifi.processors.attributes.UpdateAttribute",
         "6 - Normalize + ingest metadata", (0, 1000),
         {# canonical value is computed once, in ingestion/envelope.py, and carried
          # in dedup_key ("IOC|<type>|<canonical>") so NiFi cannot drift from it
          "value_normalized": "${dedup_key:substringAfter('|'):substringAfter('|')}",
          # IOCs derived from a page often carry no date of their own, and ES
          # rejects an empty date - fall back to when the collector saw it
          "first_seen": "${first_seen:isEmpty():ifElse(${collection_timestamp},${first_seen})}",
          "nifi_ingested_at": "${now():format(\"yyyy-MM-dd'T'HH:mm:ss'Z'\",'GMT')}",
          "tags_json": "${raw_tags:isEmpty():ifElse('[]',${raw_tags})}"},
         {}, []),

        # the host part the real gate's benign checks look at; harmless in the lab
        ("host", "org.apache.nifi.processors.attributes.UpdateAttribute",
         "6b - Host of the value", (0, 1100),
         {"value_host": "${ioc_type:equals('url'):ifElse("
                        "${value_normalized:substringAfter('://'):substringBefore('/')"
                        ":substringBefore('?'):substringBefore(':')},"
                        "${ioc_type:equals('email'):ifElse(${value_normalized:substringAfter('@')},"
                        "${value_normalized})})}",
          "source_host": "${source:startsWith('rss:'):ifElse(${source:substringAfter('rss:')},'')}"},
         {}, []),

        ("gate", "org.apache.nifi.processors.standard.RouteOnAttribute",
         "7 - Real-data gate" if REAL else "7 - Lab-safety gate", (0, 1200),
         {"Routing Strategy": "Route to Property name",
          # defence in depth: the lab stores only RFC 5737 / RFC 2606 reserved values
          **(real_gate() if REAL else lab_gate())},
         {}, []),

        ("build_doc", "org.apache.nifi.processors.standard.ReplaceText",
         "8 - Build observable document", (-300, 1400),
         {"Replacement Strategy": "Always Replace",
          "Evaluation Mode": "Entire text",
          "Replacement Value": observable_document(REAL, ENV.get("DEFAULT_TLP") or "TLP:AMBER")},
         {}, []),

        ("to_es", "org.apache.nifi.processors.elasticsearch.PutElasticsearchJson",
         "9 - Store observable (Elasticsearch)", (-300, 1600),
         {"Index": ES_INDEX,
          "Identifier Attribute": "event_id",    # deterministic id -> upsert, not duplicate
          "Index Operation": "index",
          # a document ES rejects inside a successful _bulk call (bad date,
          # mapping clash) goes to `errors` -> dead letter; this logs the reason
          "Log Error Responses": "true",
          "Client Service": es_id},
         {}, ["successful", "original"]),

        ("to_mongo", "org.apache.nifi.processors.mongodb.PutMongo",
         "10 - Store envelope + provenance (MongoDB)", (300, 1400),
         {"Client Service": mongo_id, "Mongo Database Name": NAMES["mongo_db"],
          "Mongo Collection Name": MONGO_COLLECTION,
          "Mode": "update", "Upsert": "true", "Update Query Key": "event_id"},
         {}, ["success"]),

        ("dead_letter", "org.apache.nifi.processors.aws.s3.PutS3Object",
         "DL - Dead letter", (0, 1800),
         dict(s3, Bucket=RAW_BUCKET, **{
             "Object Key": "dead-letter/nifi/${now():format('yyyy/MM/dd')}/"
                           "${event_id:isEmpty():ifElse(${uuid},${event_id})}.json"}),
         {}, ["success", "failure"]),

        ("filtered", "org.apache.nifi.processors.aws.s3.PutS3Object",
         "F - Filtered known-benign", (-400, 1400),
         dict(s3, Bucket=RAW_BUCKET, **{
             "Object Key": "filtered/${now():format('yyyy/MM/dd')}/"
                           "${event_id:isEmpty():ifElse(${uuid},${event_id})}.json"}),
         {}, ["success", "failure"]),

        ("parked", "org.apache.nifi.processors.aws.s3.PutS3Object",
         "P - Park unsupported types", (400, 1000),
         dict(s3, Bucket=RAW_BUCKET, **{
             "Object Key": "parked/${data_type}/${now():format('yyyy/MM/dd')}/"
                           "${event_id:isEmpty():ifElse(${uuid},${event_id})}.json"}),
         {}, ["success", "failure"]),
    ]


ENV_MONGO_URI = (f"mongodb://{ENV.get('MONGO_INITDB_ROOT_USERNAME')}:"
                 f"{ENV.get('MONGO_INITDB_ROOT_PASSWORD')}@mongodb:27017")

CONNECTIONS = [
    ("list", ["success"], "fetch"),
    ("fetch", ["success"], "split"),
    ("fetch", ["failure"], "dead_letter"),
    ("split", ["split"], "extract"),
    ("split", ["failure"], "dead_letter"),
    ("extract", ["matched"], "extract_tags"),
    ("extract", ["failure", "unmatched"], "dead_letter"),
    ("extract_tags", ["matched", "unmatched"], "route_type"),
    ("extract_tags", ["failure"], "dead_letter"),
    ("route_type", ["IOC"], "enrich"),
    ("route_type", ["CONTENT"], "to_mongo"),   # envelope still intact here
    ("route_type", ["unmatched"], "parked"),
    ("enrich", ["success"], "host"),
    ("host", ["success"], "gate"),
    ("gate", ["valid"], "build_doc"),
    ("gate", ["valid"], "to_mongo"),      # branch before the doc is rewritten
    ("gate", ["unmatched"], "dead_letter"),
    ("build_doc", ["success"], "to_es"),
    ("build_doc", ["failure"], "dead_letter"),
    ("to_es", ["failure", "errors", "retry"], "dead_letter"),
    ("to_mongo", ["failure"], "dead_letter"),
]


# --------------------------------------------------------------------------
# deployment
# --------------------------------------------------------------------------

def find_pg(root_id):
    for pg in get(f"/process-groups/{root_id}/process-groups")["processGroups"]:
        if pg["component"]["name"] == PG_NAME:
            return pg
    return None


def stop_pg(pg_id):
    put("/flow/process-groups/" + pg_id, {"id": pg_id, "state": "STOPPED"})
    for _ in range(30):
        running = get(f"/flow/process-groups/{pg_id}/status")["processGroupStatus"]["aggregateSnapshot"]
        if running.get("activeThreadCount", 0) == 0:
            return
        time.sleep(1)


def wait_for_state(service_ids, state, timeout=90):
    """Enabling and disabling are asynchronous; wait until every service is there.

    Without this the processors were validated while the Elasticsearch client
    was still ENABLING, which reports them invalid and leaves the flow stopped.
    """
    deadline = time.monotonic() + timeout
    for sid in service_ids:
        while get(f"/controller-services/{sid}")["component"]["state"] != state:
            if time.monotonic() > deadline:
                raise RuntimeError(f"controller service {sid} did not reach {state}")
            time.sleep(1)


def disable_services(pg_id):
    disabled = []
    for cs in get(f"/flow/process-groups/{pg_id}/controller-services")["controllerServices"]:
        if cs["component"]["state"] in ("ENABLED", "ENABLING"):
            put(f"/controller-services/{cs['id']}/run-status",
                {"revision": cs["revision"], "state": "DISABLED"})
            disabled.append(cs["id"])
    wait_for_state(disabled, "DISABLED")


def remove_pg(root_id):
    pg = find_pg(root_id)
    if not pg:
        return False
    stop_pg(pg["id"])
    disable_services(pg["id"])
    fresh = get(f"/process-groups/{pg['id']}")
    delete(f"/process-groups/{pg['id']}?version={fresh['revision']['version']}&clientId=builder")
    return True


def connections():
    extra = [("gate", ["synthetic"], "dead_letter"), ("gate", ["benign"], "filtered")] if REAL else []
    return CONNECTIONS + extra


def build():
    print(f"DATA_MODE={NAMES['mode']}: bucket {RAW_BUCKET}, index {ES_INDEX}, "
          f"MongoDB {NAMES['mongo_db']}")
    root = get("/flow/process-groups/root")["processGroupFlow"]["id"]
    if remove_pg(root):
        print(f"removed existing '{PG_NAME}'")

    pg = post(f"/process-groups/{root}/process-groups",
              {"revision": {"version": 0},
               "component": {"name": PG_NAME, "position": {"x": 0, "y": 0},
                             "comments": "Built by nifi/build_flow.py - do not edit by hand"}})
    pg_id = pg["id"]
    print(f"created process group {pg_id}")

    creds = post(f"/process-groups/{pg_id}/controller-services",
                 {"revision": {"version": 0},
                  "component": {"name": "minio-credentials",
                                "type": "org.apache.nifi.processors.aws.credentials.provider."
                                        "service.AWSCredentialsProviderControllerService",
                                "properties": {"Access Key ID": ENV["MINIO_ROOT_USER"],
                                               "Secret Access Key": ENV["MINIO_ROOT_PASSWORD"]}}})
    es = post(f"/process-groups/{pg_id}/controller-services",
              {"revision": {"version": 0},
               "component": {"name": "elasticsearch-client",
                             "type": "org.apache.nifi.elasticsearch.ElasticSearchClientServiceImpl",
                             "properties": {"HTTP Hosts": "http://elasticsearch:9200",
                                            "Authorization Scheme": "BASIC",
                                            # role ti_nifi_writer: index into ti-observables* only
                                            "Username": "nifi_writer",
                                            "Password": ENV["NIFI_ES_PASSWORD"]}}})
    mongo = post(f"/process-groups/{pg_id}/controller-services",
                 {"revision": {"version": 0},
                  "component": {"name": "mongodb-client",
                                "type": "org.apache.nifi.mongodb.MongoDBControllerService",
                                "properties": {"Mongo URI": ENV_MONGO_URI}}})
    for svc in (creds, es, mongo):
        put(f"/controller-services/{svc['id']}/run-status",
            {"revision": svc["revision"], "state": "ENABLED"})
    wait_for_state([creds["id"], es["id"], mongo["id"]], "ENABLED")
    print("controller services enabled")

    ids = {}
    for key, ptype, name, (x, y), props, sched, auto in processors(creds["id"], es["id"], mongo["id"]):
        if key == "filtered" and not REAL:
            continue                    # only the real-data gate filters
        cfg = {"properties": props, "autoTerminatedRelationships": auto}
        cfg.update(sched)
        created = post(f"/process-groups/{pg_id}/processors",
                       {"revision": {"version": 0},
                        "component": {"type": ptype, "name": name,
                                      "position": {"x": x, "y": y}, "config": cfg}})
        ids[key] = created["id"]
        print(f"  + {name}")

    wanted = connections()
    for src, rels, dst in wanted:
        post(f"/process-groups/{pg_id}/connections",
             {"revision": {"version": 0},
              "component": {"source": {"id": ids[src], "groupId": pg_id, "type": "PROCESSOR"},
                            "destination": {"id": ids[dst], "groupId": pg_id, "type": "PROCESSOR"},
                            "selectedRelationships": rels}})
    print(f"{len(wanted)} connections created")
    return pg_id


def start(pg_id):
    put("/flow/process-groups/" + pg_id, {"id": pg_id, "state": "RUNNING"})
    print("flow started")


def report(pg_id):
    st = get(f"/flow/process-groups/{pg_id}/status")["processGroupStatus"]["aggregateSnapshot"]
    print(f"  in={st['input']}  queued={st['queued']}  out={st['output']}")
    bad = []
    for p in get(f"/process-groups/{pg_id}/processors")["processors"]:
        for v in p["component"].get("validationErrors") or []:
            bad.append(f"{p['component']['name']}: {v}")
    if bad:
        print("VALIDATION ERRORS:")
        for b in bad:
            print("  !", b)
    return not bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stop", action="store_true")
    ap.add_argument("--delete", action="store_true")
    args = ap.parse_args()

    root = get("/flow/process-groups/root")["processGroupFlow"]["id"]
    if args.delete:
        print("deleted" if remove_pg(root) else "nothing to delete")
        return 0
    if args.stop:
        pg = find_pg(root)
        if pg:
            stop_pg(pg["id"])
            print("stopped")
        return 0

    pg_id = build()
    ok = report(pg_id)
    if not ok:
        print("\nnot started: fix the validation errors above")
        return 1
    start(pg_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
