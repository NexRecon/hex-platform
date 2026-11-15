#!/bin/sh
# es-setup: built-in and service accounts, run on every `up`; each call is idempotent.
# Passwords come from the environment at run time, so none is written into the
# container's configuration.
set -eu
ES=http://elasticsearch:9200

put() {  # put <path> <json>
  code=$(curl -s -o /tmp/resp -w '%{http_code}' -u "elastic:${ELASTIC_PASSWORD}" \
    -X "${3:-PUT}" "$ES$1" -H 'Content-Type: application/json' -d "$2")
  case "$code" in
    2*) echo "  ok  $1" ;;
    *)  echo "  FAILED $1 -> HTTP $code: $(head -c 300 /tmp/resp)"; exit 1 ;;
  esac
}

echo 'kibana_system password'
put /_security/user/kibana_system/_password "{\"password\":\"${KIBANA_SYSTEM_PASSWORD}\"}" POST

echo 'index templates (lab and real)'
for f in /templates/*.json; do
  put "/_index_template/$(basename "$f" .json)" "$(cat "$f")"
done

echo 'roles'
# NiFi writes observables, and nothing else
put /_security/role/ti_nifi_writer '{
  "cluster": ["monitor"],
  "indices": [{"names": ["ti-observables*", "ti-real-observables*"], "privileges": ["index", "auto_configure"]}]}'
# the alerter reads the reference set and adds alerts; it cannot change one.
# It reads alerts back only to count them for the daily report.
put /_security/role/ti_alerter '{
  "indices": [
    {"names": ["ti-indicators*", "ti-real-indicators*"], "privileges": ["read"]},
    {"names": ["ti-alerts*", "ti-real-alerts*"], "privileges": ["create_doc", "auto_configure", "read"]}]}'

echo 'service users'
put /_security/user/nifi_writer "{\"password\":\"${NIFI_ES_PASSWORD}\",\"roles\":[\"ti_nifi_writer\"],\"full_name\":\"NiFi ingestion flow\"}"
put /_security/user/ti_alerter "{\"password\":\"${ALERTER_ES_PASSWORD}\",\"roles\":[\"ti_alerter\"],\"full_name\":\"alerter service\"}"
echo 'es-setup done'
