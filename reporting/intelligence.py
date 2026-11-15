"""Read-only OpenCTI targeting snapshot with evidence-bound local human reviews.

API.query(query, variables) must return the GraphQL data object (geography.API).
Fetch/validate the entire remote snapshot before changing MongoDB. Individual
Mongo writes are atomic; this is not a multi-document database transaction.
"""
import hashlib
import json
from datetime import date, datetime, time, timedelta, timezone
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

STATUSES = ('verified', 'probable', 'unverified', 'rejected')
ACCEPTED = ('verified', 'probable')
# Each relationship fans out into several Elasticsearch searches. These limits
# are deliberately below the OpenCTI/Elasticsearch queue threshold: the current
# dataset's largest claim has 17 reports and each report has at most 4 references.
PAGE_SIZE = 100
NESTED_CAP = 50
MAX_CLAIMS = 100000
MAX_PAGES = 2000
DAMASCUS = ZoneInfo('Asia/Damascus')

QUERY = '''query IntelligenceClaims($after: ID, $filters: FilterGroup, $first: Int, $nested: Int) {
  stixCoreRelationships(first: $first, after: $after, filters: $filters,
                        orderBy: created_at, orderMode: asc) {
    edges { node {
      id relationship_type created_at updated_at created modified start_time stop_time
      description confidence revoked is_inferred createdBy { id name }
      from { ... on StixCoreObject { id entity_type representative { main } } }
      to { ... on Country { id name entity_type x_opencti_aliases } }
      externalReferences(first: $nested) {
        edges { node { id source_name url external_id description } }
        pageInfo { hasNextPage endCursor }
      }
      reports(first: $nested) {
        edges { node {
          id name description published created_at created modified confidence
          createdBy { id name }
          externalReferences(first: $nested) {
            edges { node { id source_name url external_id description } }
            pageInfo { hasNextPage endCursor }
          }
        } }
        pageInfo { hasNextPage endCursor }
      }
    } }
    pageInfo { hasNextPage endCursor }
  }
}'''


def _now():
    return datetime.now(timezone.utc).isoformat()


def _stamp(value):
    if not isinstance(value, str):
        raise ValueError('Missing or invalid OpenCTI ingestion created_at')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise ValueError('Invalid OpenCTI timestamp') from exc
    if parsed.tzinfo is None:
        raise ValueError('OpenCTI timestamp must include timezone')
    return parsed.astimezone(timezone.utc).isoformat()


def period_bounds(start, end):
    """Inclusive date range in Damascus, at most 366 calendar days."""
    try:
        a, b = date.fromisoformat(str(start)), date.fromisoformat(str(end))
    except (TypeError, ValueError) as exc:
        raise ValueError('Use dates in YYYY-MM-DD format') from exc
    if b < a or (b - a).days >= 366:
        raise ValueError('Period must contain between 1 and 366 days inclusive')
    try:
        return (datetime.combine(a, time.min, DAMASCUS).astimezone(timezone.utc).isoformat(),
                datetime.combine(b + timedelta(days=1), time.min, DAMASCUS).astimezone(timezone.utc).isoformat())
    except OverflowError as exc:
        raise ValueError('End date is out of range') from exc


def _url(value):
    if not isinstance(value, str) or any(c.isspace() for c in value):
        return False
    try:
        parts = urlsplit(value)
        return parts.scheme.lower() in ('http', 'https') and bool(parts.hostname) and not parts.username and not parts.password
    except ValueError:
        return False


def _connection(value, label, bounded=False):
    if not isinstance(value, dict) or not isinstance(value.get('edges'), list):
        raise RuntimeError('Missing OpenCTI connection: ' + label)
    info = value.get('pageInfo') or {}
    if not isinstance(info.get('hasNextPage'), bool):
        raise RuntimeError('Missing pagination metadata: ' + label)
    # Nested connections expose first but no after in this OpenCTI schema.
    # Hitting the cap is ambiguous even if a server incorrectly says no more.
    if bounded and (info['hasNextPage'] or len(value['edges']) >= NESTED_CAP):
        raise RuntimeError('OpenCTI nested evidence cap reached: ' + label)
    nodes = []
    for edge in value['edges']:
        if not isinstance(edge, dict) or not isinstance(edge.get('node'), dict):
            raise RuntimeError('Malformed OpenCTI edge: ' + label)
        nodes.append(edge['node'])
    return nodes, info


def _references(connection, label):
    refs, _ = _connection(connection, label, bounded=True)
    return sorted(({'id': r.get('id'), 'source_name': r.get('source_name'),
                    'url': r.get('url'), 'external_id': r.get('external_id'),
                    'description': r.get('description')} for r in refs),
                  key=lambda r: json.dumps(r, sort_keys=True))


def _normalize(node):
    actor, country = node.get('from') or {}, node.get('to') or {}
    if (not node.get('id') or node.get('relationship_type') != 'targets'
            or country.get('entity_type') != 'Country' or not country.get('id')
            or not actor.get('id') or not actor.get('entity_type')):
        raise RuntimeError('Unexpected or incomplete targeting relationship')
    refs = _references(node.get('externalReferences'), node['id'] + ': references')
    report_nodes, _ = _connection(node.get('reports'), node['id'] + ': reports', bounded=True)
    reports = []
    for report in report_nodes:
        if not report.get('id'):
            raise RuntimeError('Parent report lacks id')
        report_refs = _references(report.get('externalReferences'), report['id'] + ': references')
        reports.append({
            'id': report['id'], 'name': report.get('name'), 'description': report.get('description'),
            'published': report.get('published'), 'created_at': report.get('created_at'),
            'created': report.get('created'), 'modified': report.get('modified'),
            'author': report.get('createdBy'), 'confidence': report.get('confidence'),
            'external_references': report_refs,
            'evidence_urls': sorted({r['url'] for r in report_refs if _url(r.get('url'))}),
        })
    reports.sort(key=lambda r: r['id'])
    aliases = sorted(set(country.get('x_opencti_aliases') or []))
    codes = [a.upper() for a in aliases if len(a) == 2 and a.isascii() and a.isalpha()]
    result = {
        'id': node['id'], 'relationship_type': 'targets',
        'actor': {'id': actor['id'], 'type': actor['entity_type'],
                  'name': (actor.get('representative') or {}).get('main') or actor['id']},
        'country': {'id': country['id'], 'name': country.get('name') or country['id'], 'aliases': aliases},
        'country_code': codes[0] if len(set(codes)) == 1 else '',
        'created_at': _stamp(node.get('created_at')),
        'source_dates': {key: node.get(key) for key in ('created', 'modified', 'start_time', 'stop_time')},
        'author': node.get('createdBy'), 'confidence': node.get('confidence'),
        'description': node.get('description') or '', 'revoked': bool(node.get('revoked')),
        'is_inferred': bool(node.get('is_inferred')), 'external_references': refs, 'reports': reports,
        'evidence_urls': sorted({r['url'] for r in refs if _url(r.get('url'))}
                                | {u for r in reports for u in r['evidence_urls']}),
    }
    # Platform modified timestamps and credibility labels are not substantive
    # evidence. A local review label must never invalidate its own review.
    substantive = json.loads(json.dumps(result))
    substantive['source_dates'].pop('modified', None)
    for report in substantive['reports']:
        report.pop('modified', None)
    result['source_digest'] = hashlib.sha256(json.dumps(substantive, ensure_ascii=False,
                                                       sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return result


def _snapshot(api):
    filters = {'mode': 'and', 'filterGroups': [], 'filters': [
        {'key': ['relationship_type'], 'values': ['targets'], 'operator': 'eq', 'mode': 'or'},
        {'key': ['toTypes'], 'values': ['Country'], 'operator': 'eq', 'mode': 'or'},
    ]}
    claims, cursors, cursor = {}, set(), None
    for _ in range(MAX_PAGES):
        data = api.query(QUERY, {'after': cursor, 'filters': filters, 'first': PAGE_SIZE, 'nested': NESTED_CAP})
        nodes, info = _connection(data.get('stixCoreRelationships'), 'targets')
        for node in nodes:
            claim = _normalize(node)
            if claim['id'] in claims:
                raise RuntimeError('Duplicate relationship during pagination; retry snapshot')
            claims[claim['id']] = claim
            if len(claims) > MAX_CLAIMS:
                raise RuntimeError('OpenCTI claim cap reached')
        if not info['hasNextPage']:
            return claims
        cursor = info.get('endCursor')
        if not nodes or not cursor or cursor in cursors:
            raise RuntimeError('OpenCTI pagination stalled')
        cursors.add(cursor)
    raise RuntimeError('OpenCTI pagination page cap reached')


def sync_claims(db, api):
    snapshot = _snapshot(api)  # Nothing is committed before full remote success.
    collection, stamp = db.intelligence_claims, _now()
    counts = dict(total=len(snapshot), created=0, updated=0, unchanged=0, deactivated=0, invalidated=0)
    for identity, claim in snapshot.items():
        for attempt in range(3):
            previous = collection.find_one({'_id': identity})
            payload = dict(claim, active=True, synced_at=stamp)
            if previous is None:
                payload.update(status='unverified', review={'status': 'unverified'}, first_synced_at=stamp)
                write = collection.update_one({'_id': identity}, {'$setOnInsert': payload}, upsert=True)
                if write.upserted_id is not None:
                    counts['created'] += 1
                    break
                continue
            old_digest = previous.get('source_digest')
            changed = old_digest != claim['source_digest']
            update = {'$set': payload}
            if changed:
                payload.update(status='unverified', review={'status': 'unverified'})
                if previous.get('review', {}).get('reviewed_at'):
                    update['$push'] = {'review_history': dict(previous['review'], invalidated_at=stamp)}
            # Include review in CAS so a concurrent review cannot be overwritten.
            write = collection.update_one({'_id': identity, 'source_digest': old_digest,
                                           'review': previous.get('review')}, update)
            if write.matched_count:
                counts['updated' if changed else 'unchanged'] += 1
                counts['invalidated'] += int(changed and previous.get('status') in ACCEPTED)
                break
        else:
            raise RuntimeError('Concurrent intelligence edit; retry synchronization')
    counts['deactivated'] = collection.update_many(
        {'_id': {'$nin': list(snapshot)}, 'active': True},
        {'$set': {'active': False, 'synced_at': stamp}}).modified_count
    db.intelligence_sync_state.update_one({'_id': 'current'}, {'$set': dict(counts, at=stamp)}, upsert=True)
    return counts


def _valid_review(record):
    review = record.get('review') or {}
    return (record.get('status') == review.get('status') and
            review.get('source_digest') == record.get('source_digest') and
            bool(review.get('reviewed_at')) and len(''.join(str(review.get('reason') or '').split())) >= 20)


def is_accepted_claim(record):
    """Single acceptance gate used by reports and the reviewed map manifest."""
    return (record.get('status') in ACCEPTED and bool(record.get('active'))
            and not record.get('revoked') and _valid_review(record)
            and any(_url(u) for u in record.get('evidence_urls', [])))


def accepted_claim_ids(db):
    """Accepted, current relationship IDs across all ingestion periods."""
    return sorted(record['id'] for record in db.intelligence_claims.find(
        {'active': True, 'status': {'$in': list(ACCEPTED)}}, {'_id': 0})
        if is_accepted_claim(record))


def list_claims(db, start, end, country='all', status='accepted', source='all'):
    lower, upper = period_bounds(start, end)
    if status not in ('accepted', 'all') + STATUSES:
        raise ValueError('Unknown credibility status')
    query = {'active': True, 'created_at': {'$gte': lower, '$lt': upper}}
    if country and country != 'all':
        query['$or'] = [{'country.id': country}, {'country_code': str(country).upper()},
                        {'country.name': country}, {'country.aliases': country}]
    if source and source != 'all':
        query['$and'] = [{'$or': [{'author.id': source}, {'reports.author.id': source}]}]
    if status != 'all':
        query['status'] = {'$in': list(ACCEPTED)} if status == 'accepted' else status
    result = []
    for record in db.intelligence_claims.find(query, {'_id': 0}).sort([('created_at', 1), ('id', 1)]):
        if record.get('status') in ACCEPTED and not is_accepted_claim(record):
            if status != 'all':
                continue
            record['status'] = 'unverified'
        result.append(record)
    return result


def save_review(db, identity, status, reason, reviewer='admin', expected_digest=None):
    if status not in STATUSES:
        raise ValueError('Unknown credibility status')
    if not isinstance(reason, str) or len(''.join(reason.split())) < 20:
        raise ValueError('Provide a meaningful review reason of at least 20 non-space characters')
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError('Reviewer identity is required')
    record = db.intelligence_claims.find_one({'_id': identity})
    if record is None or not record.get('active'):
        raise ValueError('Active intelligence claim not found')
    if expected_digest is not None and expected_digest != record.get('source_digest'):
        raise ValueError('Evidence changed since this claim was displayed; reload before reviewing')
    if status in ACCEPTED:
        if record.get('revoked'):
            raise ValueError('A revoked relationship cannot be accepted')
        if not any(_url(u) for u in record.get('evidence_urls', [])):
            raise ValueError('Verified/probable claims require a source evidence URL')
    review = {'status': status, 'reason': reason.strip(), 'reviewer': reviewer.strip(),
              'reviewed_at': _now(), 'source_digest': record['source_digest']}
    update = {'$set': {'status': status, 'review': review}}
    if record.get('review', {}).get('reviewed_at'):
        update['$push'] = {'review_history': record['review']}
    written = db.intelligence_claims.update_one(
        {'_id': identity, 'source_digest': record['source_digest'], 'active': True,
         'review': record.get('review')}, update)
    if not written.matched_count:
        raise RuntimeError('Evidence or review changed; reload before reviewing')
    return db.intelligence_claims.find_one({'_id': identity}, {'_id': 0})
