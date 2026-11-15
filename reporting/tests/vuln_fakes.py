"""A fake OpenCTI for the CVE report tests: it really applies the filters,
ordering and paging it is sent, and can be told to reject optional features."""

from geography.sync import API


def cve(name, published, imported, score=None, severity=None, kev=None, modified=None):
    return {
        "id": "id-" + name.lower(), "name": name, "description": "desc " + name,
        "created": published + "T08:00:00.000Z", "created_at": imported + "T13:39:03.722Z",
        "modified": (modified or published) + "T09:00:00.000Z",
        "updated_at": imported + "T13:39:03.722Z", "numberOfConnectedElement": 3,
        "x_opencti_cvss_base_score": score, "x_opencti_cvss_base_severity": severity,
        "x_opencti_cvss_attack_vector": "NETWORK", "x_opencti_cisa_kev": kev,
        "x_opencti_epss_score": None, "x_opencti_epss_percentile": None,
        "externalReferences": {"edges": []}, "reports": {"edges": []},
    }


class FakeAPI(API):
    catalogue = []
    reject_order = False
    reject_custom = False
    calls = []

    def query(self, query, variables=None):
        variables = variables or {}
        type(self).calls.append((query, variables))
        ordered = "orderBy" in query
        if ordered and self.reject_order:
            raise RuntimeError("OpenCTI query rejected")
        rules = ((variables.get("f") or {}).get("filters")) or []
        if self.reject_custom and any(r["key"][0].startswith("x_opencti") for r in rules):
            raise RuntimeError("OpenCTI query rejected")
        rows = [r for r in self.catalogue if all(self._match(r, rule) for rule in rules)]
        if ordered:
            rows.sort(key=lambda r: (r["x_opencti_cvss_base_score"] is None,
                                     -(r["x_opencti_cvss_base_score"] or 0), r["name"]))
        start = int(variables.get("after") or 0)
        size = int(query.split("first:")[1].split(",")[0])
        page = rows[start:start + size]
        more = start + size < len(rows)
        return {"vulnerabilities": {"edges": [{"node": r} for r in page],
                                    "pageInfo": {"hasNextPage": more,
                                                 "endCursor": str(start + size) if more else None}}}

    @staticmethod
    def _match(row, rule):
        key, values, op = rule["key"][0], rule["values"], rule["operator"]
        value = row.get(key)
        if op == "gte":
            return str(value) >= values[0]
        if op == "lte":
            return str(value) <= values[0]
        if key == "x_opencti_cisa_kev":
            return str(value).lower() == values[0]
        return value in values


class FakeGraph(FakeAPI):
    """FakeAPI plus the relationship graph the "connected" scope reads."""
    relationships = []
    report_objects = {}
    reject_from_or_to = False
    reject_rich = False
    reject_ranking = False
    reject_full = False
    reject_distribution = False
    reject_report_objects = False

    def items(self, field, fields, filters=None):
        if field != "stixCoreRelationships":
            yield from super().items(field, fields, filters)
            return
        rule_list = (filters or {}).get("filters") or []
        rules = {r["key"][0]: r for r in rule_list}
        if self.reject_from_or_to and "fromOrToId" in rules:
            raise RuntimeError("OpenCTI query rejected")
        if self.reject_ranking and ("toTypes" in rules or "fromTypes" in rules):
            raise RuntimeError("OpenCTI query rejected")
        if self.reject_full and "AttackPattern" in fields:
            raise RuntimeError("OpenCTI query rejected")
        if self.reject_rich and "Malware" in fields:
            raise RuntimeError("OpenCTI query rejected")

        def ok(rel):
            for r in rule_list:
                key = r["key"][0]
                values, op = r["values"], r["operator"]
                if key == "toTypes" and (rel["to"].get("entity_type") not in values):
                    return False
                if key == "fromTypes" and (rel["from"].get("entity_type") not in values):
                    return False
                if key == "fromOrToId" and values[0] not in (rel["from"].get("id"), rel["to"].get("id")):
                    return False
                if key == "fromId" and rel["from"].get("id") != values[0]:
                    return False
                if key == "toId" and rel["to"].get("id") != values[0]:
                    return False
                if key == "created_at":
                    if op == "gte" and not rel["created_at"] >= values[0]:
                        return False
                    if op == "lte" and not rel["created_at"] <= values[0]:
                        return False
            return True
        yield from (rel for rel in self.relationships if ok(rel))

    def query(self, query, variables=None):
        if "stixCoreRelationshipsDistribution" in query:
            if self.reject_distribution:
                raise RuntimeError("OpenCTI query rejected")
            counts = {}
            for rel in self.relationships:
                if not (variables["s"] <= rel["created_at"] <= variables["e"]):
                    continue
                for side in ("to", "from"):
                    node = rel[side]
                    if node.get("entity_type") == "Vulnerability":
                        slot = counts.setdefault(node["id"], [node, 0])
                        slot[1] += 1
            return {"stixCoreRelationshipsDistribution": [
                {"label": n["id"], "value": c, "entity": n} for n, c in counts.values()]}
        if "report(id" in query:
            if self.reject_report_objects:
                raise RuntimeError("OpenCTI query rejected")
            nodes = self.report_objects.get((variables or {}).get("id"), [])
            return {"report": {"objects": {"edges": [{"node": n} for n in nodes]}}}
        return super().query(query, variables)
