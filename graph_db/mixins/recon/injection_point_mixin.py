"""Injection Point Scan graph updates.

One session, in order:

(a) labels and test results on ``Parameter``, under an Endpoint recon already has.
    A hidden form field has no node yet: it is created with ``form_hidden``, which
    keeps it out of the partial runs that would send it.
(b) ``Endpoint.body_format``, the operations of a SOAP service, and how many POSTs the page
    received: MATCH, never MERGE.
(c) one :Vulnerability per finding, source="injection_point_scan".
(d) the unproven leads of the fields this scan tested to the end and found quiet are
    removed, and what recon had proven there by itself. The prune works per host, and one
    blocked page keeps its whole host.
(e) the links of every finding of this source that has none. A full scan deletes the
    nodes a finding hung from; a finding kept because its host was not reached again
    is not written again either, and would stay alone.

The id is identity only: page, field and family. The class, the engine, the proof and
the confidence change between runs, and an id that moved with them would lose its
triage state.
"""

from __future__ import annotations

import hashlib
from urllib.parse import urlparse

from graph_db.endpoint_paths import normalize_endpoint_path
from graph_db.node_filters.guards import GUARD_KEEP_CHECK

SOURCE = "injection_point_scan"
_BATCH = 1000

_FINDING_PROPS = (
    "name", "description", "severity", "needs_agent_confirmation", "confidence", "injection_class",
    "injection_engine", "injection_proof", "injection_payload", "injection_field", "injection_position",
    "injection_where", "injection_subtype", "evidence_snippet", "baseurl", "http_method",
)
#: Jev's reading of this run. Removed before it is set: a scan that did not ask must not
#: leave last month's opinion on a finding.
_JEV_PROPS = ("injection_jev_fetch", "injection_jev_source")
_JEV_SOURCE = "jev_classifier"
#: A Parameter can stand for a GET and a POST form of one page: the strongest is kept.
_RESULT_ORDER = ("skipped", "quiet", "blocked", "reacted")
#: Skips that say nothing about the field: they never replace a real answer.
_NOT_ASKED = ("budget", "stopped", "unreachable", "format_unknown", "ai_endpoint", "out_of_scope")


def _vuln_id(user_id: str, project_id: str, finding: dict) -> str:
    parts = (user_id, project_id, finding["baseurl"], normalize_endpoint_path(finding.get("path") or "/"),
             _method(finding), finding["injection_position"], finding["injection_field"],
             finding.get("injection_where") or "value", finding["family"])
    return "injection_point_" + hashlib.sha1("\x1f".join(parts).encode("utf-8")).hexdigest()[:24]


def _method(entry: dict) -> str:
    return str(entry.get("http_method") or entry.get("method") or "GET").upper()


def _chunks(rows: list):
    for start in range(0, len(rows), _BATCH):
        yield rows[start:start + _BATCH]


def _one_row_per_node(rows: list, positions: dict) -> list:
    """Rows of one Parameter become one row: every hint, the strongest result, and
    hidden only when every form hides it."""
    merged: dict = {}
    for i, row in enumerate(rows):
        row = {**row, "node_position": positions[i], "methods": [row["method"]]}
        key = (row["baseurl"], row["path"], row["name"], row["node_position"])
        have = merged.get(key)
        if have is None:
            merged[key] = row
            continue
        for name in ("hints", "hint_reasons", "methods"):
            have[name] = list(dict.fromkeys(have[name] + row[name]))
        have["hidden"] = have["hidden"] and row["hidden"]
        if row.get("result") and (not have.get("result") or _RESULT_ORDER.index(row["result"])
                                  > _RESULT_ORDER.index(have["result"])):
            have.update({k: row.get(k) for k in ("result", "reason", "tested_at", "jev_error", "jev_confidence")})
    return list(merged.values())


def _whole_nodes(rows: list):
    """Batches that never split the rows of one Parameter: a second batch would
    overwrite the labels the first one wrote."""
    groups: dict = {}
    for row in rows:
        groups.setdefault((row["baseurl"], row["path"], row["name"]), []).append(row)
    chunk: list = []
    for group in groups.values():
        if chunk and len(chunk) + len(group) > _BATCH:
            yield chunk
            chunk = []
        chunk += group
    if chunk:
        yield chunk


class InjectionPointMixin:
    def update_graph_from_injection_point_scan(self, recon_data: dict, user_id: str, project_id: str,
                                               partial: bool = False) -> dict:
        """Persist the scan: Parameter labels and results, Endpoint formats, Vulnerabilities.

        A partial run removes nothing, like every other partial run."""
        stats = {"parameters_labelled": 0, "vulnerabilities_created": 0, "findings_linked": 0,
                 "leads_removed": 0, "errors": []}
        data = recon_data.get("injection_point_scan") or {}
        if not data:
            return stats
        with self.driver.session() as session:
            steps = (
                ("fields", lambda: self._write_injection_fields(session, data, stats, user_id, project_id)),
                ("endpoints", lambda: self._write_injection_endpoints(session, data, user_id, project_id)),
                ("services", lambda: self._write_soap_operations(session, data, user_id, project_id)),
                ("posts", lambda: self._write_injection_posts(session, data, stats, user_id, project_id, partial)),
                ("findings", lambda: self._write_injection_findings(session, data, stats, user_id, project_id)),
                ("quiet leads", lambda: partial or self._drop_quiet_leads(session, data, stats, user_id, project_id)),
                ("links", lambda: self._link_injection_findings(session, stats, user_id, project_id)),
            )
            for name, step in steps:
                try:
                    step()
                except Exception as e:  # noqa: BLE001 - one part never costs the others
                    stats["errors"].append(f"injection point {name} failed: {e}")
        if stats["vulnerabilities_created"] or stats["parameters_labelled"]:
            print(f"[+][graph-db] Created/updated {stats['vulnerabilities_created']} injection point "
                  f"finding(s), labelled {stats['parameters_labelled']} field(s)")
        if stats["errors"]:
            print(f"[!][graph-db] injection_point_scan: {len(stats['errors'])} error(s) during graph update")
        return stats

    def _write_injection_fields(self, session, data: dict, stats: dict, user_id: str, project_id: str) -> None:
        rows = []
        for entry in data.get("fields") or []:
            if not (isinstance(entry, dict) and entry.get("baseurl") and entry.get("name")
                    and entry.get("position") in ("query", "body")):
                continue
            rows.append({
                "baseurl": entry["baseurl"], "path": normalize_endpoint_path(entry.get("path") or "/"),
                "method": _method(entry), "position": entry["position"], "name": entry["name"],
                "type": entry.get("type") or "string", "category": entry.get("category") or "other",
                "hidden": entry.get("hidden") is True, "hints": list(entry.get("hints") or []),
                "hint_reasons": list(entry.get("hint_reasons") or []), "result": entry.get("result") or "",
                "reason": entry.get("reason") or "", "tested_at": entry.get("tested_at") or "",
                "jev_error": entry.get("jev_error"), "jev_confidence": entry.get("jev_error_confidence"),
            })
        for chunk in _whole_nodes(rows):
            for i, row in enumerate(chunk):
                row["i"] = i
            # resource_enum files the fields of a GET form under `body`: that node is
            # used, never a second one beside it.
            found = session.run(
                """
                UNWIND $rows AS r
                MATCH (e:Endpoint {path: r.path, method: r.method, baseurl: r.baseurl,
                                   user_id: $user_id, project_id: $project_id})
                OPTIONAL MATCH (q:Parameter {name: r.name, position: r.position, endpoint_path: r.path,
                                             baseurl: r.baseurl, user_id: $user_id, project_id: $project_id})
                OPTIONAL MATCH (b:Parameter {name: r.name, position: 'body', endpoint_path: r.path,
                                             baseurl: r.baseurl, user_id: $user_id, project_id: $project_id})
                RETURN r.i AS i, CASE WHEN q IS NULL AND b IS NOT NULL AND r.method = 'GET'
                                      THEN 'body' ELSE r.position END AS position
                """,
                rows=chunk, user_id=user_id, project_id=project_id,
            )
            positions = {record["i"]: record["position"] for record in found}
            nodes = _one_row_per_node([r for r in chunk if r["i"] in positions],
                                      [positions[r["i"]] for r in chunk if r["i"] in positions])
            if not nodes:
                continue
            session.run(
                """
                UNWIND $rows AS r
                MERGE (p:Parameter {name: r.name, position: r.node_position, endpoint_path: r.path,
                                    baseurl: r.baseurl, user_id: $user_id, project_id: $project_id})
                  ON CREATE SET p.source = $source, p.type = r.type, p.category = r.category,
                                p.form_hidden = CASE WHEN r.hidden THEN true ELSE null END
                SET p.injection_hints = CASE WHEN size(r.hints) > 0 THEN r.hints ELSE null END,
                    p.injection_hint_reasons = CASE WHEN size(r.hint_reasons) > 0 THEN r.hint_reasons ELSE null END,
                    p.form_hidden = CASE WHEN r.hidden THEN p.form_hidden ELSE null END,
                    p.updated_at = datetime()
                WITH r, p
                UNWIND r.methods AS method
                MATCH (e:Endpoint {path: r.path, method: method, baseurl: r.baseurl,
                                   user_id: $user_id, project_id: $project_id})
                MERGE (e)-[:HAS_PARAMETER]->(p)
                """,
                rows=nodes, source=SOURCE, user_id=user_id, project_id=project_id,
            )
            stats["parameters_labelled"] += len(nodes)
            results = [r for r in nodes if r["result"]]
            if results:
                session.run(
                    """
                    UNWIND $rows AS r
                    MATCH (p:Parameter {name: r.name, position: r.node_position, endpoint_path: r.path,
                                        baseurl: r.baseurl, user_id: $user_id, project_id: $project_id})
                    WHERE NOT (r.result = 'skipped' AND r.reason IN $not_asked
                               AND coalesce(p.injection_result, '') IN ['quiet', 'reacted', 'blocked'])
                    SET p.injection_result = r.result, p.injection_tested_at = r.tested_at,
                        p.injection_reason = CASE WHEN r.reason = '' THEN null ELSE r.reason END,
                        p.injection_jev_error = r.jev_error,
                        p.injection_jev_error_confidence = r.jev_confidence,
                        p.injection_jev_source = CASE WHEN r.jev_error IS NULL THEN null ELSE $jev_source END
                    """,
                    rows=results, not_asked=list(_NOT_ASKED), jev_source=_JEV_SOURCE,
                    user_id=user_id, project_id=project_id,
                )

    def _write_injection_endpoints(self, session, data: dict, user_id: str, project_id: str) -> None:
        rows = [{"baseurl": e["baseurl"], "path": normalize_endpoint_path(e.get("path") or "/"),
                 "method": _method(e), "changes_state": e.get("changes_state"),
                 "body_format": e["body_format"] if e.get("body_format") in ("json", "form") else None}
                for e in data.get("endpoints") or [] if isinstance(e, dict) and e.get("baseurl")]
        for chunk in _chunks(rows):
            session.run(
                """
                UNWIND $rows AS r
                MATCH (e:Endpoint {path: r.path, method: r.method, baseurl: r.baseurl,
                                   user_id: $user_id, project_id: $project_id})
                SET e.body_format = coalesce(r.body_format, e.body_format),
                    e.form_changes_state = coalesce(r.changes_state, e.form_changes_state)
                """,
                rows=chunk, user_id=user_id, project_id=project_id,
            )

    def _write_soap_operations(self, session, data: dict, user_id: str, project_id: str) -> None:
        """On the page's Endpoint of any method: a service is described with GET and called with POST."""
        rows = [{"baseurl": s["baseurl"], "path": normalize_endpoint_path(s.get("path") or "/"),
                 "operations": list(s["operations"])}
                for s in data.get("services") or []
                if isinstance(s, dict) and s.get("baseurl") and s.get("operations")]
        for chunk in _chunks(rows):
            session.run(
                """
                UNWIND $rows AS r
                MATCH (e:Endpoint {path: r.path, baseurl: r.baseurl, user_id: $user_id, project_id: $project_id})
                SET e.soap_operations = r.operations
                """,
                rows=chunk, user_id=user_id, project_id=project_id,
            )

    def _write_injection_posts(self, session, data: dict, stats: dict, user_id: str, project_id: str,
                               partial: bool) -> None:
        """What the target's owner may have to clean up. A partial run adds to the count
        of the runs before it."""
        pages: dict = {}
        for post in data.get("posts") or []:
            key = (post["baseurl"], normalize_endpoint_path(post.get("path") or "/"))
            have = pages.setdefault(key, {"baseurl": key[0], "path": key[1], "sent": 0,
                                          "first_at": post["first_at"], "last_at": post["last_at"]})
            have["sent"] += int(post["posts_sent"])
            have["first_at"] = min(have["first_at"], post["first_at"])
            have["last_at"] = max(have["last_at"], post["last_at"])
        for chunk in _chunks(list(pages.values())):
            record = session.run(
                """
                UNWIND $rows AS r
                MATCH (e:Endpoint {path: r.path, method: 'POST', baseurl: r.baseurl,
                                   user_id: $user_id, project_id: $project_id})
                WITH r, e, $partial AND e.injection_posts_sent IS NOT NULL AS add
                SET e.injection_posts_sent = r.sent + CASE WHEN add THEN e.injection_posts_sent ELSE 0 END,
                    e.injection_posts_first_at = CASE WHEN add THEN e.injection_posts_first_at ELSE r.first_at END,
                    e.injection_posts_last_at = r.last_at
                RETURN count(e) AS written
                """,
                rows=chunk, partial=partial, user_id=user_id, project_id=project_id,
            ).single()
            missing = len(chunk) - int((record["written"] if record else 0) or 0)
            if missing > 0:
                stats["errors"].append(f"{missing} page(s) that received a POST are not in the graph")

    def _write_injection_findings(self, session, data: dict, stats: dict, user_id: str, project_id: str) -> None:
        for finding in data.get("findings") or []:
            try:
                path = normalize_endpoint_path(finding.get("path") or "/")
                baseurl = finding["baseurl"]
                props = {k: finding[k] for k in _FINDING_PROPS if finding.get(k) is not None}
                props.update({
                    "type": finding["injection_class"], "category": finding["injection_class"],
                    "path": path, "http_method": _method(finding),
                    "matched_at": baseurl.rstrip("/") + path,
                    "host": urlparse(baseurl).hostname or "",
                    "is_dast_finding": False,
                })
                session.run(
                    """
                    MERGE (v:Vulnerability {id: $vuln_id, user_id: $user_id, project_id: $project_id})
                      ON CREATE SET v.source = $source, v.created_at = datetime()
                    REMOVE v.injection_jev_fetch, v.injection_jev_source
                    SET v += $props, v += $jev_props, v.updated_at = datetime()
                    """,
                    vuln_id=_vuln_id(user_id, project_id, finding), props=props, source=SOURCE,
                    jev_props={k: finding[k] for k in _JEV_PROPS if finding.get(k) is not None},
                    user_id=user_id, project_id=project_id,
                )
                stats["vulnerabilities_created"] += 1
            except Exception as e:  # noqa: BLE001 - one bad finding never fails the batch
                stats["errors"].append(f"injection point finding failed: {e}")

    def _drop_quiet_leads(self, session, data: dict, stats: dict, user_id: str, project_id: str) -> None:
        """The keep rules are the prune's own (prune_unseen_findings)."""
        results: dict = {}
        for entry in data.get("fields") or []:
            if isinstance(entry, dict) and entry.get("baseurl") and entry.get("name") and entry.get("result"):
                key = (entry["baseurl"], normalize_endpoint_path(entry.get("path") or "/"), _method(entry),
                       entry.get("position"), entry["name"])
                results.setdefault(key, set()).add(entry["result"])
        # A link and a form can lead to one field: both must be quiet.
        rows = [{"baseurl": b, "path": p, "method": m, "position": pos, "name": n}
                for (b, p, m, pos, n), seen in results.items() if seen == {"quiet"}]
        written = [_vuln_id(user_id, project_id, f) for f in data.get("findings") or []
                   if isinstance(f, dict) and f.get("baseurl") and f.get("injection_field") and f.get("family")]
        for chunk in _chunks(rows):
            record = session.run(
                f"""
                UNWIND $rows AS r
                MATCH (n:Vulnerability {{source: $source, baseurl: r.baseurl, path: r.path, http_method: r.method,
                                        injection_field: r.name, injection_position: r.position,
                                        user_id: $user_id, project_id: $project_id}})
                WHERE (n.needs_agent_confirmation = true OR n.injection_class IN ['open_redirect', 'verbose_error'])
                  AND n.injection_class <> 'ssrf' AND NOT n.id IN $written
                // The lock before `keep` is read, for the reason given in prune_unseen_findings.
                SET n._prune_lock = true
                REMOVE n._prune_lock
                WITH n, ((n:Muted AND NOT coalesce(n.muted_by, '') STARTS WITH 'rule:')
                         OR ({GUARD_KEEP_CHECK})) AS keep
                FOREACH (_ IN CASE WHEN keep THEN [1] ELSE [] END |
                  SET n.stale_since = coalesce(n.stale_since, datetime()))
                WITH collect(CASE WHEN keep THEN NULL ELSE n END) AS doomed
                FOREACH (d IN doomed | DETACH DELETE d)
                RETURN size(doomed) AS removed
                """,
                rows=chunk, written=written, source=SOURCE, user_id=user_id, project_id=project_id,
            ).single()
            stats["leads_removed"] += int((record["removed"] if record else 0) or 0)

    def relink_injection_findings(self, user_id: str, project_id: str) -> int:
        """For the end of a run that did not write this source. Returns the findings
        that got a page again."""
        stats = {"findings_linked": 0}
        with self.driver.session() as session:
            self._link_injection_findings(session, stats, user_id, project_id)
        return stats["findings_linked"]

    def _link_injection_findings(self, session, stats: dict, user_id: str, project_id: str) -> None:
        """Never touches ``updated_at``: the prune would read a finding as seen again."""
        record = session.run(
            """
            MATCH (v:Vulnerability {source: $source, user_id: $user_id, project_id: $project_id})
            WHERE NOT (:Endpoint)-[:HAS_VULNERABILITY]->(v) AND NOT (:BaseURL)-[:HAS_VULNERABILITY]->(v)
            OPTIONAL MATCH (e:Endpoint {path: v.path, method: v.http_method, baseurl: v.baseurl,
                                        user_id: $user_id, project_id: $project_id})
            OPTIONAL MATCH (bu:BaseURL {url: v.baseurl, user_id: $user_id, project_id: $project_id})
            FOREACH (_ IN CASE WHEN e IS NULL THEN [] ELSE [1] END | MERGE (e)-[:HAS_VULNERABILITY]->(v))
            FOREACH (_ IN CASE WHEN e IS NULL AND bu IS NOT NULL THEN [1] ELSE [] END
                     | MERGE (bu)-[:HAS_VULNERABILITY]->(v))
            RETURN count(CASE WHEN e IS NOT NULL OR bu IS NOT NULL THEN 1 END) AS linked
            """,
            source=SOURCE, user_id=user_id, project_id=project_id,
        ).single()
        stats["findings_linked"] = int((record["linked"] if record else 0) or 0)
        session.run(
            """
            MATCH (v:Vulnerability {source: $source, user_id: $user_id, project_id: $project_id})
            WHERE NOT (v)-[:AFFECTS_PARAMETER]->(:Parameter)
            OPTIONAL MATCH (own:Parameter {name: v.injection_field, position: v.injection_position,
                                           endpoint_path: v.path, baseurl: v.baseurl,
                                           user_id: $user_id, project_id: $project_id})
            OPTIONAL MATCH (form:Parameter {name: v.injection_field, position: 'body',
                                            endpoint_path: v.path, baseurl: v.baseurl,
                                            user_id: $user_id, project_id: $project_id})
            WHERE v.http_method = 'GET'
            WITH v, coalesce(own, form) AS p
            WHERE p IS NOT NULL
            MERGE (v)-[:AFFECTS_PARAMETER]->(p)
            """,
            source=SOURCE, user_id=user_id, project_id=project_id,
        )

    def link_injection_point_user_input(self, user_input_id: str, findings: list,
                                        user_id: str, project_id: str) -> int:
        """UserInput -[:PRODUCED]-> each finding, or the partial run deletes the node
        that records the URLs an operator typed. Returns the number of findings."""
        ids = sorted({_vuln_id(user_id, project_id, f) for f in findings})
        if not ids:
            return 0
        with self.driver.session() as session:
            session.run(
                """
                MATCH (ui:UserInput {id: $ui_id, user_id: $user_id, project_id: $project_id})
                UNWIND $ids AS vid
                MATCH (v:Vulnerability {id: vid, user_id: $user_id, project_id: $project_id})
                MERGE (ui)-[:PRODUCED]->(v)
                """,
                ui_id=user_input_id, ids=ids, user_id=user_id, project_id=project_id,
            )
        return len(ids)
