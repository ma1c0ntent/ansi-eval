"""Write a STIG Viewer 3 checklist (.cklb, JSON) from an Ansible STIG run.

JSON counterpart of stig_xml.py. Every rule in the XCCDF benchmark is written
to the checklist; rules with a matching task get a status from the task result:

  task changed or failed     -> open
  task ok and not changed    -> not_a_finding
  no matching task           -> not_reviewed

A task matches a rule when its name contains ``stigrule_<number>`` (the same
convention as stig_xml.py) or the group id ``V-<number>``.

One .cklb is written per host. Settings, highest priority first:

  1. environment: STIG_PATH, CKLB_DIR
  2. facts set by the role: stig_cklb_stig_path, stig_cklb_dir, e.g.
       - ansible.builtin.set_fact:
           stig_cklb_stig_path: "{{ role_path }}/files/<benchmark>-xccdf.xml"
           stig_cklb_dir: "{{ role_path }}/files/checklists"
  3. ansible.cfg: [callback_stig_cklb] stig_path / cklb_dir
  4. defaults: first .xml under a "files" directory below the current
     directory; a new temporary directory for output
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = """
    name: stig_cklb
    type: aggregate
    short_description: Write a STIG Viewer 3 checklist (.cklb) per host
    description:
      - Maps tasks named stigrule_<number> or V-<number> to STIG rules and
        writes a .cklb checklist with their status.
    requirements:
      - enable in configuration (callbacks_enabled)
    options:
      stig_path:
        description: Path to the XCCDF benchmark XML.
        env:
          - name: STIG_PATH
        ini:
          - section: callback_stig_cklb
            key: stig_path
        type: path
      cklb_dir:
        description: Directory the .cklb files are written to.
        env:
          - name: CKLB_DIR
        ini:
          - section: callback_stig_cklb
            key: cklb_dir
        type: path
"""

import json
import os
import re
import tempfile
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from ansible.plugins.callback import CallbackBase

XCCDF_NS = "{http://checklists.nist.gov/xccdf/1.1}"
DC_NS = "{http://purl.org/dc/elements/1.1/}"
CCI_SYSTEM = "http://cyber.mil/cci"
LEGACY_SYSTEM = "http://cyber.mil/legacy"

TASK_ID_RE = re.compile(r"(?:stigrule_|V-)(?P<id>\d+)")

# Sub-elements of the escaped XML inside each Rule's <description>.
DESCRIPTION_FIELDS = {
    "discussion": "VulnDiscussion",
    "false_positives": "FalsePositives",
    "false_negatives": "FalseNegatives",
    "documentable": "Documentable",
    "mitigations": "Mitigations",
    "security_override_guidance": "SeverityOverrideGuidance",
    "potential_impacts": "PotentialImpacts",
    "third_party_tools": "ThirdPartyTools",
    "mitigation_control": "MitigationControl",
    "responsibility": "Responsibility",
    "ia_controls": "IAControls",
}


def _text(elem, path):
    found = elem.find(path)
    return (found.text or "") if found is not None else ""


def _description_field(description, tag):
    m = re.search(r"<{0}>(.*?)</{0}>".format(tag), description, re.DOTALL)
    return m.group(1) if m else ""


FINDING_LABELS = {"open": "OPEN", "not_a_finding": "NOT A FINDING"}


def _evidence(result, detail):
    """The task's own output: debug/assert msg, or command stdout/stderr."""
    res = result._result
    parts = []
    msg = res.get("msg")
    if isinstance(msg, list):
        msg = "\n".join(str(m) for m in msg)
    if msg:
        parts.append(str(msg).strip())
    for key in ("stdout", "stderr"):
        if res.get(key):
            parts.append(res[key].strip())
    if not parts:
        parts.append("Task '{}' returned {}.".format(result._task.get_name(), detail))
    elif detail.startswith("failed"):
        parts.insert(0, "Task '{}' failed:".format(result._task.get_name()))
    return "\n".join(parts)


def _finding_details(res):
    """Evaluate-STIG style: result header, separator, then the evidence."""
    if not res:
        return ""
    header = "Ansible{} found this to be {} on {}:".format(
        " ({})".format(res["role"]) if res.get("role") else "",
        FINDING_LABELS[res["status"]],
        res["time"],
    )
    return "\n".join([header, "-" * len(header)] + res["details"])


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "stig_cklb"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self):
        super(CallbackModule, self).__init__()
        # host -> {group number: {"status": ..., "details": [...]}}
        self.results = {}
        # host -> target_data overrides gathered from facts
        self.targets = {}
        # host -> {"stig_path": ..., "cklb_dir": ...} set by the role
        self.settings = {}
        # stig path -> parsed benchmark
        self._benchmarks = {}

    def set_options(self, task_keys=None, var_options=None, direct=None):
        # Called by Ansible after __init__ with ansible.cfg / env settings.
        super(CallbackModule, self).set_options(
            task_keys=task_keys, var_options=var_options, direct=direct
        )
        # ansible.cfg (or env) values; role facts override these per host.
        self.cfg_stig_path = self.get_option("stig_path")
        self.cfg_cklb_dir = self.get_option("cklb_dir")
        self._tmp_dir = None

    def _setting(self, host, key, env, cfg_value):
        return (
            os.environ.get(env)
            or self.settings.get(host, {}).get(key)
            or cfg_value
        )

    def _display_name(self, host):
        """Host name from gathered facts, falling back to the inventory name."""
        return self.targets.get(host, {}).get("host_name") or host

    @staticmethod
    def _version_label(bench):
        """V<version>R<release>, e.g. V2R10, from the benchmark's release info."""
        m = re.search(r"Release:\s*(\d+)", bench["release_info"])
        release = m.group(1) if m else "0"
        return "V{}R{}".format(bench["version"] or "0", release)

    def _benchmark(self, path):
        if path not in self._benchmarks:
            self._benchmarks[path] = self._parse_benchmark(path)
        return self._benchmarks[path]

    # ----------------------------------------------------------------- input

    @staticmethod
    def _find_stig():
        for dirpath, _dirs, files in os.walk(os.path.abspath(".")):
            if os.path.sep + "files" not in dirpath:
                continue
            for name in sorted(files):
                if name.endswith(".xml"):
                    return os.path.join(dirpath, name)
        raise RuntimeError("stig_cklb: no XCCDF file found; set STIG_PATH")

    @staticmethod
    def _parse_benchmark(path):
        root = ET.parse(path).getroot()
        bench = {
            "stig_id": root.get("id", ""),
            "title": _text(root, XCCDF_NS + "title"),
            "version": _text(root, XCCDF_NS + "version"),
            "release_info": "",
            "reference_identifier": "",
            "rules": [],
        }
        for pt in root.findall(XCCDF_NS + "plain-text"):
            if pt.get("id") == "release-info":
                bench["release_info"] = pt.text or ""

        for group in root.findall(XCCDF_NS + "Group"):
            rule = group.find(XCCDF_NS + "Rule")
            if rule is None:
                continue
            description = _text(rule, XCCDF_NS + "description")
            ref_id = _text(rule, XCCDF_NS + "reference/" + DC_NS + "identifier")
            if ref_id and not bench["reference_identifier"]:
                bench["reference_identifier"] = ref_id
            check = rule.find(XCCDF_NS + "check")
            ccr = check.find(XCCDF_NS + "check-content-ref") if check is not None else None
            idents = rule.findall(XCCDF_NS + "ident")
            entry = {
                "group_id": group.get("id"),
                "group_title": _text(group, XCCDF_NS + "title"),
                "group_description": _text(group, XCCDF_NS + "description"),
                "rule_id": rule.get("id"),
                "weight": rule.get("weight", "10.0"),
                "severity": rule.get("severity", "medium"),
                "rule_version": _text(rule, XCCDF_NS + "version"),
                "rule_title": _text(rule, XCCDF_NS + "title"),
                "fix_text": _text(rule, XCCDF_NS + "fixtext"),
                "check_content": _text(check, XCCDF_NS + "check-content") if check is not None else "",
                "check_content_ref": {
                    "href": ccr.get("href", "") if ccr is not None else "",
                    "name": ccr.get("name", "") if ccr is not None else "",
                },
                "ccis": [i.text for i in idents if i.get("system") == CCI_SYSTEM],
                "legacy_ids": [i.text for i in idents if i.get("system") == LEGACY_SYSTEM],
            }
            for key, tag in DESCRIPTION_FIELDS.items():
                entry[key] = _description_field(description, tag)
            bench["rules"].append(entry)
        return bench

    # ------------------------------------------------------------- recording

    def _record(self, result, status, detail):
        m = TASK_ID_RE.search(result._task.get_name())
        if not m:
            return
        host = result._host.get_name()
        rec = self.results.setdefault(host, {}).setdefault(
            m.group("id"), {"status": "not_a_finding", "details": [], "role": ""}
        )
        # Any open result for a rule keeps the rule open.
        if status == "open":
            rec["status"] = "open"
        role = getattr(result._task, "_role", None)
        if role is not None:
            rec["role"] = role.get_name()
        rec["details"].append(_evidence(result, detail))
        rec["time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _capture_facts(self, result):
        facts = result._result.get("ansible_facts") or {}
        if not facts:
            return
        host_settings = self.settings.setdefault(result._host.get_name(), {})
        for key, fact in (("stig_path", "stig_cklb_stig_path"), ("cklb_dir", "stig_cklb_dir")):
            if facts.get(fact):
                host_settings[key] = facts[fact]
        target = self.targets.setdefault(result._host.get_name(), {})
        ipv4 = facts.get("ansible_default_ipv4") or {}
        for key, value in (
            ("host_name", facts.get("ansible_hostname")),
            ("fqdn", facts.get("ansible_fqdn")),
            ("ip_address", ipv4.get("address")),
            ("mac_address", ipv4.get("macaddress")),
        ):
            if value:
                target[key] = value

    def v2_runner_on_ok(self, result):
        self._capture_facts(result)
        if result.is_changed():
            self._record(result, "open", "changed")
        else:
            self._record(result, "not_a_finding", "ok")

    def v2_runner_on_failed(self, result, ignore_errors=False):
        msg = result._result.get("msg", "")
        self._record(result, "open", "failed ({})".format(msg) if msg else "failed")

    # ---------------------------------------------------------------- output

    def _build_checklist(self, bench, host, host_results):
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        stig_uuid = str(uuid.uuid4())
        rules = []
        for r in bench["rules"]:
            number = r["group_id"].split("-", 1)[-1]
            res = host_results.get(number)
            rules.append({
                "uuid": str(uuid.uuid4()),
                "stig_uuid": stig_uuid,
                "target_key": None,
                "stig_ref": None,
                "group_id": r["group_id"],
                "rule_id": r["rule_id"],
                "rule_id_src": r["rule_id"],
                "weight": r["weight"],
                "classification": "UNCLASSIFIED",
                "severity": r["severity"],
                "rule_version": r["rule_version"],
                "group_title": r["group_title"],
                "rule_title": r["rule_title"],
                "fix_text": r["fix_text"],
                "false_positives": r["false_positives"],
                "false_negatives": r["false_negatives"],
                "discussion": r["discussion"],
                "check_content": r["check_content"],
                "documentable": r["documentable"],
                "mitigations": r["mitigations"],
                "potential_impacts": r["potential_impacts"],
                "third_party_tools": r["third_party_tools"],
                "mitigation_control": r["mitigation_control"],
                "responsibility": r["responsibility"],
                "security_override_guidance": r["security_override_guidance"],
                "ia_controls": r["ia_controls"],
                "check_content_ref": r["check_content_ref"],
                "legacy_ids": r["legacy_ids"],
                "ccis": r["ccis"],
                "group_tree": [{
                    "id": r["group_id"],
                    "title": r["group_title"],
                    "description": r["group_description"],
                }],
                "createdAt": now,
                "updatedAt": now,
                "STIGUuid": stig_uuid,
                "status": res["status"] if res else "not_reviewed",
                "overrides": {},
                "comments": "",
                "finding_details": _finding_details(res),
            })

        target = {
            "target_type": "Computing",
            "host_name": host,
            "ip_address": "",
            "mac_address": "",
            "fqdn": "",
            "comments": "",
            "role": "None",
            "is_web_database": False,
            "technology_area": "",
            "web_db_site": "",
            "web_db_instance": "",
        }
        target.update(self.targets.get(host, {}))

        return {
            "title": "{} - {} {}".format(
                self._display_name(host), bench["stig_id"], self._version_label(bench)
            ),
            "id": str(uuid.uuid4()),
            "active": False,
            "mode": 1,
            "has_path": True,
            "target_data": target,
            "stigs": [{
                "stig_name": bench["title"],
                "display_name": bench["title"],
                "stig_id": bench["stig_id"],
                "release_info": bench["release_info"],
                "version": bench["version"],
                "uuid": stig_uuid,
                "reference_identifier": bench["reference_identifier"],
                "size": len(rules),
                "rules": rules,
            }],
            "cklb_version": "1.0",
        }

    def v2_playbook_on_stats(self, stats):
        hosts = sorted(set(stats.processed) | set(self.results))
        for host in hosts:
            host_results = self.results.get(host, {})
            stig_path = (
                self._setting(host, "stig_path", "STIG_PATH", self.cfg_stig_path)
                or self._find_stig()
            )
            cklb_dir = self._setting(host, "cklb_dir", "CKLB_DIR", self.cfg_cklb_dir)
            if not cklb_dir:
                self._tmp_dir = self._tmp_dir or tempfile.mkdtemp()
                cklb_dir = self._tmp_dir
            if not os.path.isdir(cklb_dir):
                os.makedirs(cklb_dir)
            bench = self._benchmark(stig_path)
            self._display.display("Using STIG_PATH: {}".format(stig_path))
            # <hostname>_<STIG id>_<VxRy>_<scan date>.cklb
            path = os.path.join(
                cklb_dir,
                "{}_{}_{}_{}.cklb".format(
                    self._display_name(host),
                    bench["stig_id"],
                    self._version_label(bench),
                    datetime.now().strftime("%Y%m%d"),
                ),
            )
            with open(path, "w") as f:
                json.dump(self._build_checklist(bench, host, host_results), f, indent=2)
            opened = sum(1 for r in host_results.values() if r["status"] == "open")
            self._display.display(
                "Wrote {} ({} reviewed, {} open)".format(path, len(host_results), opened)
            )
