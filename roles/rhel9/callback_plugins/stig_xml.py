"""Write a STIG Viewer 2 checklist (.ckl, XML) from an Ansible STIG run.

XML counterpart of stig_cklb.py, using the same task-to-rule matching and
settings. Every rule in the XCCDF benchmark is written to the checklist; rules
with a matching task get a status from the task result:

  task changed or failed     -> Open
  task ok and not changed    -> NotAFinding
  no matching task           -> Not_Reviewed

A task matches a rule when its name contains ``stigrule_<number>`` or the group
id ``V-<number>``.

One file is written per host, named
<hostname>_<STIG id>_<VxRy>_<scan date>.ckl.

Settings, highest priority first:

  1. environment: STIG_PATH, CKL_DIR
  2. facts set by the role: stig_cklb_stig_path, stig_cklb_dir (shared with
     stig_cklb, so both checklists land in the same directory)
  3. ansible.cfg: [callback_stig_xml] stig_path / ckl_dir
  4. defaults: first .xml under a "files" directory below the current
     directory; a new temporary directory for output
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = """
    name: stig_xml
    type: aggregate
    short_description: Write a STIG Viewer 2 checklist (.ckl) per host
    description:
      - Maps tasks named stigrule_<number> or V-<number> to STIG rules and
        writes a .ckl checklist with their status.
    requirements:
      - enable in configuration (callbacks_enabled)
    options:
      stig_path:
        description: Path to the XCCDF benchmark XML.
        env:
          - name: STIG_PATH
        ini:
          - section: callback_stig_xml
            key: stig_path
        type: path
      ckl_dir:
        description: Directory the .ckl files are written to.
        env:
          - name: CKL_DIR
        ini:
          - section: callback_stig_xml
            key: ckl_dir
        type: path
"""

import os
import platform
import re
import tempfile
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime

from ansible.plugins.callback import CallbackBase

XCCDF_NS = "{http://checklists.nist.gov/xccdf/1.1}"
DC_NS = "{http://purl.org/dc/elements/1.1/}"
CCI_SYSTEM = "http://cyber.mil/cci"
LEGACY_SYSTEM = "http://cyber.mil/legacy"

TASK_ID_RE = re.compile(r"(?:stigrule_|V-)(?P<id>\d+)")

# CKL STIG_DATA attribute -> tag inside the escaped XML of each Rule's <description>.
DESCRIPTION_FIELDS = (
    ("Vuln_Discuss", "VulnDiscussion"),
    ("IA_Controls", "IAControls"),
    ("False_Positives", "FalsePositives"),
    ("False_Negatives", "FalseNegatives"),
    ("Documentable", "Documentable"),
    ("Mitigations", "Mitigations"),
    ("Potential_Impact", "PotentialImpacts"),
    ("Third_Party_Tools", "ThirdPartyTools"),
    ("Mitigation_Control", "MitigationControl"),
    ("Responsibility", "Responsibility"),
    ("Security_Override_Guidance", "SeverityOverrideGuidance"),
)

STATUS = {"open": "Open", "not_a_finding": "NotAFinding"}


def _text(elem, path):
    if elem is None:
        return ""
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


def _sub(parent, tag, text=""):
    el = ET.SubElement(parent, tag)
    el.text = text
    return el


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "stig_xml"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self):
        super(CallbackModule, self).__init__()
        # host -> {group number: {"status": ..., "details": [...]}}
        self.results = {}
        # host -> asset data gathered from facts
        self.targets = {}
        # host -> {"stig_path": ..., "ckl_dir": ...} set by the role
        self.settings = {}
        # stig path -> parsed benchmark
        self._benchmarks = {}

    def set_options(self, task_keys=None, var_options=None, direct=None):
        super(CallbackModule, self).set_options(
            task_keys=task_keys, var_options=var_options, direct=direct
        )
        self.cfg_stig_path = self.get_option("stig_path")
        self.cfg_ckl_dir = self.get_option("ckl_dir")
        self._tmp_dir = None

    # ----------------------------------------------------------------- input

    @staticmethod
    def _find_stig():
        for dirpath, _dirs, files in os.walk(os.path.abspath(".")):
            if os.path.sep + "files" not in dirpath:
                continue
            for name in sorted(files):
                if name.endswith(".xml"):
                    return os.path.join(dirpath, name)
        raise RuntimeError("stig_xml: no XCCDF file found; set STIG_PATH")

    @staticmethod
    def _parse_benchmark(path):
        root = ET.parse(path).getroot()
        bench = {
            "stig_id": root.get("id", ""),
            "title": _text(root, XCCDF_NS + "title"),
            "description": _text(root, XCCDF_NS + "description"),
            "version": _text(root, XCCDF_NS + "version"),
            "filename": os.path.basename(path),
            "release_info": "",
            "notice": "",
            "source": _text(root, XCCDF_NS + "reference/" + DC_NS + "source"),
            "reference_identifier": "",
            "rules": [],
        }
        for pt in root.findall(XCCDF_NS + "plain-text"):
            if pt.get("id") == "release-info":
                bench["release_info"] = pt.text or ""
        notice = root.find(XCCDF_NS + "notice")
        if notice is not None:
            bench["notice"] = notice.get("id", "")
        m = re.search(r"Release:\s*(\d+)", bench["release_info"])
        bench["version_label"] = "V{}R{}".format(
            bench["version"] or "0", m.group(1) if m else "0"
        )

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
                "Vuln_Num": group.get("id"),
                "Severity": rule.get("severity", "medium"),
                "Group_Title": _text(group, XCCDF_NS + "title"),
                "Rule_ID": rule.get("id"),
                "Rule_Ver": _text(rule, XCCDF_NS + "version"),
                "Rule_Title": _text(rule, XCCDF_NS + "title"),
                "Check_Content": _text(check, XCCDF_NS + "check-content"),
                "Fix_Text": _text(rule, XCCDF_NS + "fixtext"),
                "Check_Content_Ref": ccr.get("name", "") if ccr is not None else "",
                "Weight": rule.get("weight", "10.0"),
                "ccis": [i.text for i in idents if i.get("system") == CCI_SYSTEM],
                "legacy_ids": [i.text for i in idents if i.get("system") == LEGACY_SYSTEM],
            }
            for key, tag in DESCRIPTION_FIELDS:
                entry[key] = _description_field(description, tag)
            bench["rules"].append(entry)
        return bench

    def _benchmark(self, path):
        if path not in self._benchmarks:
            self._benchmarks[path] = self._parse_benchmark(path)
        return self._benchmarks[path]

    def _setting(self, host, key, env, cfg_value):
        return (
            os.environ.get(env)
            or self.settings.get(host, {}).get(key)
            or cfg_value
        )

    def _display_name(self, host):
        """Host name from gathered facts, falling back to the inventory name."""
        name = self.targets.get(host, {}).get("host_name")
        if name:
            return name
        return platform.node() if host in ("localhost", "127.0.0.1") else host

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
        host = result._host.get_name()
        host_settings = self.settings.setdefault(host, {})
        for key, fact in (("stig_path", "stig_cklb_stig_path"), ("ckl_dir", "stig_cklb_dir")):
            if facts.get(fact):
                host_settings[key] = facts[fact]
        target = self.targets.setdefault(host, {})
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
        target = self.targets.get(host, {})
        stig_uuid = str(uuid.uuid4())
        stig_ref = "{} :: Version {}, {}".format(
            bench["title"], bench["version"], bench["release_info"]
        )

        checklist = ET.Element("CHECKLIST")
        asset = ET.SubElement(checklist, "ASSET")
        for tag, text in (
            ("ROLE", "None"),
            ("ASSET_TYPE", "Computing"),
            ("MARKING", "CUI"),
            ("HOST_NAME", self._display_name(host)),
            ("HOST_IP", target.get("ip_address", "")),
            ("HOST_MAC", target.get("mac_address", "")),
            ("HOST_FQDN", target.get("fqdn", "")),
            ("TARGET_COMMENT", ""),
            ("TECH_AREA", ""),
            ("TARGET_KEY", bench["reference_identifier"]),
            ("WEB_OR_DATABASE", "false"),
            ("WEB_DB_SITE", ""),
            ("WEB_DB_INSTANCE", ""),
        ):
            _sub(asset, tag, text)

        istig = ET.SubElement(ET.SubElement(checklist, "STIGS"), "iSTIG")
        info = ET.SubElement(istig, "STIG_INFO")
        for name, data in (
            ("version", bench["version"]),
            ("classification", "UNCLASSIFIED"),
            ("customname", ""),
            ("stigid", bench["stig_id"]),
            ("description", bench["description"]),
            ("filename", bench["filename"]),
            ("releaseinfo", bench["release_info"]),
            ("title", bench["title"]),
            ("uuid", stig_uuid),
            ("notice", bench["notice"]),
            ("source", bench["source"]),
        ):
            si = ET.SubElement(info, "SI_DATA")
            _sub(si, "SID_NAME", name)
            if data:
                _sub(si, "SID_DATA", data)

        for r in bench["rules"]:
            vuln = ET.SubElement(istig, "VULN")
            attrs = [
                ("Vuln_Num", r["Vuln_Num"]),
                ("Severity", r["Severity"]),
                ("Group_Title", r["Group_Title"]),
                ("Rule_ID", r["Rule_ID"]),
                ("Rule_Ver", r["Rule_Ver"]),
                ("Rule_Title", r["Rule_Title"]),
                ("Vuln_Discuss", r["Vuln_Discuss"]),
                ("IA_Controls", r["IA_Controls"]),
                ("Check_Content", r["Check_Content"]),
                ("Fix_Text", r["Fix_Text"]),
                ("False_Positives", r["False_Positives"]),
                ("False_Negatives", r["False_Negatives"]),
                ("Documentable", r["Documentable"]),
                ("Mitigations", r["Mitigations"]),
                ("Potential_Impact", r["Potential_Impact"]),
                ("Third_Party_Tools", r["Third_Party_Tools"]),
                ("Mitigation_Control", r["Mitigation_Control"]),
                ("Responsibility", r["Responsibility"]),
                ("Security_Override_Guidance", r["Security_Override_Guidance"]),
                ("Check_Content_Ref", r["Check_Content_Ref"]),
                ("Weight", r["Weight"]),
                ("Class", "Unclass"),
                ("STIGRef", stig_ref),
                ("TargetKey", bench["reference_identifier"]),
                ("STIG_UUID", stig_uuid),
            ]
            attrs += [("LEGACY_ID", i) for i in r["legacy_ids"]]
            attrs += [("CCI_REF", c) for c in r["ccis"]]
            for name, data in attrs:
                sd = ET.SubElement(vuln, "STIG_DATA")
                _sub(sd, "VULN_ATTRIBUTE", name)
                _sub(sd, "ATTRIBUTE_DATA", data)

            res = host_results.get(r["Vuln_Num"].split("-", 1)[-1])
            _sub(vuln, "STATUS", STATUS[res["status"]] if res else "Not_Reviewed")
            _sub(vuln, "FINDING_DETAILS", _finding_details(res))
            _sub(vuln, "COMMENTS")
            _sub(vuln, "SEVERITY_OVERRIDE")
            _sub(vuln, "SEVERITY_JUSTIFICATION")

        ET.indent(checklist, space="\t")
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<!--DISA STIG Viewer :: 2.18-->\n"
            + ET.tostring(checklist, encoding="unicode")
            + "\n"
        )

    def v2_playbook_on_stats(self, stats):
        hosts = sorted(set(stats.processed) | set(self.results))
        for host in hosts:
            host_results = self.results.get(host, {})
            stig_path = (
                self._setting(host, "stig_path", "STIG_PATH", self.cfg_stig_path)
                or self._find_stig()
            )
            ckl_dir = self._setting(host, "ckl_dir", "CKL_DIR", self.cfg_ckl_dir)
            if not ckl_dir:
                self._tmp_dir = self._tmp_dir or tempfile.mkdtemp()
                ckl_dir = self._tmp_dir
            if not os.path.isdir(ckl_dir):
                os.makedirs(ckl_dir)
            bench = self._benchmark(stig_path)
            # <hostname>_<STIG id>_<VxRy>_<scan date>.ckl
            path = os.path.join(
                ckl_dir,
                "{}_{}_{}_{}.ckl".format(
                    self._display_name(host),
                    bench["stig_id"],
                    bench["version_label"],
                    datetime.now().strftime("%Y%m%d"),
                ),
            )
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._build_checklist(bench, host, host_results))
            opened = sum(1 for r in host_results.values() if r["status"] == "open")
            self._display.display(
                "Wrote {} ({} reviewed, {} open)".format(path, len(host_results), opened)
            )
