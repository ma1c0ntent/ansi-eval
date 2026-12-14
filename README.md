# ansi-eval

Ansible scanner and hardener for **DISA STIGs**. A scan checks each rule and
writes STIG Viewer checklists; a harden run applies fixes first and then scans,
so the checklists show the state the system ended up in.

Each operating system gets its own role, built from that STIG's XCCDF benchmark:

| Role | STIG | Status |
|---|---|---|
| `rhel9` | Red Hat Enterprise Linux 9, V2R10 | In progress |
| `rhel8` | Red Hat Enterprise Linux 8 | Planned |
| `rhel10` | Red Hat Enterprise Linux 10 | Planned |

The examples below use the `rhel9` role, the first one written. Other roles
follow the same layout and conventions with their own variable prefix
(`rhel8_...`, `rhel10_...`); see [Adding a role](#adding-a-role).

| Output | Format | Opens in |
|---|---|---|
| `.cklb` | JSON | STIG Viewer 3 |
| `.ckl`  | XML  | STIG Viewer 2 and 3 |

Both formats have been imported and tested in STIG Viewer 3.

## Quick start

```bash
# Scan: changes nothing, writes checklists
ansible-playbook scan.yml

# Preview what hardening would change
ansible-playbook harden.yml -K --check --diff

# Harden, then scan
ansible-playbook harden.yml -K
```

Checklists are written to `roles/<role>/files/checklists/` as
`<hostname>_<STIG id>_<version>_<YYYYMMDD>`, for example
`DESKTOP-3JPOTQF_RHEL_9_STIG_V2R10_20261213.cklb`. A second run on the same day
overwrites that day's file.

### Requirements

- ansible-core 2.20 (the version this was built and tested with)
- On each RPM-based target: the `python3-rpm` package, which `package_facts`
  needs. RHEL installs it by default; Fedora does not
  (`sudo dnf install python3-rpm`).
- Each role stops on hosts that don't run its operating system. The `rhel9`
  role also lets Fedora through, for development and testing only; results on
  Fedora don't count as STIG results.

## Repository layout

```
ansible.cfg                  inventory, enabled callbacks, plugin path
inventory/main.yml           hosts, grouped by OS (e.g. rhel9)
scan.yml                     entry point: <role>_stig_mode=scan
harden.yml                   entry point: <role>_stig_mode=harden, become: true
playbook.yml                 runs the role in whatever mode the variables set
roles/<role>/                one role per OS, e.g. roles/rhel9/
  callback_plugins/
    stig_cklb.py             writes .cklb (STIG Viewer 3)
    stig_xml.py              writes .ckl  (STIG Viewer 2)
  defaults/main/
    general.yml              role-wide settings (mode, paths, categories, skips)
    <category>.yml           rule settings for that category, when needed
  files/
    U_<STIG>_Manual-xccdf.xml   the DISA benchmark for this role
    checklists/              generated checklists
  tasks/
    main.yml                 setup, then hardening (harden mode), then checks
    <category>.yml           checks, one file per category
    harden/<category>.yml    fixes, mirroring the check files
```

## How a run works

Each role's `tasks/main.yml` runs, in order (variable names shown for
`rhel9`):

1. **OS check.** Stops unless the host runs the role's OS.
2. **Mode check.** `rhel9_stig_mode` must be `scan` or `harden`.
3. **Checklist settings.** Publishes `rhel9_stig_path` and `rhel9_cklb_dir` as
   facts for the callback plugins, so they read the right benchmark.
4. **Package facts.**
5. **Harden mode only:** includes `tasks/harden/<category>.yml` for each
   category, then refreshes package facts.
6. **Checks:** includes `tasks/<category>.yml` for each category. This always
   runs last.
7. **At the end of the play,** the callback plugins write one checklist per
   host, containing every rule in the benchmark.

### How results become checklist statuses

The plugins never run checks themselves. They watch task results and match a
task to a rule by its **name**: `stigrule_<number>` or `V-<number>` anywhere in
the name (for example `stigrule_257781 ...` matches V-257781).

| Matching task result | `.cklb` status | `.ckl` status |
|---|---|---|
| `changed` or `failed` | `open` | `Open` |
| `ok` (not changed) | `not_a_finding` | `NotAFinding` |
| no matching task (not written yet, or skipped) | `not_reviewed` | `Not_Reviewed` |

If several tasks match one rule, any `changed` or `failed` result makes it Open.

**Finding details** are built from the matching task's output (its `msg`, or
`stdout`/`stderr` for command tasks) under a header:

```
Ansible (rhel9) found this to be OPEN on 2026-12-13 21:38:28:
-------------------------------------------------------------
$ systemctl get-default
graphical.target

The default target is not multi-user.target and no ISSO approval for a graphical user interface is recorded.
```

The plugins also fill in the target's hostname, IP address, MAC address and FQDN
from gathered facts, and take the STIG title, version, release and rule text
from the benchmark file.

## Modes

| | `scan` (default) | `harden` |
|---|---|---|
| Changes the host | No | Yes |
| Runs `tasks/harden/` | No | Yes, before the checks |
| Writes checklists | Yes | Yes, after hardening |
| Entry point | `scan.yml` | `harden.yml` (needs `-K` or passwordless sudo) |

The mode can be set in three ways:

- **Entry playbook.** `scan.yml` and `harden.yml` set it as a play variable, which
  overrides inventory and `group_vars`.
- **Inventory.** Run `playbook.yml` and set `rhel9_stig_mode` in `group_vars` to
  choose the mode per group.
- **Command line.** `-e rhel9_stig_mode=...` overrides everything.

With `--check`, hardening is only simulated, so the checklist from that run
still reports the current state. Use `--check --diff` to preview changes, and
take the checklist from a real run.

`scan.yml` runs without root (`become: false`). Many checks will need root to
read their evidence (`/etc/shadow`, audit rules, `/boot`); switch it to
`become: true` once such rules are added.

## Configuration

All settings are role defaults, so inventory, `group_vars`, `host_vars` and `-e`
override them. Every role uses the same variables with its own name as the
prefix: `rhel9_stig_mode` in the `rhel9` role would be `rhel8_stig_mode` in a
`rhel8` role. The tables and examples here use `rhel9`.

### Role-wide (`defaults/main/general.yml`)

| Variable | Default | Purpose |
|---|---|---|
| `rhel9_stig_mode` | `scan` | `scan` or `harden` |
| `rhel9_stig_path` | `{{ role_path }}/files/U_RHEL_9_STIG_V2R10_Manual-xccdf.xml` | Benchmark the checklists are built from |
| `rhel9_cklb_dir` | `{{ role_path }}/files/checklists` | Where checklists are written |
| `rhel9_stig_categories` | all 17 categories | Categories to run, in order |
| `rhel9_stig_skip_categories` | `[]` | Categories to leave out, e.g. `["gui", "usb"]` |
| `rhel9_stig_skip_rules` | `[]` | Rules to leave out, by group ID, e.g. `["V-257837"]` |

Skipped rules and categories are reported as `not_reviewed` in the checklists.
See [Skipping rules and categories](#skipping-rules-and-categories) for examples.

### Per rule (`defaults/main/<category>.yml`)

Only rules that check against a site-specific value or exception have a
variable. Names follow `<role>_stigrule_<number>_<setting>`. In the `rhel9`
role:

| Variable | File | Default | Purpose |
|---|---|---|---|
| `rhel9_stigrule_257781_gui_approved` | `system.yml` | `true` | ISSO has approved a GUI, so a graphical default target is not a finding (and hardening leaves it alone). Set `false` for hosts without an approved GUI. |

### Skipping rules and categories

Both skip variables are **lists**: categories by name, rules by group ID
(`V-<number>`). A skipped category's check and hardening files are not
included at all; a skipped rule's tasks are skipped. Either way the rules show
as `not_reviewed` in the checklists.

**Command line, one category:**

```bash
ansible-playbook scan.yml -e '{"rhel9_stig_skip_categories": ["gui"]}'
```

**Command line, several categories:**

```bash
ansible-playbook scan.yml -e '{"rhel9_stig_skip_categories": ["gui", "usb", "audit"]}'
```

**Command line, several rules:**

```bash
ansible-playbook scan.yml -e '{"rhel9_stig_skip_rules": ["V-257781", "V-257837"]}'
```

**Command line, categories and rules together:**

```bash
ansible-playbook scan.yml -e '{"rhel9_stig_skip_categories": ["gui", "usb"], "rhel9_stig_skip_rules": ["V-257781", "V-257837"]}'
```

**Skips combined with harden mode** (skipped rules are neither fixed nor checked):

```bash
ansible-playbook harden.yml -K -e '{"rhel9_stig_skip_categories": ["audit"], "rhel9_stig_skip_rules": ["V-257781"]}'
```

**From a file**, handy for long or reused skip sets:

```yaml
# skips/workstations.yml
rhel9_stig_skip_categories:
  - gui
  - usb
rhel9_stig_skip_rules:
  - V-257781   # GUI default target: approved for workstations
  - V-257837   # X server package: approved for workstations
```

```bash
ansible-playbook scan.yml -e @skips/workstations.yml
```

**Per group in the inventory**, so every run uses them. `group_vars` and
`host_vars` go next to the inventory file (full example in
[Inventory examples](#inventory-examples-group_vars-and-host_vars)):

```yaml
# inventory/group_vars/rhel9.yml
rhel9_stig_skip_categories: [gui, usb]
rhel9_stig_skip_rules: [V-257837]
```

**Per host:**

```yaml
# inventory/host_vars/localhost.yml
rhel9_stig_skip_rules: [V-257837, V-257781]
```

How the different sources combine:

- **Lists replace, they don't merge.** A host with its own
  `rhel9_stig_skip_rules` in `host_vars` uses only that list; the group's list
  no longer applies to it. Repeat the group's entries in the host list if both
  should apply.
- **`-e` overrides everything,** including inventory. To run one scan with
  nothing skipped despite inventory settings:

  ```bash
  ansible-playbook scan.yml -e '{"rhel9_stig_skip_categories": [], "rhel9_stig_skip_rules": []}'
  ```

> **Don't use the `key=value` form for these variables.**
> `-e rhel9_stig_skip_categories=gui,usb` passes the text `"gui,usb"`, not a
> list. It appears to work because the role then matches names by substring,
> but that breaks as soon as one name is part of another:
> `-e rhel9_stig_skip_categories=filesystem` also skips `system`, because
> "system" is part of "filesystem". Always use the JSON form, a file, or
> inventory variables.

### Callback plugins

Both plugins are enabled with `callbacks_enabled` in `ansible.cfg`. **Only
`stig_cklb` is currently enabled.** To also write `.ckl` files:

```ini
callbacks_enabled = stig_cklb, stig_xml
```

Each plugin finds its settings in this order, first match wins:

| Priority | `stig_cklb` (.cklb) | `stig_xml` (.ckl) |
|---|---|---|
| 1. Environment | `STIG_PATH`, `CKLB_DIR` | `STIG_PATH`, `CKL_DIR` |
| 2. Role facts | `stig_cklb_stig_path`, `stig_cklb_dir` (both plugins) | same |
| 3. `ansible.cfg` | `[callback_stig_cklb]` `stig_path`, `cklb_dir` | `[callback_stig_xml]` `stig_path`, `ckl_dir` |
| 4. Fallback | first `.xml` under a `files/` directory; a new temp directory | same |

The role sets the facts in step 2 from `rhel9_stig_path` and `rhel9_cklb_dir`,
so normally you only change those variables.

### Inventory examples: `group_vars` and `host_vars`

Any role variable can be set per group or per host. Put `group_vars/` and
`host_vars/` **next to the inventory file** (`inventory/`), named after the
group or host.

An inventory with servers and workstations as child groups of `rhel9`:

```yaml
# inventory/main.yml
all:
  children:
    rhel9:
      children:
        servers:
          hosts:
            web01.example.mil:
            db01.example.mil:
        workstations:
          hosts:
            ws01.example.mil:
            ws02.example.mil:
```

```
inventory/
  main.yml
  group_vars/
    rhel9.yml                  # every RHEL 9 host
    servers.yml
    workstations.yml
  host_vars/
    db01.example.mil.yml
    ws02.example.mil.yml
```

**Every RHEL 9 host:** skip USB checks and write checklists to a shared
directory on the control node:

```yaml
# inventory/group_vars/rhel9.yml
rhel9_stig_skip_categories: [usb]
rhel9_cklb_dir: /srv/stig/checklists
```

**Servers:** hardened when run through `playbook.yml`, and no GUI allowed:

```yaml
# inventory/group_vars/servers.yml
rhel9_stig_mode: harden
rhel9_stigrule_257781_gui_approved: false
```

**Workstations:** GUI approved by the ISSO, USB checks back on, and the X server
package rule skipped:

```yaml
# inventory/group_vars/workstations.yml
rhel9_stigrule_257781_gui_approved: true
rhel9_stig_skip_categories: []       # replaces [usb] from rhel9.yml
rhel9_stig_skip_rules: [V-257837]
```

**One server that must only be scanned**, with one rule excepted:

```yaml
# inventory/host_vars/db01.example.mil.yml
rhel9_stig_mode: scan
rhel9_stig_skip_rules: [V-257781]
```

**One workstation with an extra exception.** It lists the group's rule again,
because a host list replaces the group list:

```yaml
# inventory/host_vars/ws02.example.mil.yml
rhel9_stig_skip_rules: [V-257837, V-257781]
```

What each host ends up with:

| Host | Mode (via `playbook.yml`) | GUI approved | Skipped categories | Skipped rules | Checklists in |
|---|---|---|---|---|---|
| web01 | `harden` | `false` | `usb` | none | `/srv/stig/checklists` |
| db01 | `scan` | `false` | `usb` | V-257781 | `/srv/stig/checklists` |
| ws01 | `scan` (role default) | `true` | none | V-257837 | `/srv/stig/checklists` |
| ws02 | `scan` (role default) | `true` | none | V-257837, V-257781 | `/srv/stig/checklists` |

Check what a host will get before running anything:

```bash
ansible-inventory --host db01.example.mil
```

How the values combine:

- **Most specific wins:** `host_vars` > child group (`servers`,
  `workstations`) > parent group (`rhel9`) > role defaults.
- **Lists and dictionaries replace, they don't merge.** That's why
  `workstations.yml` sets `rhel9_stig_skip_categories: []` to bring USB checks
  back, and why ws02 repeats V-257837.
- **The entry playbooks override the inventory mode.** `scan.yml` always scans
  and `harden.yml` always hardens, whatever `rhel9_stig_mode` the inventory
  sets. To let the inventory choose the mode per group (web01 hardened, db01
  scanned in the same run), use `playbook.yml`:

  ```bash
  ansible-playbook playbook.yml -K
  ```

  So `scan.yml` is always safe to run against the whole inventory.
- **`-e` still overrides everything,** including `host_vars`.

## Rule categories

Each role splits its checks into category files that follow its STIG's section
numbers (the middle digits of rule versions such as RHEL-09-**211**030), so
every rule has exactly one home. The `rhel9` categories:

| Category | Sections | Rules | Covers |
|---|---|---|---|
| `system` | 211 | 9 | Supported release, updates, banners |
| `boot` | 212 | 10 | Boot loader, single-user mode |
| `kernel` | 213 | 22 | Kernel parameters and modules |
| `software` | 214, 215 | 25 | Package signing, required/prohibited packages |
| `filesystem` | 231 | 38 | Partitions, mount options |
| `file_permissions` | 232 | 54 | Ownership and modes |
| `network` | 251–254 | 41 | Firewall, time sync, IPv4/IPv6 |
| `ssh` | 255 | 31 | SSH |
| `gui` | 271 | 23 | GNOME |
| `usb` | 291 | 7 | USB storage, USBGuard |
| `accounts` | 411, 412 | 30 | Accounts, password ages, sessions |
| `access_control` | 431–433 | 15 | SELinux, sudo, fapolicyd |
| `authentication` | 611, 631 | 38 | PAM, faillock, PKI |
| `integrity` | 651 | 6 | AIDE |
| `logging` | 652 | 10 | rsyslog |
| `audit` | 653, 654 | 79 | auditd, audit rules |
| `crypto` | 671, 672 | 7 | FIPS, crypto policies |

## Implemented rules

### `rhel9`

| Group ID | Rule version | Title | Check | Hardening |
|---|---|---|---|---|
| V-257781 | RHEL-09-211030 | The graphical display manager must not be the default target unless approved | `tasks/system.yml` | `tasks/harden/system.yml` |
| V-257837 | RHEL-09-215070 | A graphical display manager must not be installed unless approved | `tasks/software.yml` | not yet |

## Adding a rule

Look the rule up in the benchmark to find its group ID (V-number) and rule
version; the section number in the rule version tells you the category file.

### The check

Add it to `tasks/<category>.yml`, usually as two tasks:

1. **Collect** the evidence. The name must not contain `stigrule_<n>` or `V-<n>`,
   so the plugins ignore it. Command tasks need `changed_when: false` and
   `check_mode: false` (so they still run under `--check`), and usually
   `failed_when: false`.
2. **Report** with a `debug` task named `stigrule_<number> <rule title>`:
   - `msg` is the evidence a reviewer reads: what was checked and what was
     found. Use a literal block (`msg: |-`) so line breaks survive.
   - `changed_when` is true when the system is **not** compliant.
   - It never changes anything.

Guard both with `when: "'V-<number>' not in <role>_stig_skip_rules"`.

Example from the `rhel9` role:

```yaml
# V-257781 / RHEL-09-211030
- name: Collect default systemd target
  ansible.builtin.command: systemctl get-default
  register: rhel9_stigrule_257781_default_target
  changed_when: false
  failed_when: false
  check_mode: false
  when: "'V-257781' not in rhel9_stig_skip_rules"

- name: stigrule_257781 The graphical display manager must not be the default target unless approved
  vars:
    _target: "{{ rhel9_stigrule_257781_default_target.stdout | trim }}"
  ansible.builtin.debug:
    msg: |-
      $ systemctl get-default
      {{ _target }}
  changed_when: _target != 'multi-user.target'
  when: "'V-257781' not in rhel9_stig_skip_rules"
```

(The real task also handles the ISSO exception and a failing `systemctl`; see
`tasks/system.yml`.)

If the rule depends on a site value or exception, add a default to
`defaults/main/<category>.yml` named `<role>_stigrule_<number>_<setting>`, set to
the STIG's requirement.

### The hardening

Add it to `tasks/harden/<category>.yml`:

- **Name it after what it changes**, never the rule. A `stigrule_<n>` or `V-<n>`
  in a hardening task name makes the plugins count its `changed` result as a
  finding.
- Make it idempotent and check-mode safe; prefer modules (`file`, `lineinfile`,
  `dnf`, `sysctl`, ...) over `command`.
- Guard it with the same skip-list condition, and with any exception variable
  the check honours.
- Add a comment with the group ID and rule version.

### Verify

```bash
ansible-playbook scan.yml                       # check reports correctly
ansible-playbook harden.yml -K --check --diff   # fix previews correctly
```

Then confirm the rule's status and finding details in the checklist, and add it
to the **Implemented rules** table above.

## Adding a role

To support another STIG (for example RHEL 8 or RHEL 10):

1. Create `roles/<role>/` with the same layout as `roles/rhel9/`: the XCCDF
   benchmark in `files/`, `defaults/main/general.yml`, `tasks/main.yml`, and a
   check file plus a `harden/` file per category.
2. Use the role name as the prefix for every variable (`rhel8_stig_mode`,
   `rhel8_stig_skip_rules`, ...).
3. Set the OS check in `tasks/main.yml` to the role's OS and version.
4. Derive the categories from the new STIG's section numbers.
5. Add an inventory group for its hosts, and run the role against that group in
   `scan.yml`, `harden.yml` and `playbook.yml`.

The checklist plugins aren't tied to an OS: they read whichever benchmark the
role points them at, per host. They currently live in
`roles/rhel9/callback_plugins/` (set by `callback_plugins` in `ansible.cfg`);
when a second role is added, move them to a top-level `callback_plugins/`
directory and update that setting.

## Known limitations

