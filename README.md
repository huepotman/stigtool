# STIG Group Assessment Tool

Builds group STIG checklists for network devices from SolarWinds show-command output.
It works with STIG Viewer 2.x checklists (`.ckl`) or STIG Viewer 3 checklists (`.cklb`). The team picks one output format.

**Start it:** double-click `main.py`, or run `python main.py`. Needs Python 3.8 or newer. Nothing else to install.

To check Python is ready, run `python --version` (3.8 or newer) and `python -c "import tkinter"` (no error means
the GUI library is there). On first start the tool creates `data/`, `input/`, `output/` and `logs/` itself.

## The rule library

`rules/stigtool_rules.json` is the shipped rule library: every rule and the manual-only list, with author names and
edit history removed.
- On a **new install with no rules**, the tool loads it automatically on first start.
- Import your checklists (*Set up and rules > Checklists*) and the rules attach to them by STIG and Vuln ID.
- Use the **Rules** menu, **Export rules...** / **Import rules...**, to move rules between sites or teams. Import only
  adds rules that do not exist yet; it never overwrites. When the file holds *active* rules, it asks whether to keep
  them active or bring them in as drafts. An active rule for a check that already has an active rule here always comes
  in as a draft, and is named in the message. Exports mask passwords, keys and communities in the test samples; hostnames,
  IP addresses and descriptions stay, so look through a file before it leaves your organisation.
- To refresh the shipped library, **Export rules...** to `rules/stigtool_rules.json`.

## Team setup (do this once)

1. Put the shared data somewhere the whole team can reach, e.g. `\\server\share\stigtool`.
2. The first start asks whether the team already uses the tool, and lets you choose the shared folder. (Or create
   `shared_data_path.txt` next to `main.py` with that path on the first line. The bottom line then says *Team data*, not
   *Data on THIS PC only*.)
   `data/`, `input/` and `output/` then live on the share. Logs stay on each PC. If the share cannot be reached, the
   tool says so and does not start on an empty local folder instead.
3. In the **Team settings** menu, choose the **checklist output format**, either STIG Viewer 2.x (.ckl) or STIG
   Viewer 3 (.cklb).
   Only that format is written.

Working at the same time is safe:
- Each rule and each group is its own file, so people editing different rules never collide.
- Opening a rule locks it. Anyone else who opens it is told who has it, and can open it read-only.
- If two people do save the same rule or group, the second person is asked whether to overwrite, or (for rules)
  to keep both as separate versions.
- Several people can review the same assessment run. Each decision is saved on its own; if a teammate decided the same
  check while you had it open, you see theirs and choose. For this **everyone must use the same version of the tool**:
  versions from before December 2026 do not know the separate decisions file.
- A damaged shared file no longer stops the tool: the bottom bar names it, and the rest keeps working. Team settings
  have daily copies in `data/backups/`.
- Press **F5** (or change pages) to see teammates' changes. The bottom bar shows where the shared data is and who
  you are signed in as.

## Updating the tool

Your rules, groups, checklists and runs are in the `data` folder. An update never replaces that folder, and there is
nothing to import: the new version opens the same data.

1. Have everyone close the tool. Make a copy of the `data` folder (on the share, or next to `main.py`).
2. Unpack the new version in a **new** folder. Check your data with it; this only reads:
   double-click `check_update.py` and pick your install (the folder that holds `data`), or run
   `python check_update.py "\\server\share\stigtool"`. It lists every saved test and
   every result of the newest run that would come out differently, and why.
3. In your install, delete the folders `src` and `rules` and the file `main.py`, and copy the new ones in, with
   `check_update.py`. **Keep** `data`, `input`, `output` and `shared_data_path.txt`. Do this on every PC that has its own
   copy of the tool: everyone must use the same version.
4. Start the tool, open a rule you know, then copy a **new collection script** and use that from now on.

To go back, put the old `src`, `rules` and `main.py` back, and the copy of `data` if needed. (The first version does not
show review decisions made with this one: they are in a file of their own that it does not know.) Do not use *Import rules*
for an update: that is for bringing rules in from another site.

## The two modes

The sidebar on the left lists every page, in two parts. In a narrow window it shrinks to icons with short names. The part
you used last is remembered on your own PC.

**View > Dark colours** (or Light colours) changes the look, for you only. The window closes and opens again on the same page.
Windows itself draws the file pickers and the message boxes, so those stay as Windows has them.

- **Run an assessment** is for collecting, reviewing and writing checklists. Most people only need this mode.
- **Set up and rules** is done once, by one person: pages 1 to 4 in that order. Until it is done, a blue line next to the
  title says what to do next. It is for importing STIGs, building rules, defining device groups and reviewing fix commands.

**Markers and tooltips:** the small marker in front of a row shows its state by shape as well as colour: tick = good,
cross = Open or failed, **!** = needs attention, dash = not applicable or manual only, empty ring = no rule yet, dot in a
ring = draft, plus = changed or added by a person, cross in a ring = Open on purpose. Rest the mouse on a marker, a
button or a cut-off cell for a moment to read what it means or its whole text.

Less common actions are in the menu bar (**File, Assessment, Rules, Team settings**). In lists, the **More...**
button and right-click hold the less common actions for the selected row.

## Running an assessment

The **Assessment** page is one page with four steps, top to bottom. The line at the top of the window (**Collect > Import >
Review > Write**) shows where you are and what is left; click a step to go to it. **Write (changed since - write
again)** means a result was changed after its checklist was written.

1. **Collect:** choose the groups in the **groups** dropdown (it has *All groups* and *None*) and click **Copy
   collection script**. Paste it into SolarWinds *Execute Command
   Script*, and save the output as a text file in `input/`. Do not remove the `! CMD:` lines or the last line
   (`! STIGTOOL END OF SCRIPT`): that line is how the tool knows a device's output was not cut off. **Copy the script
   again after updating the tool**; output from an older script is still accepted, with a warning. (The end line is
   there twice on purpose. A device that did not get to it has its last command marked incomplete, never as a pass.)
   *Assessment > Show the last collection script* shows it again, with how many controls each STIG has automated.
2. **Import:** click **Import SolarWinds output...** and check each device landed in the right group. With many
   devices, use **Find** and **Show** (*Not in a group yet*, *Collection failed or invalid*, or one group), click
   **Select all shown**, then **Change group of the N selected devices...**. The move is remembered for future runs.
   While devices still need a group or were not collected, the device list stays open. When a run is already loaded, the import asks:
   start a **new run**, a new run that **brings over the review comments** (each has to be confirmed), or **add to
   the current run** - for devices that failed the first time; the review decisions stay.
3. **Review:** the tool *suggests* a result for each check; you decide. *Open* = failed the check, *Not a Finding* =
   passed, *Not Applicable* = does not apply, *Not Reviewed* = could not be checked. If a device could not be checked, a red
   line says so: collect it again first. The list opens on **Needs your decision**: Open and
   Not Reviewed results nobody has looked at yet. Choose *Show: Everything* to see all of them, or *Typed but not
   applied* to find comments you still have to Apply. For each one, type
   why in **Reviewer comment** and click **Apply** (the list then moves on to the next one). **Alt+Down** / **Alt+Up** go to the
   next / previous result without deciding, and **Use my last comment** (**Alt+L**) puts the comment of your last Apply in the box.
   **Shift+Down** / **Shift+Up** select several results. **Find** (**Ctrl+F**) takes a Vuln ID, a word of the title or comment, or a
   device name: then it lists what is Open or Not Reviewed on that device. Double-click a device in the device list for the same.
   A brought-over comment that was written for another result shows *Was Open* (or another result) under *Your decision*.
   Steps 1-2 and the device list are folded away once there are results; the buttons at the top right bring them back.
   With several results selected, *Keep each one's result* is preset: Apply then only writes the comment.
   - **To agree,** keep the result as it is. It then stops counting as "needs your decision".
   - **To change it,** pick another result first. Any change needs a reviewer comment. A change you made but did not **Apply** is kept if you click another result, and the tool warns you
   before writing if anything is still not applied. *Not automated (left as is)* means there is no rule for that
   check, so the checklist keeps its current value unless you set one.
4. **Write:** type your full name in **Reviewer (full name)** (it is written into the checklist and remembered on
   this PC) and click **Write checklist package for <GROUP>**. A green line under the button says where the
   package was written, with an **Open folder** button. If something is missing or not finished, the line is yellow and
   a window says what. The package lands in `output/<GROUP>_<date>/`, and its
   `group_assessment_summary.txt` states per STIG how many controls were automated, manual, or not built, and the
   results. If results still need a decision, or a blank checklist is missing, the tool says so first, and the folder name ends in
   `_REVIEW_REQUIRED`. *Assessment > Write checklist packages for ALL groups* does every group at once.

To open an older run, use *File > Open previous assessment run*. If a rule or group changes after the results were
made, a yellow bar ("These results may be out of date") appears with a **Re-run now** button; re-running keeps your review decisions.
A decision has to be confirmed again when the recommended result or the STIG's check text changed since it was made, or
when a device fails that did not fail then.
Importing a file that is not SolarWinds output is refused and leaves the current results alone.

## Setting up (Set up and rules)

1. **Checklists:** import the blank checklist for each STIG. There is one row per STIG. Expand it to see every file
   imported for it, with release, date and who imported it. The row gets a **!** marker if the STIG has no file in the
   team's output format, or if rules need review. Right-click a file to remove it.
2. **Device groups:** click **New group** and answer three questions: the group's name, which STIGs it gets, and
   which devices belong (hostname patterns like `*-ACCESS`, with a live preview). For devices whose names follow no
   pattern, click **Add devices...**: search and select many at once, or paste a list of hostnames (from Excel or
   SolarWinds; IP addresses are ignored). On the page itself, **Find** filters the device list, and **Move to group**
   works on every selected device.
3. **Rules:** STIGs are grouped under their product (e.g. *Cisco IOS XE Switch* > NDM / RTR / L2S), each with
   how many of its checks are ready (an active rule, or manual only). Click a STIG's arrow to list its checks. Search and the State / Severity
   filters open the STIGs that have matches (Severity: *high (CAT I)* to do the most important checks first).
   Click any column heading to sort; this works on every table in the tool. For each check,
   either:
   - click **New rule**. The rule editor has three panes: the **STIG requirement** on the left (commands in grey,
     the "this is a finding" sentences highlighted, a **Find** box, and right-click a `show` command to add it to
     the rule), the **rule** in the middle, and the **test** on the right. You can hide the STIG pane with the tick box
     at the top right. Type the show command, then add conditions such as *"every section that starts with
     `line vty` has a line that contains `transport input ssh`"*. Each condition shows as its own card (*Command /
     Look in / Passes if it*), joined by **AND** (the ALL setting) or **OR** (ANY). Click a card to select it,
     double-click to edit it. For rules with many conditions, tick **Compact** for one line per condition. In the
     condition window, **Start from an example** fills in common patterns (a line must / must not be there, every
     `line vty` section, every access port, a number at most N, at least N lines, a drift check). Paste real device output on the
     right and the tool colours what it matched (green), what is wrong (red), and which sections it checked (blue).
     Save at least one sample from a good device and one from a bad device as **tests**: without a bad one, a rule with a
     typing mistake in it could pass every device, so the tool warns before activating it. It also warns when a line stands
     inside a section (one correct `line vty` would then be enough) and when a rule found nothing to check. The line next to **Save rule**
     says what is still missing; when everything passes it shows **Activate and save**. Shortcuts: Ctrl+S saves,
     Enter / Delete on a condition card edits / removes it.
   - or click **Manual only** if the check cannot be answered from show output.

   **Drift checks:** the condition *has EXACTLY these lines* compares a section (or a whole output) with a baseline you
   paste or copy from the sample. The result lists every line that is missing and every line that is extra. Order does
   not matter unless you tick it. Start a line with `re:` to give a pattern for a line that differs per device, e.g.
   `re:description .*`. The pattern has to fit the whole line and stands for one line; `re*:` stands for any number of
   lines, also none. Counters and clocks in `show` output (hit counts, *Load for five secs*, *Time source*) are not
   compared. To check a number of neighbors, use *has this many matching lines (count)* instead
   (*Start from an example > Exactly N neighbors*). **This line differs per device** turns the line the cursor is on into
   such a pattern.

   **Number checks** (*a number at most / at least N*) use the number that follows your text. With *matches regex*, put
   brackets around the number you mean: `timeout (\d+)`. A number in front of the text only counts when it is the only one
   on the line, and never when it is part of an IP address or interface name. With no such number, the check does not pass.

   **Try drafts on real output** (Rules menu; the button on the Rules page only shows while there are drafts)
   turns the starter drafts into tested, active rules, all in one window:
   1. **Copy collection script for the drafts**, run it in SolarWinds on a few devices of one type (ideally one
      well configured and one not) and save the output.
   2. **Import SolarWinds output...** in that window. This trial import never replaces the assessment, and the
      window remembers the file next time. (*Use the assessment import instead* tries the current assessment.)
   3. **Try the drafts as device group**: each device's own group, or one group you pick (picked for you when
      none of the devices is in a group). Only drafts for that group's STIGs are tried.

   Each draft shows what it would say (e.g. *1 Not a Finding, 1 Open*). *Show: Ready to save tests* lists the ones
   that passed on one device and failed on another. Select a draft to see why, double-click to open it with that
   device's output loaded, **Save samples as tests** (one per different result - only for results you checked
   are right), and **Activate selected**. A draft with the same result everywhere needs a contrasting sample added
   in the editor; *not collected* means the import has no output for its show command.

   **Different logic for some devices (rule versions):** every rule starts as the version **all device groups**
   use (the default). When some devices need different logic - border routers, core switches - select the rule,
   click **More... > Different version for some groups...**, tick those groups, and edit the copy. Those groups then
   use it automatically; every other group keeps the default. The editor's **Used by** line shows which groups
   use a version and **Change...** edits it. *Device groups > More... > Rule versions* is only for exceptions: a
   group can pick a version for one check by hand, which wins over *Used by* (the tool offers to remove such a
   pick when you give that group its own version).
4. **Fix commands:** review the fix commands that hardening scripts use (see *Hardening scripts* below). STIGs are
   grouped by product. **Hide STIGs that no device group uses** (on by default) keeps the count to fixes that can
   actually reach a device. Ctrl+S saves without marking reviewed.

*Help > Quick start* shows both workflows on one page; it opens by itself the first time on each PC.

**Network share:** the tool reads only files that changed since it last looked, so changing pages stays fast when
the shared data is on a server.

## Shared rules: one rule for the same check in several STIGs

Many checks appear in more than one STIG. For example, CISC-ND-000010 is in the Switch NDM, the Router NDM and the
NX-OS NDM STIG. Write the rule once and share it:

1. Open the rule and click **Use for other checks...** at the top of the editor.
2. Likely matches are listed first, by the same or similar check text, the same STIG ID or the same title. The
   **Check text same** column shows how alike each check's text is to this one, from 0 to 100%.
3. **Click a row to compare.** The pane underneath shows that check's text word by word against this rule's check:
   red struck-out words are only in this rule's check, green words only in the other one. Case, punctuation and
   switch / router wording are ignored unless you untick that option. Switch to **Fix text** to compare the fixes.
   **Always read the diff, not just the percentage.** Some checks are 96% the same but check different things,
   e.g. auditing account *enabling* vs *disabling*.
4. Mark the ones that really are the same check: click **Share with V-...** (or the row's **Shared** box, or
   double-click the row). To mark several at once, highlight them (Ctrl-click / Shift-click) first.
5. Click **Save: share with the checks marked Yes**, then **Save rule**.

What sharing does:
- A shared rule answers every ticked check. Its tests, fix commands and changes apply to all of them.
- When DISA changes one of those checks, only that check is flagged for review. Marking it reviewed does not touch
  the others.
- A check that already has its own active rule keeps using it. Retire that rule if the shared one should replace it.
- Matches marked **other OS** (IOS-XE vs NX-OS) usually need different show commands. Share only if the tests pass
  there; otherwise make a copy.
- **Make separate copies instead...** creates independent DRAFT rules. Use copies only when a check needs different
  logic, because each copy then has to be fixed on its own.

The **Shared** column on the Rules page shows which rules are shared.

## Checking the checklists open in STIG Viewer

To check the checklists before using real output, use a made-up SolarWinds output file whose hostnames match one
of your device groups (`input/` is a good place; it is never committed). Import it on the Assessment page, set a
couple of results by hand, and write the package; then open the checklists in STIG Viewer and, if you use it, load
the `.ckl` files into Vulnerator. Use documentation IP addresses (192.0.2.x) in made-up files. Vulnerator reads
STIG Viewer 2.x `.ckl` files, not STIG Viewer 3 `.cklb`.

## Port roles: rules for uplinks, downlinks, access and trusted ports

Uplinks are not on the same port on every switch, so rules find ports by **what they are**, not by number. The
interface description says what the port is:

```
interface TenGigabitEthernet1/1/3
 description UPLINK - DIST-SW-01 Te2/0/14        <- uplink toward distribution / core
interface GigabitEthernet1/0/24
 description DOWNLINK - ACC-SW-07 Te1/1/1        <- downlink toward an access switch
interface GigabitEthernet1/0/5
 description ACCESS - Room 112 jack 4            <- client port (ACCESS or UNTRUSTED)
interface GigabitEthernet1/0/6
 description TRUSTED - analog gateway rm 112     <- trusted device in a secure room (no 802.1x)
```

**Labelling rules:**
- The keyword goes **first**. Anything after it is free text.
- Upper / lower case does not matter.
- The keywords are a team setting: *Team settings > Port roles* (defaults: `UPLINK`, `DOWNLINK`,
  `ACCESS, UNTRUSTED`, `TRUSTED`).
- **Add your own roles** there too (e.g. `camera` = `CAMERA, CCTV`). Built-in roles can be re-worded but not
  removed, because the starter rules use them. Each keyword can mark only one role.
- Changing a keyword there changes every rule that uses it.
- A port with no label is in **no** role.

**Using roles in a rule** (rule editor, Add condition). Set *Look in* to EVERY section, click **Pick** next to
the section box for "Every interface" or "Front-panel switch ports", then choose **Which ports (by role)**:

| You want | Which ports | Skip shut-down ports | It |
|---|---|---|---|
| every uplink has DHCP-snooping trust | Only: uplink (if none found: FAIL) | yes | has a line (whole line) `ip dhcp snooping trust` |
| nothing else has trust | Every port EXCEPT: uplink | no | has NO line (whole line) `ip dhcp snooping trust` |
| every client port has BPDU Guard, storm control... | Only: access | yes | has a line ... |
| every port that is not infrastructure or trusted has 802.1x (labelled ACCESS or not labelled) | Every port EXCEPT: uplink, downlink, trusted | yes | has a line (whole line) `dot1x pae authenticator` |
| every downlink has Root Guard | Only: downlink | yes | has a line `spanning-tree guard root` |
| every live port is labelled | Any port | yes | has a line `role:any` |

The *also only / also skip* boxes take any other filters, **one per line**: a section must match every
"only" line and is skipped if it matches any "skip" line (e.g. skip `dot1x pae authenticator` *and* trunks).
In the stored rule, roles are written as `role:uplink, downlink, trusted` lines in those same filters.

**Tips:**
- **"If no sections found"** decides what happens on a switch with no port in that role.
  - Use **FAIL** when every switch must have one (every access switch has an uplink). Then an unlabelled
    switch is flagged instead of quietly passing.
  - Use **PASS** when the role is optional (most access switches have no downlinks).
- **Pair "must have" with "must not have"** for trust settings. Trust on a client port is the real danger.
- **"Either / or" per port** (802.1x OR parked): split it into conditions that each skip the ports the other
  covers. Live ports must have 802.1x (skip shut ports); shut ports must be in the parking VLAN (skip ports
  that have 802.1x). The CISC-L2-000020 starter draft is built this way.
- **Catch the obvious violations too:** every port EXCEPT trusted has NO `authentication open` /
  `port-control force-authorized` line.
- **Add a drift check:** every `role:uplink` port has `switchport mode trunk`. A mislabelled port then shows up.
- **Groups without client ports** (core / distribution) still fail the access checks, which is the point for
  access switches. For those groups, choose a different rule version or mark the control N/A.
- **Fix commands per condition:** `{each failing section of condition N}` applies fixes only to the ports that
  failed condition N. For example, add `ip dhcp snooping trust` under failing uplinks (condition 3) and
  `no ip dhcp snooping trust` under failing client ports (condition 4). The starter drafts do exactly this.

**Starter drafts that use roles:**
- DHCP snooping trust and DAI trust on uplinks only.
- Root Guard on downlinks.
- 802.1x (CISC-L2-000020): every front-panel host port that is not an uplink, downlink or trusted port runs
  802.1x or is shut down in VLAN 2 (edit to your parking VLAN); no non-trusted port uses open authentication.
- BPDU Guard, unknown-unicast blocking, IP Source Guard and storm control on access ports.
- User-facing ports must be access ports.
- Every live port must be labelled.

## Asking an AI to write a rule's conditions

In the rule editor, **Ask an AI to write the conditions...** builds a prompt you paste into an AI your
organisation approves. Nothing is sent from the tool.

1. Say in plain words what the rule should check. Optionally paste an example that should **pass** (e.g. a
   good interface) and one that should **fail**. Paste enough config for the whole rule, including any global
   lines it needs (e.g. `dot1x system-auth-control`).
2. **Copy prompt.** It contains:
   - every condition option, generated from the rule engine so it is always current
   - your team's port roles
   - three worked example rules
   - the STIG check and fix text
   - the rule as it is today
   - your goal and examples
   - the test-box sample output, if ticked
   Passwords, secrets, keys and SNMP communities are masked. Hostnames, IP addresses and descriptions are
   **not**, so use **Preview prompt** before sending it anywhere.
3. Paste the AI's whole answer into box 2 and click **Check answer**. The answer is JSON; extra chat around it
   is ignored. The tool then:
   - lists each condition in plain words
   - flags anything the engine cannot run (bad regex, unknown role, unknown field)
   - runs your pass / fail examples and the AI's own samples as tests
4. **Replace** or **Add to** the rule's conditions. Your examples become tests, and so do the AI's samples
   (named `AI: ...`). The AI's explanation goes into Reviewer guidance. Nothing is saved until you click Save.
   The rule is still a draft and still needs passing tests to be activated.

## Starter drafts (a head start on the rules)

*Rules > Create starter drafts* writes a DRAFT rule for every control that has no rule yet, for the Cisco
IOS-XE Switch / Router and NX-OS STIGs. To limit it to one STIG, pick that STIG in the Rules page's STIG filter first.

- They are written from each control's check text for **Catalyst 9300** (IOS-XE 17.x), **Catalyst 8300**
  (IOS-XE 17.x) and **Nexus 9336C-FX2 / 93180YC-FX3** (NX-OS 9.3/10.x). Where those platforms behave differently,
  the draft does too, e.g. CDP is on by default on the 9300 and off on the 8300.
- Many include a **Not Applicable** check for features that are not configured (BGP, PIM, MSDP, MPLS, IPv6, SNMP).
- Each draft's *Reviewer guidance* tab explains what to adjust, e.g. your parking VLAN, approved software versions,
  or narrowing "external interface" checks to the real external interfaces.
- About a quarter of controls get **no draft**: perimeter / OOBM design, design-plan comparisons, interviews. The
  report (saved in `output/`) lists them with the reason, and offers to mark them **Manual only**.
- Existing rules are never touched, so it is safe to run again after importing new STIGs.
- Drafts cannot be activated until someone reviews them and saves a passing and a failing test sample from a real
  device. That is the point: they are a starting point, not an answer.

## Hardening scripts

Each rule can carry fix commands in two boxes:
- **Low impact:** banners, logging, archive / log config, timestamps, legacy services.
- **Impactful:** AAA, SSH algorithms, vty access, port / STP / 802.1x settings, SNMP, routing.

**Fix commands are reviewed separately from the rule.** A rule's tests prove its *check* works, not that its fix is
right, so fix commands are not in the rule editor. They are edited and reviewed on *Set up and rules > Fix commands*:
- Each rule's fix shows as **Not reviewed**, **Reviewed**, or **Rule changed - re-check**.
- **Only reviewed fixes go into hardening scripts.** Unreviewed ones are left out and listed in
  `..._NOT_INCLUDED.txt`.
- The review covers the fix *and* the rule logic it depends on. If someone changes the rule's show commands or
  conditions, the fix goes back to **Rule changed - re-check**, because `{each failing section of condition 2}` may
  now point at a different condition. Changing only the rule's wording or tests does not.
- The starter drafts come with fix commands for the Catalyst 9300 / 8300 and Nexus 9000. They start as **Not
  reviewed**.

The **Hardening scripts** page always writes **two separate scripts**, `..._LOW_IMPACT.txt`
and `..._IMPACTFUL.txt`, so the safe changes can go out on their own. There are two ways to build them:
- **From the current assessment run:** one script pair per device, containing only that device's Open controls.
  Interface-level fixes are written under the exact interfaces that failed (e.g. `interface GigabitEthernet1/0/14` /
  `storm-control broadcast level ...`).
- **Baseline:** one script pair for the whole group with every reviewed fix of an active rule, whether or not a device has
  the finding. Fixes that repeat per port need an
  assessment run, so they are not in it.

**A fix that cannot be complete is left out**, whole, and listed with the reason and its commands in a file ending in
`_NOT_INCLUDED.txt` (all comments, so it is safe if someone does paste it):
- a site value it uses is not set, or is a placeholder such as `TBD` (**Set the missing site values...** opens them);
- it still has a `<PLACEHOLDER>` of any kind, or a per-port fix found no port to go under;
- DHCP snooping or ARP inspection, when no trusted uplink is known: turning it on would cut the switch off (the trust
  lines always come first, in the same script);
- login changes (AAA, users, SSH, vty): all of a device's login fixes go in together, or none do. They are written in the
  order they depend on each other;
- it uses something that is not there: an access list, server group, server, key chain, class map, policy map or login
  method list that neither the device's config nor the same scripts define;
- a banner without its end character, or a site value that contains that character;
- the failing part sits inside another section (e.g. an address family under `router bgp`): make that change by hand.

Inside a script, a fix that defines something comes before the fix that uses it. A low-impact fix that
relies on an impactful one (or on the login changes) moves to the IMPACTFUL script; its top lists what was moved.

Scripts from a run change the ports as they were when the output was collected. The tool asks before using output that
is a week old or older.

Boxes that hold device config (fix commands, show commands, sample output, scripts) wrap long lines, but the
wrapped part is indented under its line and every other line is shaded, so one command always reads as one
line. Scripts written to files are never wrapped.

**Site values** (*Team settings > Site values*): long or site-specific text is written once and used by name in
fix commands, e.g. `<DOD_BANNER>`, `<NTP_SERVER_1>`, `<AAA_GROUP>`. The banner fix is just `banner login ^C` /
`<DOD_BANNER>` / `^C`. Hardening scripts fill the values in. The window lists every name the fix commands use and
which ones are not set yet. The DoD banner has a built-in default. In the Fix commands page, names that are set show
green and names that are not set show yellow. Do not store passwords, keys or community strings as site values:
anyone with the shared data can read them. Fix commands that held the full banner text are shortened to
`<DOD_BANNER>` automatically; a reviewed fix stays reviewed.

In fix commands (`reload`, `write erase`, `erase`, `delete` and `format` are refused):
- `<SOMETHING>` is a site value. Values the team has set are filled in; a fix with one that is not set is left out.
- `{each failing section}` on its own line, followed by indented commands, repeats those commands under every failing
  interface / section.
- Lines starting with `!` are comments.

Scripts start with `configure terminal` and end with `end`. They never save the config; do that after verifying the
device. The impactful script carries a maintenance-window warning. Intentional (risk-accepted) findings are skipped.

## Quarterly DISA updates

1. Import the new release's checklist file on the Checklists page. The import report says, per STIG, how many controls were added,
   removed, or changed, and lists every active rule affected. Re-importing an identical file is skipped. Importing
   an *older* release only keeps it for history.
2. Select the STIG and click **Compare releases**. Each changed control shows a word-by-word diff (red struck-out =
   removed by DISA, green = added) and whether its rule needs review.
3. For each flagged rule, either open it and adjust it (saving marks it reviewed), or click **Rule still valid - mark
   reviewed**. Either way, who reviewed it and for which release is recorded.

Only changes to the *check text* flag a rule. Changes to the fix text, title or severity are shown in the comparison
for information.

## Rules the tool always follows

- Missing output, failed connections, `% Invalid input` responses, and configurations that are cut off or have lost
  their indentation are **never** a pass. They give Not Reviewed.
  Empty output from a command that ran *is* evidence (e.g. `show run | include ip http server` printing nothing).
- Group result = the worst device: any Not Reviewed -> Not Reviewed, else any Open -> Open, else all N/A -> N/A,
  else Not a Finding. `finding_details` lists which devices failed and why.
- Where the reason goes follows team guidance (*Team settings > Where reasons go*). By default:
  - **Not a Finding / Not Applicable / Not Reviewed:** the reason (rule text, evidence, sign-off) goes in **Comments**.
  - **Open:** the reason goes in **Finding Details**.
  - The reviewer's comment always goes in Comments.
  - What a rule says for a result is written in the rule's **Reason text** for that result (Not a Finding, Open,
    Not Applicable), so a sentence like "logging is enabled" never appears on an Open result. Rules used to have
    an "Extra comment" that was added for every result; it was removed. The tool converts old rules once, on
    start and after *Import rules*: a comment that names one result moves to that result's Reason text, any other
    comment is copied to every result's Reason text, so the checklists say what they said before.
- Only **status**, **finding details** and **comments** are changed in the checklist. Every output is checked
  against its template (`preservation_validation_report.txt`). A failing file is renamed `*.FAILED_VALIDATION`.
- Controls with no rule keep whatever the template says, unless the reviewer sets a result.
- If anything is still Not Reviewed, undecided (an Open result nobody looked at) or has to be confirmed again, the package folder ends in `_REVIEW_REQUIRED`.
- Passwords, keys and communities are masked in checklists, packages and AI prompts. A package holds the output of its
  own group's devices only. The untouched originals stay in `data/evidence/`: **that folder holds your devices' real
  secrets, so limit who can open the share.**

## Folders

| Folder | What is in it |
|---|---|
| `src/` | the program (`checklist` CKL/CKLB files, `rules` matching engine, `collect` SolarWinds, `assess` groups/results/reports, `store` shared data files, `harden` hardening scripts, `redact` masking of secrets, `drafts` starter rules, `llm_handoff` AI prompts, `gui` screens) |
| `data/rules/`, `data/groups/` | one file per rule / group |
| `data/settings.json` | team settings: output format, manual-only controls, device moves, known devices |
| `data/templates/` | imported checklist files (read-only) and their catalogs, every release kept |
| `data/runs/` | assessment runs; the reviewers' decisions on them are in `decisions/` |
| `data/evidence/` | untouched copies of SolarWinds files (with the devices' real secrets) |
| `data/backups/` | daily copies of the team settings |
| `input/`, `output/` | SolarWinds files in; scripts and checklist packages out |
| `logs/` | `stigtool.log` for troubleshooting (local to each PC) |
| `tests/` | automated tests: `python -m unittest discover tests` |

Back up `data/` to keep your rules and groups.

The tests need no extra files. The ones for the windows need a screen; on Linux without one, use
`xvfb-run python3 -m unittest discover tests`. `test_gui_walk.py` uses every button, menu entry, list and field of
every window, with *Yes* and with *No* to each question; that takes a few minutes. The others open every dialog at several screen sizes and display scalings and
check that its buttons can be seen, so run them after changing a dialog. Size new windows with `size_window` /
`show_modal` and put their buttons down with `pin_bottom` (in `src/gui.py`).
