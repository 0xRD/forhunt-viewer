# forhunt-viewer guide

The full reference: every feature, install details, the query language,
shortcuts, performance and internals. The [README](../README.md) is the short
version.

## Features

- **Open evidence directly.** Drop `.evtx` files, `$MFT` / `$J`, `.pf`, registry hives
  (`SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`, `Amcache.hve`), Outlook
  mailboxes (`.ost`, `.pst`), or a folder
  (File > *Open evidence folder…*): forhunt parses them in the background
  (cancellable) into a CSV identical to `forhunt parse -F csv`, which opens
  as one timeline sorted by `TimeCreated`. Files dropped together become one
  timeline. The CSV is cached (not written next to the evidence), so
  reopening is instant; File > *Export rows…* saves it, or a filtered part.
  The forhunt evidence path is set for you, so *Copy `forhunt show`
  command* works straight away. 56,930 events (67 MB, 12 logs) take 0.1 s.
- **Open firewall and VPN logs directly.** Drop the log of a firewall, a VPN
  gateway or the syslog server that collects them: see
  [Firewall and VPN logs](#firewall-and-vpn-logs).
- **Open JSON and cloud logs directly.** Microsoft 365, Entra ID, AWS
  CloudTrail, or any JSON: see [JSON and cloud logs](#json-and-cloud-logs).
- **Instant open.** The first rows show in well under a second, while a
  parallel, quote-aware pass indexes the file in the background. The index
  is cached, so reopening a 5 GB file takes under a second.
- **Bounded memory.** The file is never loaded as rows. The grid reads only
  the visible rows; the index is 2-7 % of the file size.
  - Sorting a long text column maps the file read-only while it resolves
    ties. The OS reports those pages as resident memory, but they are page
    cache and the OS can reclaim them; see D-013.
- **Filters.**
  - Per-column filter row ("contains").
  - Condition editor: equals, not equals, contains, not contains,
    begins/ends with, blank, not blank, in list / not in list (one value
    per line, e.g. a pasted IOC list), regex, `>` `>=` `<` `<=`, between
    (numbers and dates; `<=` and the end of `between` include the whole
    day, minute or second written, so `between 2024-03-01 and 2024-03-01`
    is that day).
  - Match all / any.
  - Excel-style value list with counts in the view and search, the most
    common, the rarest or the names first. It, and the cell menu's
    "= / ≠ this value", select exact values (case and spaces count).
  - Filter chips: click a chip to invert it (`Channel = Security` becomes
    `Channel ≠ Security`; operators without an opposite are wrapped in
    NOT), click it again to restore it, click its **×** to remove it.
    *Clear filters* removes all. Inversions are saved in sessions.
- **Query bar** (Ctrl+L): type the whole filter as text, e.g.
  `Channel = Security AND (EventID in (4624, 4625) OR Message contains failed)`,
  then Enter. The chips show what it became, and editing chips rewrites
  the text. Errors point at the character and say what was expected;
  nothing is applied until the whole query is valid. Column names and
  operators are suggested under the field: the arrows choose, Tab inserts. Recent queries are under *History*. See
  [Query language](#query-language).
- **Global search** in every column, with match highlighting and next /
  previous (F3). *Only matches* (on by default; your last choice is
  remembered) hides the rows without the search text; *Clear filters* also
  empties the search.
- **Row numbers.** If the file already has a row-number column
  (`RecordNumber`, `#`, `No.`, `Index`, `Line`, `Ligne`... whose values are
  a counter from 0 or 1 following the row position), the viewer's own `#`
  column is hidden and that column is used by *Go to row* (Ctrl+G) and the
  status bar; hover the status-bar row to see the file row. A column with
  gaps or repeats (time-sorted `EventRecordId`) is not taken. View >
  *Row numbers*: Auto / Always show # / Never show #, remembered per file.
- **Sorting.** Multi-column (click, shift-click), deterministic (ties keep
  file order). Click the `#` header to go back to file order, again for
  reverse file order (newest first in an appended log), a third time to
  clear: no sort job, whatever the file size.
- **Columns.** Show/hide, reorder, resize. Drag a header to move the column (a line shows
  the drop place, Esc cancels, the grid scrolls near its edges; a click still sorts); dropping
  across the frozen edge moves the edge by one. Double-click a header's right edge, or use
  *Auto-size column* / *Auto-size all columns* in the header menu, to fit the width to the
  widest value of the column (its value index when it has one, else every row of files up
  to 2 M rows, else the visible rows and 256 spread ones), up to the 400 characters a cell
  shows. Dragging an edge past the right of the grid scrolls and keeps widening the column;
  a horizontal scrollbar shows when the columns are wider than the window. *Freeze up to
  here* (right-click a header) pins the columns up to it at the left while
  you scroll sideways; *Unfreeze columns* (same menu, or View) lets them go.
  View > *Columns…* finds, shows, hides and reorders them in one list.
- **Selection.** Like a spreadsheet: click a cell, drag a rectangle (the
  grid scrolls near its edges), Shift+click or Shift+arrows to extend,
  Ctrl+click / Ctrl+drag to add or remove cells and ranges, Ctrl+A for all.
  The thin gutter at the left of each row selects whole rows (click,
  Shift+click, Ctrl+click, drag; the box in its header selects all).
  Cells and rows are one selection at a time: selecting cells drops the
  selected rows and the reverse. Selected rows behave like cells spanning
  every visible column (copy, tag, export, status bar size and count /
  sum of the numbers in small selections). A new filter, sort or column order clears the ranges and
  the row selection (positions change); the active cell follows its row.
- **Copy as a table.** Only the rows and columns that hold a selected cell
  are copied (Ctrl+click cells in columns A and D: A and D, not B and C;
  unselected cells of those rows and columns are left empty), in display
  order. *Copy with headers* (Ctrl+C) copies the column names, then the
  values; *Copy values* (Ctrl+Alt+C, Cmd+Option+C on macOS) leaves the
  names out. The default format is set in
  File > Settings: **Markdown** (default since 0.5), TSV (pastes cell by
  cell into Excel / LibreOffice / Google Sheets), CSV with `,` or `;`,
  JSON, JSONL or HTML. Without headers JSON / JSONL rows are arrays; a
  Markdown table always has the column names in its header row. **HTML** copies a table styled
  like the current theme and grid font, with the coloring rules (fill, text
  color, bold), all inline so it survives pasting into mail, Word,
  Confluence or a ticket; plain-text targets get tab-separated text. One
  cell is copied as its bare value. Edit menu or right-click: *Copy with
  headers*, *Copy values*, *Copy as ▸* (a format once, with or
  without headers), and in the cell menu *Tag / untag selected rows*, *Export
  selection…*. Values are the file's own (UTC, as written). Up to 1 M
  cells; beyond, use *Export selection…*.
- **Detail pane.** Every field of the selected row, including the extra
  fields of malformed rows. JSON cells (e.g. `Payload`) are pretty-printed.
  The field of the active cell is highlighted and scrolled into view, and
  follows the arrow keys; click a field name to select that cell in the
  grid (a hidden column's field is highlighted all the same).
  Right-click a field to filter to its value, exclude it or copy it.
  *Hide empty fields* leaves out the row's blank ones (how many is shown).
  Close the pane with its ×, Ctrl+D (or View) or Esc over it; the arrow at
  the right edge, Ctrl+D or View reopen it at the same width.
- **Cut cells.** A value wider than its column ends with a muted **…**:
  hover the cell for the whole value, click the … to open the detail pane.
- **Coloring rules** (View > *Coloring rules…*, or right-click a cell >
  *Color rows like this…*): a condition in the [query language](#query-language)
  (`Info contains Critical`, `EventID in (4624, 4625)`, `* contains mimikatz`
  for any column; case is ignored unless the condition ends with `cs`) plus a
  color of the theme's rule palette (red, orange, yellow, green, teal, blue,
  purple, gray: readable in every theme), as a fill and / or text color,
  optionally bold, for the whole row or only the matching cells. Rules can
  be disabled, reordered and deleted; the first rule covering a cell gives
  its style. *Count rows* shows how many rows of the view match each
  condition; the numbers go away when the filters or the rules change. Rules are saved in the settings as you edit them (the dialog
  shows where) and in sessions. **Rule sets**: *Save as set* keeps the
  rules under a name ("Logon events", "Persistence"...), then load, save,
  rename or delete sets in the dialog, or switch from View > *Rule set*.
  *Export… / Import…* share a ruleset as JSON; *Import as new set…* keeps
  a file as a set. Sessions remember which set they used. Only the rows on screen are
  evaluated, so scrolling costs the same with or without rules. The
  selected row keeps its selection color.
- **Duplicate / unique values**: right-click a header > *Highlight duplicates
  or unique values*: *Off*, *Duplicates* (2+ times), *Unique values* (once) or *Both*, counted
  over the filtered view (default) or the whole file; several columns at
  once. Blank cells are ignored, case follows the query bar's Aa setting.
  Cells get the theme's duplicate / unique color and a small bar at their
  left edge; the tooltip gives the number of occurrences, the header tooltip
  the totals. Dictionary columns are counted instantly, others in the
  background (the header shows the progress). Coloring rules win over the
  fill (the bar stays). At most 2,097,152 distinct values are counted per
  column (the header says "capped" past that).
  *Color each value* gives every distinct value its own color of the rule
  palette instead (eight colors, repeated past eight values) and keeps it
  wherever the value appears: in sorted order for columns with few values,
  else in the order they come into view. Nothing is counted.
- **Grouping.** Right-click a header > *Group by this column*, then again
  on other columns for nested groups (first chosen = outermost, like
  `Channel > EventId > User`). Group header rows show the value and the
  number of rows after the active filters, search and query, at every
  level; blank cells form a `(blank)` group. The group bar above the grid
  shows the levels in order: click one to sort its groups by value or by
  count (ascending / descending, per level; rows inside a group keep the
  row sort), move it in or out, or remove it; *Expand all* / *Collapse
  all* / *Clear grouping*. A new level starts as an overview: every group
  collapsed, largest first (Settings change both). *Hide grouped columns* (group bar; default in
  Settings) leaves the grouped columns out of the grid, copy and export of
  the visible columns, since their value is in the group headers; they
  come back at their place when the grouping goes. Click a header's arrow (or double-click it, or
  Left / Right on a selected header) to close / open it. Right-click a
  group header: *Filter to this group* (exact-value chips) or *Exclude
  this group* (a chip for an outer group, a `NOT (...)` query term for a
  nested one). Selection, copy, tagging and export skip the header rows;
  *Export* writes the view's rows flattened in group order (collapsed
  groups included). Grouping is saved in sessions. Indexed (dictionary)
  columns are counted from their index; others are read in a parallel
  pass with progress (Esc cancels). Past 1,000,000 groups the grouping is
  refused with a warning in the group bar.
- **Sigma detection.** Run 4,000+ Sigma and Hayabusa rules over a timeline,
  with forhunt's engine built in (no Hayabusa, nothing to install):
  - *Settings > Detection rules*: a catalog of public rule sets, each
    downloaded on request, updated or removed, with its licence:
    [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) and
    [SigmaHQ](https://github.com/SigmaHQ/sigma) (Detection Rule License 1.1),
    [mdecrevoisier](https://github.com/mdecrevoisier/SIGMA-detection-rules)
    (CC0), [mbabinski](https://github.com/mbabinski/Sigma-Rules) (GPL-3.0),
    [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) (Apache-2.0).
    Add folders of your own rules, each with how it uses `logsource`: *Auto*
    (rules naming a `Channel` run as written, others on the logs their
    logsource names), *Sigma*, *As written*. Minimum level, noisy rules.
  - Generic Sigma rules run where their events are: `process_creation` on
    Sysmon 1 and Security 4688 (with its field names), `service: security` on
    the Security log... Correlation rules (`event_count`, `value_count`,
    `temporal`...) and `| count() by` mark the rows of each burst.
  - **Detect** in the toolbar (or *Detection > Run Sigma detection*,
    Ctrl+Shift+D) runs them over the whole file in the background (progress,
    Esc cancels). Explicit by design: nothing runs on its own.
  - Matched rows get a mark of their most severe level in the row gutter and,
    from a level you choose (default medium), a fill of the level color, so
    detections stay visible among the events around them. Your coloring rules
    win over the fill. Cells of the fields a rule tests are marked too.
  - The **Detections panel** lists the rules that matched, by level, with
    counts: click a rule or a level to filter the view to its rows (a chip you
    can invert or remove like any filter).
  - Two columns end the grid once detection has run: **Sigma level** (the
    row's most severe level, in its color) and **Sigma rules** (the titles,
    most severe first), empty on rows without a detection. Type in their
    filter-row fields to keep the rows whose level or rule titles contain the
    text (case ignored); *Clear filters* clears them. The global search
    (Ctrl+F) finds their text too. Click the *Sigma level* header to sort by
    level: most severe first, then the reverse, then off (rows of one level
    stay in file order; a column sort replaces it). They are copied like any
    column (not exported).
  - The **detail pane** lists the selected row's rules, one short entry
    each: level, title and author (the rule licence asks for it), in a list
    that scrolls so the row's fields stay in view. Hover an entry for the
    description, ATT&CK, false positives and references.
  - Works on forhunt and EvtxECmd CSVs (event fields from `Payload`) and on
    any CSV whose columns are named like event fields. The rows a rule cannot
    match are not read (`Channel` / `EventId` dictionaries). 1.65 M rows with
    the full rule set: 4.9 s on 4 cores. Results are the same as `forhunt sigma`
    on the logs themselves (all eight public sets: 19,142 identical
    detections), except rules testing an event's `Version`, `Task` or
    `Opcode`, which no CSV layout keeps (the panel says how many).

  - **How it runs.**
    1. Downloaded sets are unpacked (size limits, no links) into the rules
       folder:
       - Windows: `%LOCALAPPDATA%\forhunt-viewer\rules`
       - macOS: `~/Library/Application Support/forhunt-viewer/rules`
       - Linux: `~/.local/share/forhunt-viewer/rules`
    2. Rules are compiled once in the background (*Reload rules* after editing
       your own).
    3. *Detect* picks, from the `Channel` / `EventId` columns, only the rows
       some rule can match.
    4. Those rows are rebuilt as events (fields from `Payload` or from the
       columns) and matched in parallel. A rule is evaluated only when one of
       its literals is found in the row.
    5. Correlations then run on the time column. With no time column they are
       skipped, and the panel says so.
    6. The results are bitmaps per rule and per level. They drive the gutter
       marks, the fill, the panel and the filters without scanning the file
       again.

  > **Warning: some Sigma rules can trigger antivirus / EDR detections.** Rule
  > files contain the strings they detect: malware and attack tool names,
  > command lines, encoded PowerShell, mimikatz keywords. Some security
  > products flag them when they are downloaded or read, and may quarantine
  > part of a set or raise an alert on the analysis machine. Download rules
  > where that is expected, or exclude the rules folder above with your
  > security team's approval. The viewer only reads rules: it never runs
  > anything they contain.

- **What else happened at that moment?** Right-click a row > *Show events
  around this time* > *± 1*, *± 5* or *± 30 minutes* (Ctrl+E: ± 5), or
  *Other duration…* (`90` minutes, `1h30`, `2d`: up to a year). The time
  is the clicked cell's if its column holds times, else the row's main time
  column; the menu names the one used. Your filters, query, sort and grouping
  are set aside, and every event in the window is shown in time order with
  your row selected in the middle. Both ends are included, to 100 ns; the
  search text stays highlighted.
  - **Only the events that match your filters**: with filters in force, the menu
    has each width a second time, *my filters kept*. *Keep my filters*, above the
    grid, switches between those and every event, and names the filters on
    hover. They follow your tags, and are changed in the previous view, not
    here. Ctrl+E shows every event; from inside, it keeps the choice made.
  - The marker above the grid changes the width, keeps only the row's
    computer, and goes back to the row when you click its time. It says how
    many rows have no readable time: they cannot be placed in the window.
  - Filters you add there combine with the window, and *Clear filters*
    removes only those. Use the command again on another row to move the
    window. *Back to previous view* (Ctrl+Shift+E) always returns to the view
    you started from, exactly as it was.
- **IOCs of the file** (Detection > *List IOCs*): every IP address, domain,
  URL, hash (MD5, SHA1, SHA256) and e-mail address of the file, in a tab next
  to it, with the number of events and the first and last time seen. 2 GB take
  about 1.3 s on an M4 Pro.
  - Defanged values (`1.1.1[.]1`, `hxxp://`) are counted with the normal
    ones. Internal addresses and names (private ranges, `.local`, the domains
    of the file's own computers) are hidden until you untick *Hide internal*.
  - In its search field several words mean any of them: paste a list of IOCs
    to see which are present.
  - **From an IOC to its events**: double-click it or press Enter. The grid
    shows as many rows as the list says, under an `IOC:` chip you can invert or
    remove. The other filters are cleared; your column filters and query stay
    in the query history. Right-click to tag its events, or copy it, defanged
    or as CSV.
  - **From an event to its IOCs**: right-click a cell or a field of the detail
    pane > *Look up in IOCs*.
  - While the IOCs tab is in front, menu entries about the file are greyed: go
    back to its tab to use them. *Close tab* closes the IOCs tab, not the file.
  - The list stops at 500,000 distinct IOCs, and says so.
- **Check IOCs at AbuseIPDB and VirusTotal**, with your own API key (Settings >
  *Lookups*). One click checks every line listed and not checked yet: filter
  first to check fewer. AbuseIPDB takes IP addresses, VirusTotal everything but
  e-mail addresses.
  - **What leaves the machine**: only the values you check, over HTTPS, and
    only after a click. Internal addresses and names, e-mail addresses and URLs
    holding a user name or an `@` are never sent. Reports are read; no file or
    URL is submitted.
  - **It is not private.** Both services learn what you ask about, which can
    reveal an investigation, and VirusTotal says it adds queried values to its
    dataset. The app says so before the first check at each service.
  - The key is kept in the system's credential store (macOS Keychain, Windows
    Credential Manager, the Linux Secret Service), never in the settings, a
    session or a log. Without such a store it stays in memory until the app
    closes, and Settings says so.
  - Free keys are limited (AbuseIPDB: 1,000 checks a day; VirusTotal: 4 a
    minute, 500 a day), and both services forbid commercial use of them: paid
    work needs a paid plan ([AbuseIPDB](https://www.abuseipdb.com/legal),
    [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api)).
  - *Not found* does not mean clean.
- **Tags and notes** on rows (Ctrl+T, again to untag; rows with a note keep it when several are untagged; *Note…*); *Tagged* in the toolbar shows only them. They
  are kept by saving a session: closing a tab, reopening it with other
  options or quitting asks first when some are not saved.
- **Bad rows** (wrong field count, broken quotes) are counted and can be
  shown. A malformed file never crashes the viewer.
- **Export** of the current view, the tagged rows or the selection to CSV
  or JSONL (visible columns, display order; grouped: in group order).
  Fields beyond the header are left out: the status bar says how many rows
  have some, and the detail pane shows them.
- **Sessions.** Save and restore filters (query included), columns, sort,
  grouping, tags, coloring rules and duplicate highlights as JSON. A session
  of evidence or of a log knows which files it was made from: they must still be
  at the same place if the cache was emptied. When tagged rows no longer hold
  what they did, loading the session says so.
- **Files that change.** If the file is changed on disk while it is open, a bar
  under the toolbar says so, with *Reopen*. Rows added later are not shown until
  then; if it was written over, copy and export wait for it too.

- **Files.**
  - Tabs, drag and drop, recent files.
  - Encodings: UTF-8 (with or without BOM), UTF-16LE/BE, Windows-1252.
  - Delimiters `,` `;` tab `|`, auto-detected; a `.psv` file is read as
    pipe-separated (`.tsv` / `.tab` as tab-separated) unless its lines say
    otherwise. Click the delimiter in the status bar to split the columns on
    another one (or any character) at once. When the header row was only a
    guess, the status bar says so; File > *Reopen with options…* sets the
    header and delimiter by hand.
  - Dates: detected per column in many shapes: ISO 8601 / RFC 3339 (basic
    format, 3-9 fraction digits, offsets), RFC 2822, d/M and M/d (12 h
    clocks), month names in English and French, Apache CLF, year-less syslog
    (the year assumed from the file date is flagged), Unix s / ms / µs / ns,
    FILETIME, .NET ticks, Chrome/WebKit, and Excel / Cocoa / day counts when
    the header says so ([DATE-FORMATS.md](DATE-FORMATS.md); the
  date dialog has a cheat sheet).
    Right-click a header > *Date format…* to pick a preset, type a custom
    `strftime` format (live preview, unparsable count), set the zone of
    times without an offset or the year of year-less dates; the choice is
    kept in sessions and per file. Epoch numbers show as times.
    A range filter shows on its chip how many cells it could
    not read as dates or numbers, so rows are never left out silently.
- **Display time zone.** Times are converted for display only, also to UTC
  when they are written with another offset; the data stays as in the file. In date filters (`>`, `<`, between), a time typed
  without an offset means the display zone, like the times shown (a day
  is 23 or 25 hours across a DST change); `Z` or `+02:00` is taken as
  written. Text matching on time columns (filter row, contains, global
  search) matches the file's values (UTC for forensic tools): the filter
  chip and the search box say so in orange when the zone is not UTC. Time
  columns adapt their width to the zone, unless you set it by hand.
- **Themes.** View > Theme: Dark, Dark soft, Dark high contrast, Light,
  Light high contrast, Dracula, Solarized dark / light, Nord, Gruvbox dark,
  or System (follows the OS light / dark setting). Hovering an entry previews
  it. Every theme passes WCAG AA contrast for text, the high-contrast ones
  AAA, and buttons, toggles, fields and chips have an outline of at least
  3:1 against the toolbar (checked by tests; a theme may set
  `control_border`, otherwise it is derived). A theme is one JSON file
  (`crates/fhv-app/assets/themes/`); your own go in `<config>/themes/*.json`
  (config = `~/Library/Application Support/forhunt-viewer` on macOS,
  `%APPDATA%\forhunt-viewer` on Windows, `~/.config/forhunt-viewer` on Linux).
- **Settings** (File > Settings…): theme, grid font (bundled JetBrains Mono
  or Inter, any installed font, monospaced only by default, or a font file),
  grid font size 8-32 pt (rows follow), and a separate UI scale for menus,
  panels and dialogs, the default copy format, and whether new tabs hide
  grouped columns. Changes apply at once, to all tabs, and are saved;
  *Reset to default* restores them. A font file that cannot be read is
  refused and the grid keeps its font.
- **Updates.** Help > *Check for updates…* asks GitHub for the latest release
  and shows what is new, with a button for its download page and *Copy link*
  for a machine without Internet access. Nothing is downloaded or installed.
  *Check for updates at start* (there, and Settings > *Copy, groups, cache*) is
  off by default; when on, a newer version shows as a button in the menu bar.
  GitHub sees your IP address and the version you have, nothing else.
- **Idle means idle**: no repaint without input or running work (0 % CPU),
  10 repaints per second for progress while a job runs (1 per second in the
  background).
- **forhunt integration.** When a `ForhuntId` column is present:
  - copy `forhunt show <id> -p <evidence>` from a row's context menu;
  - export the tagged ids (one per line, TAB, note) for the forhunt skill
    report.

### Firewall and VPN logs

**Beta**: checked against public samples, not yet against many real networks.
If a log is read wrong or not at all,
[open an issue](https://github.com/0xRD/forhunt-viewer/issues/new) with the
vendor, the version and an anonymised line (no real address, name or user).
The original line is always in `Raw`: check it before you conclude.

The [supported vendors](../README.md#supported-firewalls-and-vpns-beta) are
recognised by content, whatever the file name (`.gz` included), line by line:
one syslog file may hold several devices. Files opened together become one
timeline; an evidence folder gives one tab for the Windows evidence and one
for the firewall logs found in it.

- **Same columns for every vendor**: `TimeCreated`, `Product`, `Computer`,
  `Category` (traffic, threat, web, dns, vpn, auth, admin, system), `LogType`,
  `MsgId`, `Severity`, `Action` (the vendor's word), `Outcome` (allowed,
  blocked, success, failure), source, destination and NAT addresses and ports,
  `Protocol`, `Application`, `User`, `Rule`, zones, bytes, `Duration`, `Url`,
  `Threat` and `Message`. Failed VPN logins of any vendor:
  `Category in (vpn, auth) AND Outcome = failure`.
- **Nothing is lost.** The vendor's other fields are in `Fields` (JSON; for a
  few Palo Alto and pfSense line types only the main ones), the whole
  line in `Raw`, with its `File` and `Line`. Lines no parser knows are
  rows too, with an empty `Product`; only blank lines and `#` headers are not.
- **Times** are UTC when the line gives its time zone. When it does not, the
  time is the device's own clock and `TimeNote` says `no time zone`: do not
  compare it with UTC events before correcting it. The display time zone
  moves these times too, as if they were UTC. A time without a year
  (`Mar  2 10:15:30`) takes the latest year that does not put it after the
  date of the file, and `TimeNote` says so: a file copied years later, without
  its date, gets the wrong year.
- **Source and destination.** `SrcIp` opened the connection. Cisco ASA writes
  its addresses in another order for outbound connections: they are turned,
  also on the closing lines when the opening one is in the log. When it is
  not, and on the closing lines of pings, `Fields` has a `Direction` that says
  who started it is not known. For VPN events `SrcIp` is the remote end, and `BytesSent`
  is what it sent.
- **File > Open as** forces a file to be read as a firewall log, or as plain
  text.
- Not read: tables exported from Check Point's console (open them as CSV).
  JSON exports (Palo Alto Cortex Data Lake, F5 telemetry) open as
  [any other JSON](#json-and-cloud-logs), without the common columns.

### JSON and cloud logs

**Beta**: checked against public samples, not yet against many real tenants.
If a log is read wrong,
[open an issue](https://github.com/0xRD/forhunt-viewer/issues/new) with the
product and an anonymised record. The original record is always in `Raw`:
check it before you conclude.

JSON is recognised by content, whatever the file name (`.gz` and the UTF-16
of PowerShell included): one record per line (JSON Lines), records one after
the other, a list, or a list inside an object, such as CloudTrail's `Records`
or an Elasticsearch answer. Files opened together become one timeline for the
cloud logs and one table for the others.

- **Cloud logs**: the [supported ones](../README.md#supported-json-and-cloud-logs-beta)
  get the same columns.
  - `Category`: auth, admin, read, mail, file, data, threat or dlp; empty
    when the record does not tell.
  - `Outcome`: success or failure. For a Microsoft 365 logon it comes from the
    operation and `LogonError`, because `ResultStatus` is "Success" on failed
    logons too. An Entra ID sign-in with any error code is a failure,
    interruptions such as an MFA prompt (50074, 50076) or "Keep me signed in"
    (50140) included: read `ErrorCode` and `Message`.
  - `Message`: what matters most in the record, such as the parameters of
    `New-InboxRule`, the old and new values of a change, the subjects of mails
    or the reason of a failure.
  - `Session`: the session (Microsoft) or the access key (AWS). Filter on it
    to follow one intruder.
  - `SrcIp` is empty when AWS gives the name of a service instead; the name
    is in `Fields`.
- **Microsoft 365 audit exports** (Purview, `Search-UnifiedAuditLog`) are CSV
  files with the record in an `AuditData` column: that record is read, and
  the other columns that say something else are in `Fields`, under
  `(other columns)`. Excel cuts cells at 32,767 characters: a record cut that
  way keeps its time, user and operation, and a note says so. A date like
  `3/4/2021 5:06:07 PM` is read only if the other rows of the file tell which
  number is the month.
- **Any other JSON** gets one column per field, `a.b` for a field inside
  another, at most 250; rarer fields are in `Fields`. `TimeCreated` is taken
  from the field that looks most like the time of the record, named in the
  status bar: check it is the one you want. When a record does not have that
  field, another one is used and `TimeNote` names it. The original field keeps
  its column.
- **Times** are in UTC when the record gives its time zone, or when the
  service documents its times as UTC (Microsoft 365). Otherwise the time is
  as written and `TimeNote` says `no time zone`. Dates like `07/10/2023` are
  not read as times: the month could be either number.
- **Nothing is lost.** A damaged or unknown record is a row too, and a note
  on opening counts them. `Line` is where the record starts in the file. When
  the records are a list inside an object, the note names what stands beside
  the list, which is not shown.
- An evidence folder gives a tab for its cloud logs and one for its other
  JSON files that hold several records with a time; configuration files are
  left out.
- **File > Open as** forces a file to be read as JSON, or as plain text (an
  audit export then opens as the CSV it is).
- Limit: one record can have 256 MB.

### Web server and proxy logs

**Beta**, like the firewall logs, and read the same way: recognised by content,
one timeline for the files opened together, every line a row, the original in
`Raw`. The [supported servers](../README.md#supported-web-servers-and-proxies-beta)
fill the firewall columns, plus:

- **`Method`, `Status`, `Host`, `Url`, `UserAgent`, `Referer`**. `Host` is the
  site asked for. `BytesReceived` is what the client received, `Duration` is in
  seconds. The rest (IIS substatus, HAProxy timers and termination state,
  Squid hierarchy) is in `Fields`.
- **`Outcome`** follows the status: allowed below 400, blocked for 403 and for
  what Squid denied, failure for a 401 or 407 that names a user. Other errors
  leave it empty. Failed logins in the Apache and Nginx error logs are
  `Category = auth AND Outcome = failure`; ModSecurity alerts are
  `Category = threat`.
- **`Product`** is `Apache / Nginx` for access logs: both write the same format,
  and so do lighttpd, Tomcat and others. Their error logs differ, and are named.
- **`SrcIp` is who connected to the server**: behind a load balancer, that is
  the load balancer. An `X-Forwarded-For` the log holds is in `Fields`; clients
  can forge it. A client logged by name instead of address is there as `SrcHost`.
- **The client writes much of these lines**: URL, user agent, referrer, host.
  Error logs do not always escape them. When an Nginx line names several
  clients, `Fields` has a `ClientNote`: check `Raw`.
- **IIS** columns are those of the `#Fields` line, also when they change within
  the file. A line that does not have as many values is kept unread, not
  shifted. Lines cut out of their file are read if they have IIS's default
  columns. The `+` IIS writes for spaces are spaces again in `UserAgent` only.
- **Times**: IIS and W3C logs are in UTC, access logs give their zone. Error logs
  and HAProxy do not (`TimeNote`); for HAProxy, the zone is worked out when the
  syslog header gives its own. HAProxy and access logs give the time the
  request arrived, Squid the time it ended.
- Not read: custom formats that move the client, the time or the request from
  their usual place.

### Limits

- Line endings: LF and CRLF. Files with old Mac line endings (CR only) are
  read as one long row.
- Up to 4 294 967 295 rows per file.
- IOCs: names under rare domain endings can be missed outside of columns that
  hold hosts, and so can Unicode domains. The list and the results of the checks are not saved.

### Forensically sound

- Inputs are opened read-only and never modified.
- Exports and sessions cannot land on an open file or on evidence: writing to
  the evidence a tab was parsed from, or anywhere inside an opened evidence
  folder, is refused (also through links and hard links, and after loading a
  session).
- Index caches, UTF-16 conversions, settings and sessions go to the OS
  cache/config directories or a location you choose, never next to the
  evidence:
  - Linux: `~/.cache/forhunt-viewer`;
  - macOS: `~/Library/Caches/forhunt-viewer`;
  - Windows: `%LOCALAPPDATA%\forhunt-viewer`.
- Converted UTF-16 / Windows-1252 files need disk space in the cache
  directory (UTF-16: up to the original size; Windows-1252 with many
  accented letters: up to twice).
- The cache stays under 20 GiB (oldest files are removed first), and
  Settings > *Copy, groups, cache* shows its size and empties it.
- A cached index is reused when the path, size, modification time and a
  sample of the content (first, middle and last 64 KiB) match. A file
  changed elsewhere in its middle, with size and mtime preserved, would
  need a cache clear.

## Install

Downloads are on the [Releases](https://github.com/0xRD/forhunt-viewer/releases)
page. Each file has a `.sha256`, and `SHA256SUMS` lists them all.

| OS | Package |
|---|---|
| macOS (Apple Silicon) | `forhunt-viewer-<v>-macos-arm64.dmg` |
| Windows x86_64 | `forhunt-viewer-<v>-windows-x86_64.msi` (installer) or `.zip` (portable) |
| Linux x86_64 | `forhunt-viewer-<v>-linux-x86_64.AppImage` or `.tar.gz` |

The builds are **not code-signed** (no Apple Developer ID or Windows
certificate yet):

- **macOS (Apple Silicon).** Drag the app to Applications. The app is not
  notarized, so the first launch is blocked ("Apple could not verify..."):
  open *System Settings > Privacy & Security*, click *Open Anyway* next to
  the forhunt-viewer message and confirm (macOS 15 and later no longer offer
  right-click > *Open* for this). Alternatively, after checking the SHA-256:
  `xattr -dr com.apple.quarantine /Applications/forhunt-viewer.app`.
  Intel Macs: build from source (below).
- **Windows.** SmartScreen may warn: *More info > Run anyway*. The last page
  of the installer offers to start the application. To update, run the new
  `.msi`: it replaces the installed version. Without any page, from an
  administrator prompt: `msiexec /i forhunt-viewer-<v>-windows-x86_64.msi /qn`.
- **Linux.** `chmod +x forhunt-viewer-*.AppImage`. The tarball holds the
  binary, a `.desktop` file and an icon.

The window needs OpenGL 2.0. Where the graphics driver has none (some virtual
machines and remote sessions), a message says so. The x86_64 version also runs on
Windows 11 for ARM.

Homebrew (Apple Silicon): `brew install --cask 0xrd/tap/forhunt-viewer`.

From source (Rust 1.97; the toolchain is pinned in `rust-toolchain.toml`):

```bash
cargo install --git https://github.com/0xRD/forhunt-viewer fhv-app
```

On Linux, building also needs `libxkbcommon-dev`, `libwayland-dev`,
`libx11-dev` and `libgl1-mesa-dev` (or your distribution's equivalents).

## "Open with"

forhunt-viewer adds itself to the *Open with* menu for CSV/TSV files and
Windows event logs (`.evtx`; also folders on macOS). It never becomes the
default application unless you choose it.

- **macOS.** Right-click a `.csv`, `.evtx` or folder > *Open With* >
  *forhunt-viewer*. (Finder learns about the app once it is in Applications
  and has been opened once.)
- **Windows (MSI).** Right-click a `.csv` / `.tsv` / `.evtx` > *Open with* >
  *forhunt-viewer*. To make it the default: *Choose another app* > tick
  *Always*.
- **Linux.** Install the `.desktop` file:

  ```bash
  install -Dm644 forhunt-viewer.desktop ~/.local/share/applications/forhunt-viewer.desktop
  install -Dm644 forhunt-viewer.png ~/.local/share/icons/hicolor/256x256/apps/forhunt-viewer.png
  ```

  Then use *Open With > forhunt-viewer* in your file manager. To make it the
  default: `xdg-mime default forhunt-viewer.desktop text/csv`.

Command line: `forhunt-viewer [PATH...]` (CSV/TSV files, `.evtx`, `$MFT`,
`$J`, `.pf`, registry hives, `.ost`, `.pst` or evidence folders).

## Query language

The query bar above the chips holds the column filters as text. Applying a
query (Enter or *Apply*) replaces the column filters (the search box,
*Tagged*, *Bad rows* and the sort are not touched): each top-level
`AND` term that one column's filter can hold (a condition, an `OR` of
conditions on one column, an exact `in` list) becomes that column's chip;
the rest (an `OR` across columns, `NOT` of a group...) becomes one
`query:` chip. Clicking a chip inverts it and the text follows; **×**
removes it. Esc in the bar goes back to the filters in force.

```ebnf
query     = [ or_expr ] ;
or_expr   = and_expr { "OR" and_expr } ;
and_expr  = unary { "AND" unary } ;
unary     = "NOT" unary | primary ;
primary   = "(" or_expr ")" | condition ;
condition = column test [ "cs" | "ci" ] ;
column    = name | "*" ;                      (* * = any column *)
test      = ( "=" | "==" | "!=" | "<>" | ">" | ">=" | "<" | "<=" ) value
          | ( "contains" | "startswith" | "endswith" | "regex" | "matches" ) value
          | "between" value "and" value
          | "in" "(" [ value { "," value } ] ")"
          | "is" [ "not" ] "blank"
          | "not" test ;           (* "not contains", "not in" are operators *)
name      = value ;
value     = bare | '"' { char | '""' } '"' | "'" { char | "''" } "'" ;
bare      = char { char } ;  (* no space ( ) , = ! < > " ; not AND / OR / NOT *)
```

- Keywords are case-insensitive. Precedence: `NOT` > `AND` > `OR`.
- Quote column names and values with spaces or symbols: `"Event ID" = 4624`,
  `Path = "C:\Program Files\x.exe"`. Inside double quotes, `\"` is a quote
  and `\\` a backslash (`"say \"hi\""`, `"C:\\path"`); a quote can also be
  doubled (`"say ""hi"""`). Any other backslash is itself, so paths and
  regexes need no escaping (`"\d+"`). Single quotes keep everything as
  written: use them for a regex that needs `\\`.
- The bar colors column names, operators, quoted text, escapes and AND /
  OR / NOT as you type, and underlines in red the part it cannot read (an
  unknown column, a missing value).
- Column names match exactly, else ignoring case. An unknown column is an
  error that lists the closest names.
- Case: the **Aa** toggle sets whether conditions match case; `cs` / `ci`
  after a condition overrides it for that condition. Regexes also accept
  `(?i)`.
- `col not startswith x` inverts one condition (like clicking its chip);
  `NOT (...)` inverts a group. Both give the same rows.
- Dates: `>`, `>=`, `<`, `<=` and `between` follow the display time zone
  rules above (a date without an offset means the display zone; `<=` and
  the end of `between` include the whole day / minute / second written).
- At most 128 levels of `NOT` and parentheses, and 64 KiB of text.

Examples:

```text
Channel = Security AND (EventID in (4624, 4625) OR Message contains "failed") AND NOT User startswith SYSTEM
TimeCreated between "2024-03-11 09:00" and "2024-03-11 18:00" AND EventID = 4688
CommandLine regex '-enc\s+[A-Za-z0-9+/=]{40,}' OR CommandLine contains mimikatz
User in (Administrator, admin) cs AND LogonType not in (3, 5)
* contains 10.0.0.5
TargetUserName is not blank AND NOT (IpAddress = "-" OR IpAddress = "::1")
```

## Keyboard shortcuts

| Keys | Action |
|---|---|
| Ctrl+O | open files |
| Ctrl+W | close tab |
| Ctrl+Tab / Ctrl+Shift+Tab | next / previous tab (Ctrl on macOS too) |
| Ctrl+, | settings |
| Ctrl+F | global search (matches also stand out in the detail pane) |
| Ctrl+L | query bar (Enter applies, Tab completes, Esc reverts) |
| Ctrl+D | show / hide the detail pane (or its × button) |
| Ctrl+T | tag / untag the selected rows |
| Ctrl+Shift+D | run Sigma detection (no rules yet: opens Settings > Detection rules) |
| F3 / Shift+F3 | next / previous match |
| Ctrl+E / Ctrl+Shift+E | events around the selected row's time / back to the previous view |
| Ctrl+G | go to row (`#` column, or the file's own row-number column) |
| Arrows, PgUp/PgDn, Ctrl+Home/End | move the selection |
| click / drag, Shift+click, Ctrl+click | select a cell / a range, extend it, add or remove cells and ranges |
| Shift+arrows | extend the range |
| Ctrl+A | select all cells |
| row gutter (left edge): click, Shift+click, Ctrl+click, drag | select rows |
| Ctrl+C | copy the selection with its column names, in the default format (one cell: its value) |
| Ctrl+Alt+C | copy the selected values only, without column names |
| Ctrl+Shift+C | copy the active row as indented JSON (right-click a cell for tab-separated) |
| click / Shift+click a header | sort / add a sort column |
| Left / Right on a group header, click its arrow, double-click it | close / open the group |
| right click | header and cell menus |
| middle-button drag in the grid | pan left / right and up / down |
| Esc | close the dialog or menu in front, else cancel the running operation |
| Ctrl+= / Ctrl+- / Ctrl+0, Ctrl+wheel | grid font larger / smaller / default size |

On macOS, Ctrl is Cmd (menus and tips show the right key).

## Performance

Measured on a 4-core cloud VM (Xeon 2.1 GHz, 15 GiB, virtio disk), warm
page cache unless noted. Details, commands and more results are in
[PERF.md](PERF.md).

| 5 GB file | hayabusa layout, 20.3 M rows | forhunt layout, 8.7 M rows |
|---|---:|---:|
| first rows on screen | 20-35 ms | 26-75 ms |
| row index (cold / warm) | 2.6 s / 1.3-1.9 s | 2.7 s / 1.7-1.9 s |
| column indexes | 3.8 s | 4.0 s |
| reopen with cached index | 0.45-0.66 s | 0.06-0.30 s |
| index size (rows + columns) | 362 MiB (6.7 %) | 202 MiB (3.8 %) |
| `in` / `not in` on an indexed column | 4-17 ms | 1-6 ms |
| `contains` on one text column | 0.55-1.0 s (then cached) | 0.5-2.0 s |
| global search | 0.6-0.8 s | 0.4 s |
| sort by time / indexed column | 0.17-0.32 s / 0.2 s | 0.02-0.08 s |
| sort by number | 2.2 s | 1.1 s |
| scrolling, frame CPU p99 (software OpenGL) | 11.3 ms | 10.1 ms |

Known slow case: a full sort of a long free-text column over 20 M rows takes
~11 s (it stays responsive and can be cancelled). The same sort on a filtered
view of 1 M rows takes 0.8 s. See docs/DECISIONS.md D-013.

## How it works (short)

- `crates/fhv-engine` is a headless library.
  - **Row index.** A parallel row scanner runs a CSV state machine for
    every possible starting state at once. It packs the states into one
    byte and skips non-special bytes 8 at a time.
  - **Index storage.** About 4 bytes per row.
  - **Column indexes.**
    - roaring bitmaps per value of low-cardinality columns;
    - parsed times plus a sort permutation for the main time column.
  - **Filters.** Cached bitmaps, combined with bitmap algebra.
  - **Scans.** Text columns are scanned in parallel, behind a regex
    prefilter.
  - **Tests.** Property-tested against naive implementations.
- `crates/fhv-netlog` reads firewall and VPN log lines: a line in, a record
  with common field names out. It depends on `regex` only.
- `crates/fhv-jsonlog` finds the records of a JSON file and reads them: cloud
  records into common columns, any other into one column per field. It uses
  `fhv-netlog` for the times.
- `crates/fhv-app` is the egui/eframe application with a custom virtual
  grid. Its scroll position is a row index, so huge files scroll smoothly
  (measured: 20 M real rows, and 1 B synthetic rows in an early grid
  prototype).
- `tools/csv-gen` generates synthetic, seeded test data: forhunt / EvtxECmd,
  MFTECmd, Hayabusa, plaso layouts, and an edge-case suite.

More: [DESIGN.md](DESIGN.md),
[DECISIONS.md](DECISIONS.md) (every design decision, with
measurements), [PERF.md](PERF.md),
[ROADMAP.md](ROADMAP.md) and [CHANGELOG.md](../CHANGELOG.md).

## Testing

Filters, sorts and exports are checked against an independent
implementation, not against the viewer itself: a Python oracle (its own CSV,
time and number parsing) recomputed about 105,000 queries on a real
two-host lab timeline (56,930 events, French-locale Windows) and on every
synthetic layout and edge case (quoted newlines, UTF-16, Windows-1252,
ragged rows): every operator on every column, with and without case
sensitivity, value lists, AND/OR/NOT trees, global search, sorts, tags and
export round trips, with no mismatch. Unit, property and UI tests
(egui_kittest) run in CI on Linux, macOS and Windows.

## Development

```bash
scripts/check.sh          # fmt, clippy -D warnings, all tests
scripts/check-gen.sh      # csv-gen output is deterministic (checksums)
cargo run --release -p csv-gen -- gen --layout forhunt --size 1G -o big.csv
cargo run --release -p fhv-bench -- index big.csv
cargo run --release -p fhv-bench -- query big.csv --ops bench/forhunt.ops
```

Test data is always generated. Never commit real evidence or logs.
