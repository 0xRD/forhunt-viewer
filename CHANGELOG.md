# Changelog

## 0.14.0 (2026-12-26)

- **Check for updates** (Help menu): says if a newer version is out, what is new
  in it, and opens its download page. Nothing is installed by itself. *Check
  for updates at start*, off by default, is there and in Settings.
- **Show events around this time** can keep the filters (#50): the menu has a second
  set of widths, *my filters kept*, and *Keep my filters* above the grid switches
  between them and every event. Without them it works as before, Ctrl+E included.
  *Other duration…* takes any width up to a year: `90`, `1h30`, `2d`.
- Links open the browser: *Open an issue* on the start page, and those of the
  detection rules and their sources did nothing. If no browser opens, the
  address is shown, to copy.
- When the window cannot be opened (no OpenGL 2.0, as in some virtual machines
  and remote sessions), a message says why and what to try, instead of nothing.
- Column filter: a long value no longer covers its count, nor widens the window.
  It is cut, and shown on hover.
- **Windows installer**: it now has pages, and the last one offers to start
  forhunt-viewer. Silent installs (`msiexec /i ... /qn`) start nothing.
- The Start menu shortcut names its icon the way Windows expects.
- Release pages on GitHub list what changed, from this file.

## 0.13.1 (2026-12-22)

Fixes from a review of the whole application. Logs and JSON files are read again
the first time they are opened, and indexes are rebuilt.

Evidence and sessions:

- After loading a session of evidence or of a log, an export could overwrite the
  evidence itself. A session now names its evidence: it is protected as when it was
  opened, and it is read again if the cache was emptied. Sessions saved by older
  versions cannot do this, and say so.
- A session keeps the header and delimiter choice (tags moved to other rows
  without it), warns when a tagged row no longer holds what it did, and names the
  filters and sorts it cannot restore.
- A file changed while it is open is reported, with a *Reopen* button. Copy and
  export are refused if it was written over: the rows shown could mix old and new
  content. A row that cannot be read shows empty cells and an error, not the
  cells of another row.
- An export that is cancelled or fails leaves the file it was replacing.

Wrong rows or times:

- A column of dates such as `03/04/2024` could be read month first when the
  first day above 12 came after 10,000 rows. Version numbers (`6.1.7601`)
  are no longer dates.
- With the display zone UTC, a time written with another offset (`+02:00`) is
  converted, as in the other zones.
- `* >= time` in the query bar uses the display zone.
- Filtering on a value with invalid UTF-8, or by a case-sensitive regex with a
  long non-ASCII text, found nothing.
- A sort of a file replaced on disk could give a wrong order. Changing a
  date format while a sort was ending kept the old order.
- Coloring rules look at the whole cell, not its first 4 KB, and `* not
  contains x` colors the rows the filter would keep.
- A cancelled search showed the count of the search before it.
- Sigma: event ids written both `4624` and `04624` in a file are all tested.

Logs:

- Firewall, VPN and web logs: times, outcomes and addresses of several vendors
  were missed or read wrong in some lines (FortiGate, Palo Alto, Check Point,
  Cisco, CEF and others).
- A log with NUL bytes (after a power cut, or at the end of an IIS log) is
  recognised, and lines that start with `#` are rows unless they are a W3C header.
- A cut JSON file opens with the records before the cut.
- Files given twice, or inside a folder also given, are read once. A file
  replaced by another of the same size and date is read again.
- In a folder, one log that cannot be read no longer hides the others.

IOCs:

- Messages such as `[INFO] AzureAD\bob@example.com` gave wrong addresses.
  Hosts after `\??\UNC\`, in `outside/198.51.100.7(443)`, in mixed case or
  under rare domain endings were missed.

Also:

- Export and copy say when rows have more fields than the header, which are left
  out, and *Copy column values* when it stops at 1,000,000. A blank row of a
  one-column CSV is kept.
- All the files that could not be opened, and all the notes, are listed.
- Ctrl+T tags every row of a cell selection, and untags them when they all are
  (rows with a note keep it).
- Copy works after Esc; the detail pane follows a new delimiter.

## 0.13.0 (2026-12-22)

- **Web server and proxy logs (beta)** open directly: IIS (W3C with any choice of
  fields, HTTPERR, FTP), Apache and Nginx (access and error logs, ModSecurity),
  HAProxy and Squid. They share the columns of the firewall logs, with `Method`,
  `Status`, `Host`, `UserAgent` and `Referer` added, so an attack can be followed
  from the firewall to the web server in one timeline.
- **JSON and cloud logs (beta)** open directly. Microsoft 365 (Unified Audit
  Log, also the CSV exports of Purview and PowerShell), Entra ID sign-in and
  audit logs, and AWS CloudTrail make one timeline with common columns. Any
  other JSON or JSON Lines file (Suricata, Zeek, Elasticsearch, Splunk, EDR
  exports...) becomes a table with one column per field. `.gz` files and
  folders work too.
- **File > Open as** has *JSON or cloud log*.

## 0.12.0 (2026-12-22)

- **Firewall and VPN logs (beta)** open directly: Palo Alto, Fortinet, Cisco (ASA,
  FTD, Meraki), Check Point, Juniper, Sophos, SonicWall, Stormshield,
  WatchGuard, Forcepoint, Ivanti, F5, Citrix NetScaler, pfSense / OPNsense,
  Linux (netfilter, OpenVPN, strongSwan) and Windows Firewall, plus CEF and
  LEEF of any vendor. All give the same columns, in one timeline; every line
  is kept. Drop the logs, `.gz` included, or a folder that has some.
- **File > Open as** reads a file as a firewall log, or as plain text.
- The start page lists the supported vendors. This is a beta: if a log is read
  wrong or not at all, [open an issue](https://github.com/0xRD/forhunt-viewer/issues/new)
  with the vendor, the version and an anonymised line.
- International domain names in the IOCs tab are listed as the DNS has them
  (`xn--e1afmkfd.xn--p1ai`), the form lists and lookups use.

Fixed:

- The IOCs tab could take minutes on a cell holding a very long text made of
  URLs or brackets.

## 0.11.0 (2026-12-21)

- **Show events around this time**: right-click a cell (or a field in the
  detail pane, or press Ctrl+E) to see everything that happened 1, 5 or 30
  minutes before and after it, whatever filters are in force. *Back to
  previous view* (Ctrl+Shift+E) brings back your filters, query, search,
  sort, grouping, selection and position. A checkbox keeps only the same
  computer. Sessions save both views.
- **IOCs tab** (Detection > *List IOCs*): the addresses, domains, URLs, hashes
  and e-mail addresses of a file, with their number of events, first and last
  time. Double-click one to see its events; *Look up in IOCs* on a cell or a
  detail value goes the other way.
- **Check IOCs at AbuseIPDB and VirusTotal** in one click with your own API
  key, kept in the system's credential store. Nothing is sent without a click,
  and internal values never are.

A pass over the whole interface: same density, fewer surprises.

- **Nothing is lost by accident.** Closing a tab, reopening it with other
  options or quitting asks first when tags or notes are not in a saved
  session.
- **Notes** go to the row they were opened for, even if another tab came to
  the front meanwhile, and *Cancel* no longer leaves the row tagged.
- **Dialogs** open centered below the menus, fit the window, and close with
  Esc. *Go to row* has a button and says why a number was not found.
- **Menus** are grouped by task, most used first, with the shortcuts of your
  system (⌘ on macOS). A menu holding a checkbox or a field stays open while
  you use it. The headers of ★, `#` and the Sigma columns have a menu.
- **Filter from the detail pane**: right-click a value to filter to it or
  exclude it. *Hide empty fields* shortens long rows.
- **Filter editor**: Enter adds the condition, an empty one cannot be added,
  counts follow the view, and the value list sorts by most common, rarest or
  name. The funnel of a column is lit for a value list too.
- **Time columns** open wide enough for the whole timestamp, and their filter
  editor starts on *between*.
- **Query bar**: suggestions and errors float under the field, so the grid no
  longer jumps while you type. The arrow keys choose a suggestion.
- **Columns dialog**: search; dragging moves the row you hold; *Reset order*
  leaves hidden columns hidden.
- The wheel scrolls the grid while a filter or search field has the focus.
- Settings is split into pages. *Clear index cache* moved there from View,
  and *Freeze* from the toolbar to the header menu and View.
- An empty window offers to open files, a folder or a recent file; a view
  without rows says so and offers *Show all rows*.
- Clearer, consistent wording: *Only matches*, *Tagged*, *Bad rows*... Entries
  that cannot be used are greyed and say why. The Search and Query fields line
  up, and *Aa* is after the query field.
- New shortcuts: Ctrl+T (tag), Ctrl+Tab (next tab), Ctrl+, (settings).

Fixed:

- Coloring rules: *Count rows* could show numbers from an earlier view or
  condition.
- Time columns were cut after a change of time zone.
- In a small window, texts of the status bar overlapped, the buttons of the
  date format dialog were off screen, and the coloring rules dialog was wider
  than its title.
- `serde_json` 1.0.157: a crafted JSON text could overflow the stack
  (RUSTSEC-2026-0650).

## 0.10.2 (2026-12-18)

- **Pan the grid** (#47): hold the middle mouse button and drag to move the
  grid left / right and up / down; the content follows the pointer.
  Thanks @HermessNRJ.

## 0.10.1 (2026-12-11)

Follow-up of #44.

- The global search (Ctrl+F, *only matches*) also finds the text of the
  *Sigma level* and *Sigma rules* columns, and searches again when a
  detection finishes.
- Click the *Sigma level* header to sort by level: most severe first, the
  reverse, off. Instant on any file size (no sort job).

## 0.10.0 (2026-12-11)

Five issues from a review (#40-#44).

- **Color each value** (#40): a mode of *Highlight duplicates / unique* that
  gives each distinct value of a column its own color, the same wherever it
  appears.
- **Filter row** (#41): the "contains" field of a column stays while any part
  of the column is on screen (it disappeared as soon as the column was cut
  at an edge, and never showed on a column wider than the window).
- **Delimiter** (#42): click it in the status bar to split the columns on
  another delimiter (comma, semicolon, tab, pipe or any character) at once.
  A `.psv` file is read as pipe-separated (`.tsv` / `.tab` as tab-separated)
  even when its lines hold as many commas.
- **Detail pane** (#43): Ctrl+F matches are drawn in a color of their own,
  which stands out on the highlighted field's yellow too (themes: `find_hit`).
- **Sigma columns** (#44): after detection the grid ends with *Sigma level*
  and *Sigma rules*, filtered from the filter row and copied like the file's
  columns.

## 0.9.2 (2026-11-27)

Five issues from a review (#33-#37).

- **Detail pane** (#33): when it is closed, a ◀ button at the right edge
  reopens it.
- **Auto-size** (#34) fits the widest cell of the whole column, not of a
  sample: from the column's value index, else a parallel pass over files up
  to 2 M rows. The 800 px cap is gone (up to the 400 characters a cell shows).
- **Wide columns** (#35): a horizontal scrollbar (drag, or click the track to
  page); dragging a column edge past the right of the grid scrolls and keeps
  widening it; moving into a column wider than the window shows its start.
- **Cut cells** (#36) end with a muted …; hovering shows the whole value, and
  a click on the … opens the detail pane.
- **Query bar** (#37): in double quotes, `\"` and `\\` are escapes (other
  backslashes stay as written, so paths and regexes are unchanged; single
  quotes keep everything as written). Syntax colors for columns, operators,
  quoted text, escapes and AND / OR / NOT, and the part that cannot be read
  underlined in red as you type. A saved query with `\\` or `\"` inside
  double quotes now reads them as escapes.

## 0.9.1 (2026-11-27)

Audit of 0.9.0.

- A rule file with nested YAML aliases filled the memory, and one with a very
  deeply nested condition closed the viewer at once (forhunt 0.8.1's engine
  refuses both, with the reason, like any rule that does not compile).
- Detail pane: a row's rules are one short entry each (level, name, author; the
  full rule on hover) in a list of its own that scrolls, so the row's fields
  stay in view however many rules matched.
- Detail pane: in a narrow pane the buttons wrap and × no longer covers
  *copy row*.
- Detections panel: rules sharing a title (hayabusa-rules converts one Sigma
  rule per log) name their log, `Sysmon 1 · …` and `Security 4688 · …`.
- Settings opens below the toolbars instead of over the menu, search and
  query bars.
- README cut to one page with current screenshots; the full reference moved
  to [docs/GUIDE.md](docs/GUIDE.md). Built with forhunt 0.8.1.

## 0.9.0 (2026-11-26)

Sigma detection, built in (forhunt 0.8.0's engine; no Hayabusa needed).

- Settings > Detection rules: download Yamato Security's hayabusa-rules (4,000+
  Sigma and Hayabusa rules, Detection Rule License 1.1) on request, update them,
  add folders of your own rules, pick the minimum level and noisy rules. Nothing
  is downloaded until you click.
- *Detect* (toolbar, Detection menu, Ctrl+Shift+D) runs the rules over the whole
  file in the background, with progress; Esc cancels.
- Detected rows: a level mark in the row gutter, a fill of the level color from
  a chosen level (default medium), marked cells for the fields rules test,
  tooltips naming the rules.
- Detections panel: rules by level with counts and a search box; click a rule or
  a level to filter to its rows (an invertible, removable chip).
- Detail pane: the selected row's rules with level, author, description, ATT&CK,
  false positives and references.
- Works on forhunt and EvtxECmd CSVs (fields from `Payload`) and on CSVs whose
  columns are event fields. Same results as `forhunt sigma` on the logs.
- Public rule sets in Settings: hayabusa-rules, SigmaHQ, mdecrevoisier,
  mbabinski, LOLDrivers, each with its licence, downloaded / updated / removed on
  request. Your own folders get a logsource profile (Auto, Sigma, As written).
- Generic Sigma rules (SigmaHQ...) run on the logs their logsource names;
  correlation rules and `| count() by` mark the rows of each burst (on files
  with a time column; the panel says when there is none).
- *Reload rules* after editing rule files; *Remove* asks before deleting a
  downloaded set. Downloads are unpacked with size and entry limits, links and
  paths outside the folder refused.

## 0.8.0 (2026-11-14)

Audit: the CSV engine fuzzed with 13,000 damaged files (no fault found), the
evidence path reviewed.

- Nothing is written into the evidence of a tab parsed by forhunt. An export, a
  session, a list of tagged ids or a rule file aimed at the evidence file itself (also through a link or
  a hard link) or anywhere inside an opened evidence folder is refused. Until now
  only the file shown in the tab was protected, and for evidence that is the CSV in
  the cache: an export could overwrite the log it came from.
- forhunt 0.7.0: an event log with one time value outside the years 0 to 9999
  (the "never" FILETIME, or garbage) lost every event of that 64 KiB chunk; a `$J`
  ending in a few stray bytes lost its last block. Both are read in full now.
  Evidence parsed before is parsed again on first open (the cache key holds the
  forhunt version).
- Exporting coloring rules went past the guard altogether and could overwrite an
  open input file.
- A hive's `.LOG1`/`.LOG2` or another binary file opened alone is refused with a
  message instead of showing a garbage one-column CSV.
- Dependencies: `async-executor` 1.14.0 was yanked, now 1.14.1.

## 0.7.1 (2026-10-31)

- forhunt 0.6.1: a crafted mailbox can no longer use time and memory far beyond
  its size.

## 0.7.0 (2026-10-31)

- Outlook mailboxes: `.ost` and `.pst` files, or a folder holding them, open as a
  timeline of messages, attachments with their SHA-256, and contacts. They merge
  with the other evidence when opened together.
- The welcome screen, the status bar and `--help` list them.

## 0.6.0 (2026-10-31)

- Prefetch: `.pf` files, or a folder of them, open as a timeline with one
  row per stored run time. They merge with
  event logs and NTFS when opened together.
- Registry hives (`SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`, `Amcache.hve` and
  others), or a folder holding them: autoruns, services, tasks, ShimCache,
  Amcache, UserAssist, BAM, typed commands, USB, networks and local accounts.
  Dirty hives are brought up to date from their logs when these sit beside them.
- The welcome screen lists prefetch and registry hives.
- A damaged log keeps its warning when reopened from the cache.
- Clearing the cache no longer kills a conversion in progress.
- A CSV named like evidence (`usnjrnl.csv`, or `SYSTEM` without an extension)
  opens as a CSV.
- One unreadable value in settings.json drops that setting only. The file as it
  was is kept as `settings.json.bad`.
- Replacing a `SYSTEM` hive no longer reuses a cached host name.
- Markdown copies escape `<`, `*`, `_`, backticks and brackets.
- Times beyond the time zone database show in UTC, with their offset.
- A folder with no evidence says so.

## 0.5.3 (2026-10-31)

- The *Date formats* tab of the Settings window is gone, with Help > Date
  formats and the dialog's *Learn more*: the long page made the window too
  wide. The date dialog's *Cheat sheet and examples* stays; the full
  reference is `docs/DATE-FORMATS.md`.

## 0.5.2 (2026-10-27)

- A Markdown copy always has the column names in its header row, also
  with *Copy values* (Ctrl+Alt+C): 0.5.0 wrote an empty header row.

## 0.5.1 (2026-10-27)

- Settings… moved from the View menu to the File menu.
- Ctrl+C copies the column names with the values again (the default in
  0.5.0 was values only); Ctrl+Alt+C (Cmd+Option+C on macOS) copies the
  values only. *Copy as ▸* has "with headers" on by default. One cell is
  still copied as its bare value.
- Help > Date formats and the date dialog's *Learn more* did nothing (the
  app is built without opening a browser): the documentation now shows in
  the Settings window, in a *Date formats* tab.
- Esc with the pointer over the detail pane closes it (unless an operation
  is running: Esc cancels it first) (#30).
- File > Settings: how new groupings start, collapsed or open and the
  order of their groups (default: collapsed, largest first) (#18).
- Sessions record the coloring rule set they used; loading one makes it
  the active set, and adds it on a machine that does not have it (#20).

## 0.5.0 (2026-10-27)

Feedback on 0.4.0: fourteen issues on copy, selection, grouping, sorting,
the header and dates.

Behaviour changes
- Ctrl+C copies **values only**, without column names, for cell and row
  selections alike; *Copy with headers* is Ctrl+Alt+C (Cmd+Option+C on
  macOS) (#28).
- The default copy format is **Markdown** instead of TSV for new
  installs. A copy format saved by an earlier version (0.4.0 saved it in
  every settings file) is kept: pick Markdown in View > Settings to change
  it (#26).

Copy and selection
- Copy keeps only the rows and columns that hold a selected cell: two
  Ctrl+clicked cells in columns A and D copy A and D, not A to D (#27).
- Copy values / Copy with headers in the Edit menu and the cell menu, with
  shortcuts; *Copy as ▸* lists every format, marks the default and has a
  "with headers" toggle. Without headers JSON / JSONL rows are arrays and a
  Markdown table gets an empty header row. The status bar says what was
  copied ("12 cells, no headers as Markdown table") (#28).
- HTML copy: a table styled like the current theme and grid font, with the
  coloring rules, inline styles only, every cell escaped; plain-text
  targets get tab-separated text (#25).
- View > Settings chooses the default copy format among all of them (#26).
- Cell and row selections are exclusive: selecting cells drops the
  selected rows and the reverse; modifiers combine within one kind;
  Shift+arrows extend selected rows; selected rows copy, tag, export and
  sum like cells spanning every visible column (#24).

Grouping
- No column lines across group header rows, frozen edge included (#17).
- A new grouping, or a new nested level, starts collapsed with groups
  largest first; sessions keep their own state (#18).
- *Hide grouped columns* (group bar, default in Settings): the grouped
  columns leave the grid and come back at their place when the grouping
  goes; saved in sessions; copy and export follow the visible columns (#29).

Sorting and columns
- Click the `#` header: file order, reverse file order, off. No sort job
  on large files; saved in sessions (#23).
- Auto-size leaves room for the sort arrow even on unsorted columns, and a
  narrow header keeps its arrow visible and cuts the name instead (#22).

Display
- Header and toolbar: buttons, toggles, fields and chips get an outline of
  at least 3:1 against the toolbar in every theme (before: none outside
  the high-contrast themes), the accent on hover and press; checked by a
  test. Themes may set `control_border` (#21).
- Detail pane: a × button and Ctrl+D (View > Detail pane) (#30).

Coloring rules
- The dialog says rules are saved as you edit, and where. Named rule sets:
  save as, save, load, rename, delete, *Import as new set…*, and View >
  Rule set to switch (#20).

Dates
- Date format dialog: what each mode does, a strftime cheat sheet with
  examples you can click, explanations of the zone and year fields, a hint
  when values do not parse, a *Learn more* link (also in Help).
  `docs/DATE-FORMATS.md` explains the file value / parsed time / display
  zone, how typed dates in filters are read, what is saved, and how to fix
  values that are not dates (#19).

## 0.4.0 (2026-10-27)

Feature release from a colleague's review: sixteen issues, from a query
language and grouping to themes and an idle app that no longer uses CPU.

Filtering
- Query bar (Ctrl+L): write the whole filter as text, e.g.
  `Channel = Security AND (EventID in (4624, 4625) OR Message contains failed) AND NOT User startswith SYSTEM`.
  AND / OR / NOT with parentheses, quoted names and values, `in`,
  `between`, `is blank`, regex and `cs` / `ci`; dates follow the display
  time zone. A query fills the chips and editing chips rewrites the query;
  nothing is applied until the whole query is valid, errors point at the
  character and suggest close column names. Tab completes columns and
  operators; history and sessions keep queries (#1).
- Click a filter chip to invert it (NOT, shown as ≠ / NOT (…)), click its
  × to remove it; saved in sessions (#3).
- Global search: "only matches" is on by default and your last choice is
  remembered; Clear filters empties the search box (#7).
- Group rows by one or several columns (header menu > Group by this
  column, repeatable; first chosen = outermost): collapsible group headers
  with value and row count at every level, a `(blank)` group, a group bar to
  sort groups by value or count per level, move or remove levels, expand /
  collapse all. Group header menu: Filter to this group / Exclude this
  group. Export writes rows in group order; selection, copy and tagging skip
  header rows; grouping is saved in sessions. Counts come from the column
  index when there is one, otherwise a parallel scan (Esc cancels); more
  than 1,000,000 groups is refused with a warning (#5).

Display
- Coloring rules (View > Coloring rules…, cell menu "Color rows like
  this…"): color rows or matching cells from query-language conditions
  (`Info contains Critical`) with theme palette colors (fill, text, bold);
  first matching rule wins; saved in settings and sessions; export / import
  as JSON; row count per rule (#4).
- Highlight duplicate / unique values per column (header menu), over the
  filtered view or the whole file, several columns at once, occurrence count
  in the tooltip; counted from column indexes or a cancellable background
  scan with bounded memory (#13).
- Themes: Dark, Dark soft, Dark high contrast, Light, Light high contrast,
  Dracula, Solarized dark / light, Nord, Gruvbox dark, and System (follows
  the OS). View > Theme previews on hover. Themes are JSON files; your own
  go in `<config>/themes/`. Every theme passes WCAG AA text contrast, the
  high-contrast ones AAA (#12).
- View > Settings: theme, grid font (bundled, installed or a font file,
  monospaced only by default), grid font size 8-32 pt (Ctrl+= / Ctrl+- /
  Ctrl+0, Ctrl+wheel), UI scale, Reset to default. A font that cannot be
  read is refused and the previous font kept (#14).
- When the file already has a row-number column (RecordNumber, #, No.,
  Index, Line, Ligne…) the viewer's own # column is hidden and that column
  is used by Go to row (Ctrl+G) and the status bar. View > Row numbers:
  Auto / Always show # / Never show #, remembered per file. Gappy ids such
  as a time-sorted EventRecordId are not taken for a row counter (#9).

Dates
- Many more formats detected: ISO 8601 basic and offset variants, 3-9
  fraction digits, RFC 2822, 12h AM/PM, English and French month names,
  Apache CLF, and syslog without a year (the year comes from the file date
  and is flagged in the UI) (#10).
- Epoch columns detected and shown as times: Unix s / ms / µs / ns, Windows
  FILETIME, .NET ticks, Chrome / WebKit; Excel serial, Cocoa and Unix days
  when the header says so (#10).
- Column menu "Date format…": Auto, Not a date, a preset, or a custom
  strftime format with a live preview and the unparsable count; zone for
  times without an offset; year for year-less dates. Saved in sessions and
  remembered per file. docs/DATE-FORMATS.md lists every format (#10).

Columns
- Drag a column header to reorder: a drop line and a ghost show the target,
  Esc cancels, the grid scrolls near the edges, a plain click still sorts.
  Dropping across the frozen edge moves the edge by one (#2).
- Auto-size: double-click a header's right edge, or "Auto-size column" /
  "Auto-size all columns" in the header menu; fits the widest value among
  the visible rows and a sample of the file, up to 800 px (#8).
- Hidden columns come back at their previous position; the right half of a
  column's resize handle can be grabbed.

Selection and copy
- Spreadsheet-like selection: click, drag (auto-scroll), Shift+click /
  Shift+arrows to extend, Ctrl+click / Ctrl+drag for several ranges,
  Ctrl+A; size and count / sum of numbers in the status bar (#15).
- Row gutter at the start of each row: click / Shift / Ctrl / drag select
  whole rows, the header box selects all; Tag selected rows, Export
  selection (#16).
- Ctrl+C copies the selection as a table: TSV by default, or CSV (`,` /
  `;`), JSON, Markdown, JSONL (Settings); Copy as ▸ and Copy with headers
  in the cell menu; beyond 1 M cells use Export selection (#16).
- The detail pane highlights and scrolls to the active cell's field; click
  a field to select its cell (#6).
- Fixed: Ctrl+C did nothing once the grid had keyboard focus.

Performance
- No CPU use while idle: 0 frames/s and 0 % CPU, was about 120 frames/s
  and 20 % (the window title was re-sent every frame). While work runs the
  progress display repaints 10 times a second, once a second in the
  background (#11).

Other
- csv-gen: new `dates` layout. Index cache version 5 (existing caches are
  rebuilt once).

## 0.3.1 (2026-10-25)

- Arrow keys keep moving the selection after a click in the grid (they
  also moved the keyboard focus to the next widget, so later presses were
  lost).
- Copy row (Ctrl+Shift+C) gives indented JSON: one field per line, empty
  cells left out, JSON cells such as `Payload` nested as JSON. The
  tab-separated copy stays in the cell menu.

## 0.3.0 (2026-10-25)

Correctness release from a differential test against an independent Python
oracle (about 105,000 queries on a real lab timeline and every synthetic
layout). Several filters showed no rows, or the wrong rows; all are fixed
with tests.

Filters
- `<=` and the end of `between` include the whole day, minute or second
  written: `between 2025-10-21 and 2025-10-21` returned 0 of 56,930 rows.
- The value list and "= / ≠ this value" select exact values; ticking "admin"
  also showed "Admin" and "ADMIN".
- Times typed in date filters mean the display time zone (DST-aware); text
  filters on time columns say they match the file's UTC values.
- A range operand that is not a date-time is an error, not an empty result.
- Range filters show how many cells they cannot compare (excluded rows are
  visible); per-column day/month order.
- Integers above 2^53 (hex Keywords) compare exactly.
- Large case-insensitive `in` lists: hash lookups (2,000 values: 95 s ->
  0.02 s; 20,000 values no longer fail).
- "Bad rows only" is never dropped silently and is saved in sessions.

Other
- Small time/number columns sort by value, not as text.
- Export and Copy column refuse a view that is not the current filter.
- File > Reopen with options (header row, delimiter); a guessed header is
  shown in the status bar.
- F3 / Shift+F3 visit every hit in a sorted view; search highlights fold
  accented letters.
- Evidence conversion: unique temporary files (concurrent conversions),
  cache key includes file size and modification time, `forhunt show` uses
  the tab's own evidence; forhunt 0.3.0.
- Index cache format 4 (old caches are rebuilt).

## 0.2.1 (2026-10-24)

- Empty window lists what can be opened and how evidence files merge;
  forhunt 0.2.2.

## 0.2.0 (2026-10-24)

- Open `.evtx`, `$MFT`, `$J` and evidence folders directly (forhunt
  libraries), one timeline sorted by time, cached conversion.

## 0.1.1 (2026-10-24)

- Clearer "only matches" and "Freeze N cols" toolbar controls.

## 0.1.0 (2026-10-24)

- First release: multi-GB CSV timelines, filters, value lists, global
  search, sorting, tags, export, sessions; macOS, Windows and Linux packages.
