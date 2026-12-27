# Time Machine UI — Design Specification

## Status

Historical UI design draft. **The UI is not implemented and is not a 1.0 product
surface** — there is no `teagarden-timemachine` crate and no `teagarden
timemachine` subcommand.

> **Correction, 2026-09-01: the data layer it "depends on" already exists.** The
> dependency framing understated the shipped state, and a reader could conclude
> version history is unavailable. It is:
>
> - **persistent manifest history** ships — `ManifestStore` (immutable per-inode
>   versions) and `DagStore` (parent edges) in `teagarden-store`;
> - **`teagarden volume history`, `volume diff` and `volume revert`** are shipped
>   CLI commands (`commands/history.rs`, `commands/volume.rs:1020`), as is
>   version export;
> - what is genuinely missing is the **UI**, and the **remote-deletion
>   semantics** — those remain unimplemented.
>
> Two further corrections to the body below:
>
> - **There are no REST routes for history, revert or version deletion.**
>   `teagarden-api` exposes none of them, so any part of this spec assuming an
>   HTTP surface has nothing behind it.
> - **Single-version deletion with Telegram message tracking does not exist.**
>   `ManifestStore` offers `delete_versions(ino)` — all versions for one inode,
>   local only. There is no per-version delete and no remote block reclamation;
>   remote GC is absent in 1.0.

Two parallel implementations are specified:

- **A. Iced GUI** — `teagarden-timemachine` binary, new crate. Full graphical interface with animated plasma background, AURORA palette, and powerline chrome.
- **B. TUI** — `teagarden timemachine` subcommand, added to the existing `teagarden-cli` binary. Same three-pane layout using Ratatui.

Both share identical keybindings, data model, and UX semantics. Only the rendering layer differs.

---

## 1. Design Language

### 1.1 Catppuccin-Derived Palette

All colors reference the shared dark Catppuccin palette used across the project:

| Token | Hex | Usage |
|-------|-----|-------|
| `bg_primary` | `#11111B` | Root window background |
| `bg_surface` | `#1E1E2E` | Panel backgrounds (90% alpha in GUI) |
| `bg_surface_raised` | `#313244` | Selected row, hovered item |
| `fg_primary` | `#CDD6F4` | Body text |
| `fg_muted` | `#6C7086` | Secondary labels, key-value keys |
| `accent_blue` | `#89B4FA` | Directories, active panel border |
| `accent_lavender` | `#B4BEFE` | Selected version highlight, detail sub-tab active |
| `status_success` | `#A6E3A1` | Added blocks, successful operations |
| `status_warning` | `#F9E2AF` | Revert confirmation overlays |
| `status_error` | `#F38BA8` | Deleted/tombstoned entries, destructive overlays |
| `bg_overlay` | `#181825` | Modal overlay background |

### 1.2 Demoscene Engine

The animation engine is ported from the AgentInterposer `arf-cli` demoscene module. All animations are driven by a `tick: u64` counter that increments every 200 ms.

**Core functions:**

```
plasma_hue(pos: f32, total: f32, tick: u64) -> f32
    // sine-wave plasma: returns HSL hue in [0.0, 360.0)
    // creates slowly-shifting rainbow bands across a span of `total` pixels/cells
    base_hue = (tick as f32) * HUE_STEP_PER_TICK
    wave = sin((pos / total) * TAU + base_hue * DEG_TO_RAD) * 60.0
    (base_hue + wave + 360.0) % 360.0

breathe_hue(base_hue: f32, tick: u64) -> f32
    // slow pulsing: ±15° around base_hue at ~6-second period (30 ticks)
    phase = (tick as f32) * (TAU / 30.0)
    base_hue + sin(phase) * 15.0

segment_bg(seg: usize, tick: u64) -> Hsl
    // powerline segment: each segment index offset by 30° from previous
    hue = (SEG_BASE_HUE + (seg as f32) * 30.0 + (tick as f32) * HUE_STEP_PER_TICK) % 360.0
    Hsl { h: hue, s: 0.65, l: 0.35 }

HUE_STEP_PER_TICK = 1.0  // degrees per 200ms tick
SEG_BASE_HUE      = 280.0 // violet
```

**Named palettes:**

| Palette | Hue sequence | Usage |
|---------|-------------|-------|
| SYNTHWAVE | pink → violet → cyan | Status bar |
| CYBERPUNK | magenta → violet → cyan → green | Version node coloring |
| AURORA | green → cyan → purple → magenta | Background plasma |

### 1.3 Powerline Separators

- Hard separator: `\u{E0B0}` (solid triangle, left-pointing) — use between segment background changes
- Thin separator: `\u{E0B1}` (outline triangle) — use within same background segment
- Convention: the separator character's foreground color = the left segment's background; its own background = the right segment's background

### 1.4 Spacing and Typography

| Property | Value |
|----------|-------|
| Base unit | 4px |
| Card padding | 8px |
| Panel padding | 16px |
| Panel border radius | 8px |
| Body text | 14px |
| Monospace text | 13px |
| Label text | 12px |
| Page heading | 20px semi-bold |
| Status bar height | 56px (GUI) / 3 lines (TUI) |

---

## 2. Shared Data Model

Both implementations share this in-memory view model:

```rust
/// The entire application state for the Time Machine view.
pub struct TimeMachineState {
    /// Name of the currently open volume.
    pub volume_name: String,

    /// All files and directories in the volume at the selected version.
    pub fs_tree: Vec<FsEntry>,

    /// All manifest versions for the selected file, newest first.
    pub version_list: Vec<VersionSummary>,

    /// Detail for the selected (file, version) pair.
    pub detail: Option<VersionDetail>,

    /// Currently focused panel.
    pub focus: Panel,

    /// Index of the selected entry in the fs_tree.
    pub tree_cursor: usize,

    /// Index of the selected entry in the version_list.
    pub version_cursor: usize,

    /// Active detail sub-tab.
    pub detail_tab: DetailTab,

    /// Active modal overlay, if any.
    pub overlay: Option<Overlay>,

    /// Search query and results.
    pub search: Option<SearchState>,

    /// Animation tick counter (increments every 200ms).
    pub tick: u64,
}

pub struct FsEntry {
    /// Display path relative to volume root.
    pub path: String,

    /// Depth in directory tree (0 = root).
    pub depth: usize,

    /// Entry type.
    pub kind: FsEntryKind,

    /// Whether a directory node is expanded.
    pub expanded: bool,
}

pub enum FsEntryKind {
    Directory,
    File,
    Symlink { target: String },
    Tombstone, // deleted at the selected version
}

pub struct VersionSummary {
    /// Monotonic version number.
    pub version: u64,

    /// Unix timestamp of this version.
    pub created_at: u64,

    /// Human-readable label (e.g. "v7 · 2026-05-28 21:14").
    pub label: String,

    /// One-line change summary (e.g. "+3 blocks, −1 block").
    pub change_summary: String,

    /// Blocks added vs removed vs unchanged for the mini bar graph.
    pub blocks_added: u32,
    pub blocks_removed: u32,
    pub blocks_unchanged: u32,

    /// Whether this is a merge node (has two parents).
    pub is_merge: bool,

    /// Whether this is a tombstone (file deleted at this version).
    pub is_tombstone: bool,
}

pub struct VersionDetail {
    pub path: String,
    pub size_bytes: u64,
    pub created_at: u64,
    pub total_blocks: usize,

    /// Short local display prefix of the keyed block identifier.
    pub block_ref: String,

    /// Block list for the Blocks sub-tab.
    pub blocks: Vec<BlockDisplay>,

    /// Parent chain for the Parents sub-tab.
    pub parents: Vec<ParentNode>,
}

pub struct BlockDisplay {
    /// Short local display prefix of the keyed block identifier.
    pub block_ref: String,

    /// Byte offset in the file.
    pub offset: u64,

    /// Plaintext byte count.
    pub size: u64,

    /// Key epoch this block was written under.
    pub epoch: u32,
}

pub struct ParentNode {
    /// Version number of the parent.
    pub version: u64,

    /// Display label.
    pub label: String,

    /// Whether this parent is itself a merge node.
    pub is_merge: bool,

    /// Tree depth from the selected node.
    pub depth: usize,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Panel {
    FsTree,
    Timeline,
    Detail,
}

#[derive(Clone, Copy, PartialEq)]
pub enum DetailTab {
    Info,
    Blocks,
    Parents,
}

pub enum Overlay {
    RevertConfirm { version: u64, filename: String },
    Export { suggested_path: String, current_input: String },
    Diff { unified_diff: String, scroll: usize },
    DeleteVersionConfirm { version: u64, confirm_input: String },
    DeleteAllConfirm { version_count: usize, confirm_input: String },
    Help,
}

pub struct SearchState {
    pub query: String,
    pub matches: Vec<usize>, // indices into fs_tree
    pub cursor: usize,       // which match is active
}
```

---

## 3. Keyboard Map

Identical in both GUI and TUI implementations.

| Key | Action |
|-----|--------|
| `←` / `h` | Move focus to left panel |
| `→` / `l` | Move focus to right panel |
| `↑` / `k` | Move cursor up within focused panel |
| `↓` / `j` | Move cursor down within focused panel |
| `Tab` | Cycle detail sub-tab (Info → Blocks → Parents → Info) |
| `1` / `2` / `3` | Switch detail sub-tab directly |
| `Enter` | FS Tree: expand directory / select file. Timeline: select version and update tree/detail. |
| `→` / `l` (in FS Tree) | Expand directory |
| `←` / `h` (in FS Tree) | Collapse directory |
| `Space` | Preview file at selected version (opens read-only temp viewer) |
| `r` | Open Revert confirm overlay |
| `e` | Open Export overlay |
| `d` | Open Diff overlay (selected version vs HEAD) |
| `D` | Open Delete version confirm overlay |
| `Ctrl+D` | Open Delete all versions confirm overlay |
| `g` | Show filesystem tree at the selected version's state |
| `G` | Go to current HEAD version |
| `/` | Open search (focuses FS Tree filter) |
| `n` | Next search result |
| `N` | Previous search result |
| `p` | Switch detail panel to Parents sub-tab |
| `Esc` | Close overlay / clear search / deselect |
| `q` / `Ctrl+Q` | Quit |
| `?` | Toggle help overlay |
| `F5` / `Ctrl+R` | Refresh (re-read from store) |

---

## 4. Layout

```
┌─────────────────────────────────────────────────────────────────────┐
│  ░░ plasma background (slow hue rotation, AURORA palette) ░░░░░░░░ │
│ ┌──────────────┐  ┌─────────────────────┐  ┌───────────────────┐   │
│ │FS TREE       │  │ TIMELINE            │  │ DETAIL            │   │
│ │(current ver) │  │(all versions, DAG)  │  │(file info, blocks,│   │
│ │   25% width  │  │    40% width        │  │  causal parents)  │   │
│ │              │  │                     │  │   35% width       │   │
│ └──────────────┘  └─────────────────────┘  └───────────────────┘   │
│ ┌─────────────────────────────────────────────────────────────────┐ │
│ │ STATUS BAR: powerline segments, hue-rotating, plasma key hints  │ │
│ │ 56px (GUI) / 3 lines (TUI)                                      │ │
│ └─────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

Column widths: FS Tree 25%, Timeline 40%, Detail 35%.

---

## 5. Implementation A — Iced GUI (`teagarden-timemachine`)

### 5.1 Crate Structure

New crate `teagarden-timemachine` in the workspace. Binary target `teagarden-timemachine`.

```
crates/teagarden-timemachine/
  src/
    main.rs          -- Application entry point, Iced::run()
    app.rs           -- TimeMachineApp, Message enum, update(), view()
    state.rs         -- TimeMachineState (re-exports from shared model)
    panels/
      fs_tree.rs     -- FS tree panel widget
      timeline.rs    -- Timeline panel widget
      detail.rs      -- Detail panel with sub-tabs
      status_bar.rs  -- Powerline status bar
    overlays/
      revert.rs      -- Revert confirm modal
      export.rs      -- Export file picker modal
      diff.rs        -- Diff viewer modal
      delete.rs      -- Destructive delete modals
      help.rs        -- Help overlay
    demoscene.rs     -- Ported plasma/breathe/segment_bg functions
    palette.rs       -- Color constants
```

### 5.2 Background Canvas

A `Canvas` widget covers the entire window, drawn at the lowest z-order behind all panels. The canvas uses `plasma_hue` to draw each pixel column:

```
// Pseudo-code for canvas draw callback
fn draw_background(frame: &mut Frame, tick: u64) {
    let w = frame.width();
    let h = frame.height();
    for x in 0..w as usize {
        let hue = plasma_hue(x as f32, w, tick);  // AURORA palette
        let color = hsl_to_rgb(hue, 0.70, 0.08);  // lightness 0.08 — very dark
        frame.fill_rectangle(
            Point { x: x as f32, y: 0.0 },
            Size { width: 1.0, height: h },
            color,
        );
    }
}
```

At lightness 0.08, the background is nearly black with a barely perceptible color cast that slowly shifts hue. This creates a living, breathing darkness behind the UI panels without distracting from content.

### 5.3 Animation Subscription

All animations are driven by a single `Subscription`:

```rust
fn subscription(&self) -> Subscription<Message> {
    iced::time::every(Duration::from_millis(200)).map(|_| Message::Tick)
}

// In update():
Message::Tick => {
    self.state.tick += 1;
}
```

On every `Tick`, all animated elements re-render automatically because they derive their color from `self.state.tick`.

### 5.4 FS Tree Panel

**Widget:** `Scrollable` containing a `Column` of `Row` widgets, one per `FsEntry`.

**Entry rendering:**

```
[indent * depth] [icon] [name]
```

| Entry kind | Icon | Color |
|------------|------|-------|
| Directory (collapsed) | `▶` | `accent_blue` |
| Directory (expanded) | `▼` | `accent_blue` |
| Regular file | `·` | `fg_primary` |
| Symlink | `⇒` | `#89DCEB` (sky) |
| Tombstone (deleted) | `†` | `status_error` at 50% opacity |

**Selected item:** The selected row has a 2px left border whose color is `breathe_hue(accent_lavender_hue=240.0, tick)`. The border pulses ±15° at approximately a 6-second period (30 ticks). The row background is `bg_surface_raised`.

**Panel container:** Semi-transparent `bg_surface` at 90% alpha. Border: `accent_blue` when this panel has focus, `bg_surface_raised` otherwise. Border width 1px, radius 8px.

**Panel header:** "FS TREE" label in `accent_blue`, 12px uppercase, padded 8px. Shows the selected version label in `fg_muted` to the right (e.g. "at v7").

### 5.5 Timeline Panel

**Widget:** `Scrollable` containing a `Column`, one `Row` per `VersionSummary`, newest-at-top.

**Row layout:**

```
[timestamp]  [version label]  [change summary]  [block bar]
```

**Timestamp:** `segment_bg(version % 12, tick)` — each version row has a subtly different hue, cycling through CYBERPUNK palette. Formatted as `"2026-05-28 21:14"`. Font: mono 13px.

**Version label:** Bold `accent_lavender`. For merge nodes: `"v7 ⇔ v5,v6"` with the two parent version numbers. For tombstones: `"v7 †"` in `status_error`.

**Change summary:** `fg_muted`, 12px. E.g. `"+3 blocks · −1 block"`.

**Block bar:** A horizontal mini-bar 80px wide. Divided into three segments proportional to `blocks_added`, `blocks_removed`, `blocks_unchanged`:
- Added: `status_success` (`#A6E3A1`)
- Removed: `status_error` (`#F38BA8`)
- Unchanged: `fg_muted` at 30% opacity

**Selected row:** `accent_lavender` background (15% opacity), `accent_lavender` left border 2px.

**Panel header:** "TIMELINE" label. Shows total version count in `fg_muted`.

### 5.6 Detail Panel

**Widget:** `Column` with a sub-tab selector at the top, then a `Scrollable` for the active sub-tab content.

**Sub-tab selector:**

```
[1:Info]  [2:Blocks]  [3:Parents]
```

Active tab: `accent_blue` background, `bg_primary` text, 8px padding, 4px radius.  
Inactive tabs: `bg_surface_raised` background, `fg_muted` text.

**Sub-tab: Info**

Key-value table. Keys in `fg_muted` 12px, values in `fg_primary` 14px:

```
Path          /documents/report.pdf
Size          1.2 MiB at this version
Created       2026-05-28 21:14:33 UTC
Total blocks  4
Block ref     7e91c0a42bd3
```

The block ref is a short display prefix of the keyed block identifier. Telegram
filenames are fresh UUIDs and are not surfaced as content identifiers. A
`[copy]` button (12px label) appears to the right.

**Sub-tab: Blocks**

`Column` of rows, one per `BlockDisplay`:

```
[block_ref]    [offset]  [size]  [epoch]
7e91c0a42bd3   0 B       312 KiB  e1
18f2aa00397c   320 KiB   1.1 MiB  e1
...
```

`block_ref` is a truncated local rendering of the keyed block identifier. It is
shown in mono `fg_primary`. Offset and size use `fg_muted`; epoch uses
`accent_lavender` with an `e` prefix.

Note: only a short local prefix is displayed for support/debugging. The full
keyed block identifier is not shown, and the prefix must never be sent as a
Telegram filename or external telemetry field.

**Sub-tab: Parents**

DAG visualization rendered as a `Canvas` widget (or a `Text` widget with box-drawing chars for simpler implementation). Each parent node is drawn as a labeled box:

```
● v7 (selected)
│
├─● v6 · 2026-05-28 20:01 (parent)
│
└─● v5 · 2026-05-27 09:44 (grandparent)
```

For merge nodes, the branching is shown:

```
● v9 (merge)
├─● v8 · device-A  (parent 0)
└─● v7 · device-B  (parent 1)
   └─● v6 (grandparent)
```

Each node box uses `segment_bg(node.version % 12, tick)` as background color. Nodes are navigable: pressing `Enter` on a highlighted parent node selects that version in the Timeline panel.

### 5.7 Status Bar

Fixed 56px height bar at the bottom of the window. Five powerline segments rendered as a horizontal `Row`.

| Segment | Hue offset from `SEG_BASE_HUE` | Content |
|---------|--------------------------------|---------|
| 0 | +0° (violet) | Volume name |
| 1 | +30° | Selected version (e.g. `"v7 · 2026-05-28"`) |
| 2 | +60° | Selected file path (truncated with `…` if needed) |
| 3 | +90° | Status summary (e.g. `"3 versions · 2 blocks changed"`) |
| 4 | +120° | Keyboard hints |

All segment hues rotate together at `HUE_STEP_PER_TICK` (1°) per 200ms tick.

**Keyboard hints segment:** Each key character uses `plasma_fg(i, total_keys, tick)` — a per-character plasma hue at lightness 0.85 (bright text):

```
[r]evert  [e]xport  [d]iff  [D]elete  [?]help
```

The bracketed key letters have a unique hue; the action labels are in `fg_primary`.

Powerline separators (`\u{E0B0}`) are placed between each segment, foreground = left segment background, background = right segment background.

### 5.8 Action Overlays

Overlays are modal. When active, the background dims to `bg_overlay` (rgba `#181825` at 85% opacity) and the overlay widget is centered.

**Revert confirm:**
```
┌─────────────────────────────────────────────────────┐
│  Revert "report.pdf" to v5?                          │
│                                                       │
│  This creates v8 with v5's content. Full history      │
│  is preserved — v6 and v7 remain in the DAG.          │
│                                                       │
│  ┌──────────────┐  ┌──────────────┐                  │
│  │  [Y]es        │  │  [n]o         │                  │
│  └──────────────┘  └──────────────┘                  │
└─────────────────────────────────────────────────────┘
```
Border: `status_warning`. "Yes" button: `status_warning` background.

**Export:**
```
┌─────────────────────────────────────────────────────┐
│  Export "report.pdf" at v7                           │
│                                                       │
│  Destination path:                                    │
│  [~/Downloads/report_v7.pdf                        ]  │
│                                                       │
│  ┌──────────────┐                                    │
│  │  [e]xport     │                                    │
│  └──────────────┘                                    │
└─────────────────────────────────────────────────────┘
```
Border: `accent_blue`. Text input is editable.

**Diff view:**
```
┌─────────────────────────────────────────────────────┐
│  Diff: v6 → v7 (HEAD)                               │
│  ─────────────────────────────────────────────────  │
│  [unified diff content, scrollable]                  │
│  - removed line                                      │
│  + added line                                        │
│    context line                                      │
│                                                       │
│  [Esc] close                                         │
└─────────────────────────────────────────────────────┘
```
Removed lines: `status_error` background at 20% opacity. Added lines: `status_success` background at 20% opacity.

**Destructive delete — single version:**
```
┌─────────────────────────────────────────────────────┐
│  ⚠  Delete version v7 permanently?                  │
│                                                       │
│  This will remove:                                    │
│  · ManifestNode v7 for report.pdf                    │
│  · 2 blocks unique to this version                   │
│  · Telegram message IDs: 1042831, 1042834            │
│                                                       │
│  Type 'delete' to confirm:                           │
│  [                                                 ]  │
│                                                       │
│  ┌──────────────────────────────────────────┐        │
│  │  [D]elete permanently (IRREVERSIBLE)      │        │
│  └──────────────────────────────────────────┘        │
└─────────────────────────────────────────────────────┘
```
Border: `status_error`. Confirm button only enables when input equals `"delete"`.

**Destructive delete — all versions:**
```
┌─────────────────────────────────────────────────────┐
│  ⚠  Delete ALL 7 versions of "report.pdf"?          │
│                                                       │
│  ALL versions will be permanently removed from        │
│  Telegram and the local store. THIS CANNOT BE UNDONE. │
│                                                       │
│  Type 'DELETE ALL' to confirm:                       │
│  [                                                 ]  │
│                                                       │
│  ┌──────────────────────────────────────────┐        │
│  │  [D]elete ALL permanently (IRREVERSIBLE)  │        │
│  └──────────────────────────────────────────┘        │
└─────────────────────────────────────────────────────┘
```
Border: `status_error` pulsing (breathe at 1Hz). Confirm button requires `"DELETE ALL"` (case-sensitive).

**Help overlay:**
Full-window overlay listing all keybindings in a two-column table. Border: `accent_lavender`. Close with `Esc` or `?`.

### 5.9 Mouse Support

| Action | Effect |
|--------|--------|
| Single click | Select item / focus panel |
| Double click | Expand directory / select version |
| Right click | Context menu: Revert, Export, Diff, Delete version, Delete all versions |
| Scroll wheel | Navigate versions in Timeline / scroll in Detail |
| Drag panel divider | Resize panels (min 15% per panel) |

### 5.10 Full Animation Reference

| Element | Function | Parameters | Period |
|---------|----------|------------|--------|
| Background plasma | `plasma_hue(x, width, tick)` | AURORA palette, lightness 0.08 | Continuous |
| Selected item border | `breathe_hue(240.0, tick)` | ±15° around accent_lavender | ~6s (30 ticks) |
| Status bar segments | `segment_bg(i, tick)` | i = segment index 0–4 | Continuous |
| Key hint characters | `plasma_hue(i, total, tick)` | lightness 0.85 | Continuous |
| Version node colors | `segment_bg(version % 12, tick)` | CYBERPUNK palette | Continuous |
| Load spinners | `plasma_spinner_colored(tick)` | braille frames `⣾⣽⣻⢿⡿⣟⣯⣷` with plasma hue | 200ms/frame |
| Panel focus border | `breathe_hue(accent_blue_hue=217, tick)` | ±10° | ~6s |

---

## 6. Implementation B — TUI (`teagarden timemachine`)

### 6.1 Integration Point

The `timemachine` subcommand is added to `teagarden-cli`. It runs in the terminal using Ratatui with crossterm backend.

```
teagarden timemachine <volume> [--path <file>] [--version <N>]
```

Optional flags pre-select a file or version on launch.

### 6.2 Layout (Ratatui)

```rust
// Top-level horizontal split
let main_layout = Layout::default()
    .direction(Direction::Horizontal)
    .constraints([
        Constraint::Percentage(25), // FS Tree
        Constraint::Percentage(40), // Timeline
        Constraint::Percentage(35), // Detail
    ])
    .split(main_area);

// Status bar carved from bottom
let outer_layout = Layout::default()
    .direction(Direction::Vertical)
    .constraints([
        Constraint::Min(0),     // main panels
        Constraint::Length(3),  // status bar
    ])
    .split(frame.size());
```

### 6.3 Background Fill

No canvas widget in TUI. Instead, the outermost block border uses `segment_bg(0, tick)` as a slowly-cycling border color. The character cells that fall between the outer border and panel borders are filled with `░` (U+2591) using a plasma-colored foreground at lightness 0.10, creating a subtle textured background.

```rust
// For each cell in the background area:
let hue = plasma_hue(x as f32, width as f32, tick);
let color = hsl_to_rgb(hue, 0.60, 0.10);
buf.get_mut(x, y)
    .set_char('░')
    .set_fg(Color::Rgb(color.r, color.g, color.b))
    .set_bg(Color::Rgb(17, 17, 27)); // bg_primary
```

### 6.4 FS Tree Pane

Widget: `Block` with title "FS TREE", then a `Paragraph` built from `Text { lines: Vec<Line> }`.

Tree structure uses box-drawing characters:

```
▼ documents/
│ ├─ ▶ archive/
│ ├─ · report.pdf        ← selected
│ └─ · notes.txt
▶ media/
```

**Entry styles:**

```rust
// Directory
Span::styled("▼ documents/", Style::default().fg(Color::Rgb(137, 180, 250))); // accent_blue

// Regular file
Span::styled("· report.pdf", Style::default().fg(Color::Rgb(205, 214, 244))); // fg_primary

// Symlink
Span::styled("⇒ link → target", Style::default().fg(Color::Rgb(137, 220, 235))); // sky

// Tombstone
Span::styled("† deleted.txt", Style::default()
    .fg(Color::Rgb(243, 139, 168)) // status_error
    .add_modifier(Modifier::DIM));

// Selected row (applied to entire line)
Line::styled(content, Style::default()
    .bg(Color::Rgb(49, 50, 68))    // bg_surface_raised
    .add_modifier(Modifier::BOLD));
```

**Selected item pulsing left border:** Achieved by prepending a styled `│` character whose foreground color is computed as `breathe_hue(240.0, tick)` → RGB. Re-rendered every tick.

**Panel focus border:** When this panel has focus, the `Block::borders` style is:
```rust
block.border_style(Style::default().fg(Color::Rgb(137, 180, 250))); // accent_blue
```
When not focused:
```rust
block.border_style(Style::default().fg(Color::Rgb(49, 50, 68))); // bg_surface_raised
```

### 6.5 Timeline Pane

Widget: `Block` with title "TIMELINE", then a `Paragraph` (or `List`) with one `Line` per version.

**Line construction per version:**

```rust
let ts_hue = segment_bg(version.version as usize % 12, tick);
let ts_color = hsl_to_rgb(ts_hue.h, ts_hue.s, ts_hue.l);

let mut spans = vec![
    // Timestamp
    Span::styled(
        format!("  {}  ", format_ts(version.created_at)),
        Style::default().fg(Color::Rgb(ts_color.r, ts_color.g, ts_color.b)),
    ),
    // Version label
    Span::styled(
        version.label.clone(),
        Style::default()
            .fg(Color::Rgb(180, 190, 254)) // accent_lavender
            .add_modifier(Modifier::BOLD),
    ),
    // Spacer
    Span::raw("  "),
    // Change summary
    Span::styled(
        version.change_summary.clone(),
        Style::default().fg(Color::Rgb(108, 112, 134)), // fg_muted
    ),
    // Block bar
    Span::raw("  "),
];

// Block bar: ▓▓▓░░░
let total = version.blocks_added + version.blocks_removed + version.blocks_unchanged;
if total > 0 {
    let bar_width = 12u32;
    let added_w  = (version.blocks_added   * bar_width / total).max(if version.blocks_added   > 0 { 1 } else { 0 });
    let removed_w= (version.blocks_removed * bar_width / total).max(if version.blocks_removed > 0 { 1 } else { 0 });
    let unchanged_w = bar_width.saturating_sub(added_w + removed_w);
    spans.push(Span::styled("▓".repeat(added_w as usize),   Style::default().fg(Color::Rgb(166, 227, 161)))); // success
    spans.push(Span::styled("▓".repeat(removed_w as usize), Style::default().fg(Color::Rgb(243, 139, 168)))); // error
    spans.push(Span::styled("░".repeat(unchanged_w as usize), Style::default().fg(Color::Rgb(49, 50, 68))));
}

// Special markers
if version.is_merge {
    spans.push(Span::styled(" ⇔ merge", Style::default().fg(Color::Rgb(137, 180, 250))));
}
if version.is_tombstone {
    spans.push(Span::styled(" †", Style::default().fg(Color::Rgb(243, 139, 168))));
}

let line = if is_selected {
    Line::from(spans).style(Style::default().bg(Color::Rgb(49, 50, 68))) // bg_surface_raised
} else {
    Line::from(spans)
};
```

### 6.6 Detail Pane

Widget: `Block` with title "DETAIL", then a `Paragraph` built dynamically from the active sub-tab.

**Sub-tab indicator:**

```rust
// At the top of the detail area, rendered as a Line:
Line::from(vec![
    Span::styled(
        if tab == DetailTab::Info { " 1:Info " } else { " 1:Info " },
        if tab == DetailTab::Info {
            Style::default().fg(Color::Rgb(17, 17, 27)).bg(Color::Rgb(137, 180, 250)) // active
        } else {
            Style::default().fg(Color::Rgb(108, 112, 134)).bg(Color::Rgb(49, 50, 68)) // inactive
        }
    ),
    // ... repeat for Blocks, Parents
])
```

**Sub-tab: Info** — key-value `Line`s:

```
path          /documents/report.pdf
size          1.2 MiB
created       2026-05-28 21:14:33
blocks        4
block_ref     7e91c0a42bd3
```

Keys: `Style::default().fg(Color::Rgb(108, 112, 134))` (fg_muted), right-padded to 14 chars.  
Values: `Style::default().fg(Color::Rgb(205, 214, 244))` (fg_primary).

**Sub-tab: Blocks** — one line per block:

```
7e91c0a42bd3     0 B       312 KiB   e1
18f2aa00397c     320 KiB   1.1 MiB   e1
```

Display phrase: `fg_primary` mono. Offset/size: `fg_muted`. Epoch: `accent_lavender`.

**Sub-tab: Parents** — ASCII DAG:

```
● v9 (selected)          ← accent_lavender
│
├─● v8 · 2026-05-28      ← segment_bg(8 % 12, tick) color
│   device-A
│
└─● v7 · 2026-05-27      ← segment_bg(7 % 12, tick) color
    device-B
    └─● v6 · 2026-05-26  ← segment_bg(6 % 12, tick) color
```

Box-drawing: `│ ├─ └─` in `fg_muted`. Node bullets `●` in the version-derived hue color.

### 6.7 Status Bar

Three `Line` rows rendered in a `Block` with no border (or a top border only). Height: 3 lines.

```rust
// Line 1: powerline segments
let seg0_hue = segment_bg(0, tick);
let seg1_hue = segment_bg(1, tick);
// ... etc.

let line1 = Line::from(vec![
    Span::styled(
        format!("  {}  ", state.volume_name),
        Style::default()
            .fg(Color::Rgb(205, 214, 244))
            .bg(hsl_to_rgb_color(seg0_hue)),
    ),
    // Powerline separator: fg = seg0 bg, bg = seg1 bg
    Span::styled(
        "\u{E0B0}",
        Style::default()
            .fg(hsl_to_rgb_color(seg0_hue))
            .bg(hsl_to_rgb_color(seg1_hue)),
    ),
    Span::styled(
        format!("  {}  ", selected_version_label),
        Style::default()
            .fg(Color::Rgb(205, 214, 244))
            .bg(hsl_to_rgb_color(seg1_hue)),
    ),
    // ... continue for all 5 segments
]);

// Line 2: file path + status
// Line 3: plasma-colored key hints
```

**Key hint line:** Each key character in `"[r]evert [e]xport [d]iff [D]elete [?]help"` computes its foreground from `plasma_hue(char_index, total_chars, tick)` at lightness 0.85.

### 6.8 Tick Management

```rust
// In the main event loop:
loop {
    terminal.draw(|f| ui(f, &state))?;

    // Poll with 200ms timeout — the poll timeout drives animation ticks.
    if crossterm::event::poll(Duration::from_millis(200))? {
        match crossterm::event::read()? {
            Event::Key(key) => handle_key(&mut state, key),
            Event::Mouse(mouse) => handle_mouse(&mut state, mouse),
            Event::Resize(w, h) => { /* layout recalculated on next draw */ }
            _ => {}
        }
    }

    // Always increment tick, whether or not an event arrived.
    state.tick += 1;

    if state.should_quit {
        break;
    }
}
```

This ensures animations advance at exactly 5fps regardless of user input frequency.

### 6.9 Overlay Rendering (TUI)

Overlays are rendered using `ratatui::widgets::Clear` to erase the area, then a `Block` + `Paragraph` centered in the terminal. Use `Layout` with centered constraints:

```rust
let overlay_area = centered_rect(60, 14, frame.size()); // 60% width, 14 lines tall
frame.render_widget(Clear, overlay_area);
frame.render_widget(
    Paragraph::new(overlay_content)
        .block(Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(overlay_border_color))
            .title(overlay_title)),
    overlay_area,
);
```

Destructive delete overlays: `overlay_border_color = Color::Rgb(243, 139, 168)` (status_error).  
Revert overlays: `overlay_border_color = Color::Rgb(249, 226, 175)` (status_warning).  
Info/export overlays: `overlay_border_color = Color::Rgb(137, 180, 250)` (accent_blue).

---

## 7. Shared Backend Interface

Both implementations call the same async backend functions. These functions interact with `teagarden-store` and the Telegram client.

```rust
/// Load all files in the volume at the given version cursor.
/// If version_cursor is None, uses HEAD for each file.
pub async fn load_fs_tree(
    volume: &VolumeHandle,
    at_version: Option<u64>,
) -> Result<Vec<FsEntry>>;

/// Load all versions of the given file (by inode).
pub async fn load_version_list(
    volume: &VolumeHandle,
    ino: u64,
) -> Result<Vec<VersionSummary>>;

/// Load detail for a specific (inode, version) pair.
pub async fn load_version_detail(
    volume: &VolumeHandle,
    ino: u64,
    version: u64,
) -> Result<VersionDetail>;

/// Create a revert node (new ManifestNode with two parents).
pub async fn revert_to_version(
    volume: &VolumeHandle,
    ino: u64,
    target_version: u64,
) -> Result<u64>; // returns new version number

/// Export a file at a specific version to a local path.
pub async fn export_version(
    volume: &VolumeHandle,
    ino: u64,
    version: u64,
    dest_path: &Path,
) -> Result<u64>; // returns bytes written

/// Compute a unified diff between two versions of a file.
pub async fn diff_versions(
    volume: &VolumeHandle,
    ino: u64,
    from_version: u64,
    to_version: u64,
) -> Result<String>; // unified diff text

/// Destructive delete: remove a specific version.
pub async fn delete_version(
    volume: &VolumeHandle,
    ino: u64,
    version: u64,
) -> Result<DeleteReport>;

/// Destructive delete: remove all versions of a file.
pub async fn delete_all_versions(
    volume: &VolumeHandle,
    ino: u64,
) -> Result<DeleteReport>;

pub struct DeleteReport {
    pub manifests_removed: usize,
    pub blocks_removed: usize,
    pub telegram_messages_deleted: Vec<i64>,
    pub bytes_freed: u64,
}
```

---

## 8. Crate Impact Summary

| Crate | Change |
|-------|--------|
| `teagarden-timemachine` | **New crate.** Iced GUI binary. Depends on `teagarden-store`, `teagarden-core`. |
| `teagarden-cli` | Add `timemachine` subcommand with Ratatui TUI. |
| `teagarden-store` | Add `load_version_list()`, `load_version_detail()`, `delete_version()`, `delete_all_versions()` to store API. These wrap the history/deletion operations from CABS §6 and §13 Q5. |
| `teagarden-core` | No direct change. DAG types (`ManifestNode`, `BlockRef`) already specified in CABS. |
| `teagarden-api` | Expose `GET /volume/{id}/history/{path}`, `POST /volume/{id}/revert`, `POST /volume/{id}/delete-version` via REST for future web UI use. |

---

## 9. Dependencies

**GUI (`teagarden-timemachine`):**
- `iced` (latest stable) with `canvas`, `subscription` features
- `palette` crate for HSL→RGB conversion
- `chrono` for timestamp formatting

**TUI (`teagarden-cli` timemachine subcommand):**
- `ratatui` (already a dependency)
- `crossterm` (already a dependency)
- `palette` crate for HSL→RGB (or inline the conversion — it is ~10 lines)

Both share the `demoscene` module, which should live in a new `teagarden-demoscene` crate (or `teagarden-ui-common`) to avoid duplication.

---

## Attestation

**Attestation type: `record-is-true`.**

This signature attests only that the bytes above accurately describe what they
claim to describe, as observed on the commit that carries the signature. It is an
**observation, not an approval**.

It specifically does **not** mean:

- that any design described here is approved for development;
- that any unimplemented part of it should be built;
- that the described behaviour is correct, safe, or complete.

Under the ARF TDD rule, development requires a separate
`approved-for-development` attestation, which may only be requested after an
adversarial third-party review has returned **GO**. No document in this set
carries one.

Verify with:

```bash
bash scripts/check-design-attestations.sh
```
