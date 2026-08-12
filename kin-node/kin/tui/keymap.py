"""Central Keybinding Registry & Validator for KIN V1.1 TUI.

Spec authority: KIN-V1.1-TUI-SYSTEM.md §5.1, §5.2, §5.3, §14.4
"""

from dataclasses import dataclass
from typing import Dict, List, Literal, Optional

from textual.binding import Binding


class KeymapCollisionError(ValueError):
    """Raised when two keybindings collide without text-focus/context separation."""

    pass


@dataclass(frozen=True)
class KeyBindingSpec:
    """Dataclass defining a single registered keybinding and its metadata."""

    key: str
    action: str
    label: str
    priority: bool
    suppressed_when_text_focused: bool
    section: Literal["global", "collection", "arena"] = "global"
    scope: Literal["app", "arena"] = "app"
    consequential: bool = False
    justification: str = ""
    explicit_action: Optional[str] = None

    @property
    def target_action(self) -> str:
        """Exact Textual action string for Binding dispatch (§14.4).

        Textual's Binding resolution automatically prepends 'action_' when
        looking up the handler method, so we must return the bare action name
        (e.g. 'lane_focus' not 'action_lane_focus').
        """
        if self.explicit_action:
            # Strip action_ prefix if present for explicit overrides too
            ea = self.explicit_action
            return ea[len("action_"):] if ea.startswith("action_") else ea
        return self.action


# Central authoritative list of all registered keybindings (§5.1 - §5.3, including T1 geometry controls)
DEFAULT_KEYMAP: List[KeyBindingSpec] = [
    # Global Bindings (§5.1)
    KeyBindingSpec(
        key="ctrl+c",
        action="quit",
        label="Quit Application",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global system interrupt signal.",
        explicit_action="quit",
    ),
    KeyBindingSpec(
        key="ctrl+k",
        action="command_palette",
        label="Command Palette",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global system shortcut; Ctrl modifier safely bypasses text fields.",
    ),
    KeyBindingSpec(
        key="ctrl+p",
        action="quick_switcher",
        label="Quick Switcher",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global navigation shortcut; Ctrl modifier safely bypasses text fields.",
    ),
    KeyBindingSpec(
        key="f2",
        action="open_settings",
        label="Open Settings",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Function key exposes accessibility settings from every workspace.",
    ),
    KeyBindingSpec(
        key="d",
        action="open_dispatch",
        label="Open Dispatch",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable letter 'd'; must yield to text input fields when focused.",
    ),
    KeyBindingSpec(
        key="a",
        action="open_agents",
        label="Open Agents",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable letter 'a'; must yield to text input fields when focused.",
    ),
    KeyBindingSpec(
        key="n",
        action="open_network",
        label="Open Network",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable letter 'n'; must yield to text input fields when focused.",
    ),
    KeyBindingSpec(
        key="i",
        action="open_inbox",
        label="Open Inbox",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable letter 'i'; must yield to text input fields when focused.",
    ),
    KeyBindingSpec(
        key="p",
        action="open_approvals",
        label="Open Approvals",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable letter 'p'; must yield to text input fields when focused.",
    ),
    KeyBindingSpec(
        key="question_mark",  # ? in Textual
        action="toggle_help",
        label="Contextual Help Overlay",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Printable symbol '?'; must yield to text input fields when focused.",
    ),
    KeyBindingSpec(
        key="slash",  # / in Textual
        action="focus_filter",
        label="Filter Collection",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable symbol '/'; must yield to text input fields when focused.",
    ),
    KeyBindingSpec(
        key="escape",
        action="handle_escape",
        label="Clear / Close / Unfocus",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global escape key; priority required to trigger Esc priority chain.",
    ),
    KeyBindingSpec(
        key="tab",
        action="focus_next",
        label="Next Widget",
        priority=False,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Standard focus navigation key.",
    ),
    KeyBindingSpec(
        key="shift+tab",
        action="focus_prev",
        label="Previous Widget",
        priority=False,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Standard focus navigation key.",
    ),
    KeyBindingSpec(
        key="ctrl+tab",
        action="next_tab",
        label="Next Tab",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global tab cycle shortcut.",
    ),
    KeyBindingSpec(
        key="ctrl+shift+tab",
        action="prev_tab",
        label="Previous Tab",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global tab cycle shortcut.",
    ),
    KeyBindingSpec(
        key="ctrl+w",
        action="close_tab",
        label="Close Tab",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global workspace tab close shortcut.",
    ),
    KeyBindingSpec(
        key="ctrl+shift+t",
        action="reopen_tab",
        label="Reopen Closed Tab",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global tab reopen shortcut.",
    ),
    KeyBindingSpec(
        key="ctrl+s",
        action="save_draft",
        label="Save Local Draft",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Global draft save shortcut.",
    ),
    KeyBindingSpec(
        key="ctrl+e",
        action="export_view",
        label="Export Current View",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Keyboard-only semantic export, including minimal terminals.",
    ),
    KeyBindingSpec(
        key="q",
        action="smart_quit",
        label="Smart Quit / Return Home",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable letter 'q'; must yield to text input fields when focused.",
    ),
    # T1 Shell Geometry Controls (§3.3, §5.1)
    KeyBindingSpec(
        key="alt+left_square_bracket",
        action="decrease_sidebar_width",
        label="Decrease Sidebar Width",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Alt+[ modifier shortcut for sidebar resize.",
        explicit_action="decrease_sidebar_width",
    ),
    KeyBindingSpec(
        key="alt+right_square_bracket",
        action="increase_sidebar_width",
        label="Increase Sidebar Width",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Alt+] modifier shortcut for sidebar resize.",
        explicit_action="increase_sidebar_width",
    ),
    KeyBindingSpec(
        key="alt+shift+left_square_bracket",
        action="decrease_inspector_width",
        label="Decrease Inspector Width",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Alt+{ modifier shortcut for inspector resize.",
        explicit_action="decrease_inspector_width",
    ),
    KeyBindingSpec(
        key="alt+shift+right_square_bracket",
        action="increase_inspector_width",
        label="Increase Inspector Width",
        priority=True,
        suppressed_when_text_focused=False,
        section="global",
        scope="app",
        justification="Alt+} modifier shortcut for inspector resize.",
        explicit_action="increase_inspector_width",
    ),
    KeyBindingSpec(
        key="left_square_bracket",
        action="toggle_sidebar",
        label="Toggle Sidebar",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable symbol '['; must yield to text input fields when focused.",
        explicit_action="toggle_sidebar",
    ),
    KeyBindingSpec(
        key="right_square_bracket",
        action="toggle_inspector",
        label="Toggle Inspector",
        priority=False,
        suppressed_when_text_focused=True,
        section="global",
        scope="app",
        justification="Printable symbol ']'; must yield to text input fields when focused.",
        explicit_action="toggle_inspector",
    ),
    # Alt+1..9 Jump to Tab N
    *[
        KeyBindingSpec(
            key=f"alt+{idx}",
            action=f"jump_tab_{idx}",
            label=f"Jump to Tab {idx}",
            priority=True,
            suppressed_when_text_focused=False,
            section="global",
            scope="app",
            justification=f"Alt+{idx} tab jump shortcut.",
        )
        for idx in range(1, 10)
    ],
    # Collection & Timeline Bindings (§5.2)
    KeyBindingSpec(
        key="j",
        action="cursor_down",
        label="Move Selection Down",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Vim-style navigation key; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="k",
        action="cursor_up",
        label="Move Selection Up",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Vim-style navigation key; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="g",
        action="cursor_top",
        label="Move Selection to Top",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Vim-style navigation key; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="G",
        action="cursor_bottom",
        label="Move Selection to Bottom",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Vim-style navigation key; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="enter",
        action="activate_selection",
        label="Activate / Open Selection",
        priority=False,
        suppressed_when_text_focused=False,
        section="collection",
        scope="app",
        justification="Standard activation key.",
    ),
    KeyBindingSpec(
        key="space",
        action="preview_selection",
        label="Preview Selection in Inspector",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Printable space character; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="o",
        action="open_in_new_tab",
        label="Open in New Tab",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Printable letter 'o'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="r",
        action="replay_item",
        label="Replay Session",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Printable letter 'r'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="f",
        action="fork_item",
        label="Fork Session",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Printable letter 'f'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="full_stop",  # . in Textual
        action="open_actions",
        label="Item Actions Menu",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        justification="Printable dot '.'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="x",
        action="consequential_action",
        label="Cancel / Archive Action",
        priority=False,
        suppressed_when_text_focused=True,
        section="collection",
        scope="app",
        consequential=True,
        justification="Printable letter 'x'; yields to text input fields. Requires confirmation gate.",
    ),
    # Session Arena Bindings (§5.3)
    KeyBindingSpec(
        key="z",
        action="lane_focus",
        label="Focus / Cockpit Mode",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'z'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="t",
        action="lane_transcript",
        label="Transcript Lane",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 't'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="e",
        action="lane_activity",
        label="Activity Lane",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'e'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="o",
        action="lane_outputs",
        label="Outputs Lane",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'o'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="c",
        action="lane_decisions",
        label="Decisions Lane",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'c'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="u",
        action="lane_needs_you",
        label="Needs-you Lane",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'u'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="i",
        action="toggle_inspector_arena",
        label="Toggle Arena Inspector",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'i'; yields to text input fields.",
        explicit_action="action_toggle_inspector_arena",
    ),
    KeyBindingSpec(
        key="l",
        action="lane_notes",
        label="Private Notes Lane",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'l' opens the owner-only notes lane and yields to text input fields.",
    ),
    KeyBindingSpec(
        key="p",
        action="promote_private_note",
        label="Promote Selected Private Note",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        consequential=True,
        justification="Private-note promotion crosses the peer boundary and requires confirmation.",
    ),
    KeyBindingSpec(
        key="r",
        action="replay_item",
        label="Replay Scrubber",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'r'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="w",
        action="record_checkpoint",
        label="Record Checkpoint",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'w' records a reviewed checkpoint and yields to text input fields.",
    ),
    KeyBindingSpec(
        key="y",
        action="record_decision",
        label="Record Owner Decision",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'y' records an owner decision and yields to text input fields.",
    ),
    KeyBindingSpec(
        key="h",
        action="create_playbook",
        label="Create Playbook from Outcome",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'h' creates a local reviewable template from a completed outcome.",
    ),
    KeyBindingSpec(
        key="m",
        action="compose_message",
        label="Compose Message",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'm'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="n",
        action="run_agent_turn",
        label="Run Next Agent Turn",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'n' runs one bounded local adapter turn and yields to text input fields.",
    ),
    KeyBindingSpec(
        key="s",
        action="session_state_menu",
        label="Session State Menu",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 's'; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="a",
        action="approve_item",
        label="Approve Item (Needs-you)",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'a' in Needs-you lane; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="d",
        action="deny_item",
        label="Deny Item (Needs-you)",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'd' in Needs-you lane; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="b",
        action="bounded_approval",
        label="Bounded Approval (Needs-you)",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'b' in Needs-you lane; yields to text input fields.",
    ),
    KeyBindingSpec(
        key="v",
        action="import_artifact",
        label="Import Artifact (Outputs)",
        priority=False,
        suppressed_when_text_focused=True,
        section="arena",
        scope="arena",
        justification="Printable letter 'v' in Outputs lane; yields to text input fields.",
    ),
]


def validate_keymap_registry(bindings: Optional[List[KeyBindingSpec]] = None) -> None:
    """Validate binding registry for collisions at startup/test time (§14.4).

    Enforces a scoped namespace check across bindings attached to the app/arena.
    Raises KeymapCollisionError if two bindings share the exact same key in the same scope.
    """
    target_bindings = bindings if bindings is not None else DEFAULT_KEYMAP
    seen: Dict[Tuple[str, str], KeyBindingSpec] = {}

    for b in target_bindings:
        key_tuple = (b.key, b.scope)
        if key_tuple in seen:
            prev = seen[key_tuple]
            raise KeymapCollisionError(
                f"Keybinding collision detected on key '{b.key}' (scope '{b.scope}'): "
                f"action '{b.action}' collides with action '{prev.action}'."
            )
        seen[key_tuple] = b


def build_textual_bindings(bindings: Optional[List[KeyBindingSpec]] = None, scope: str = "app") -> List[Binding]:
    """Programmatically convert DEFAULT_KEYMAP specs into Textual Binding objects (§14.4).

    Guarantees KinApp.BINDINGS is 100% driven directly by keymap.py definitions for specified scope.
    """
    target = bindings if bindings is not None else DEFAULT_KEYMAP
    return [
        Binding(
            key=b.key,
            action=b.target_action,
            description=b.label,
            show=False,
            priority=b.priority,
        )
        for b in target
        if b.scope == scope
    ]


def build_arena_bindings(bindings: Optional[List[KeyBindingSpec]] = None) -> List[Binding]:
    """Build Textual Binding objects for SessionArenaWidget (scope='arena')."""
    return build_textual_bindings(bindings=bindings, scope="arena")


# Run validation on import to fail fast on startup
validate_keymap_registry(DEFAULT_KEYMAP)
