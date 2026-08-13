"""Useful, secret-safe product settings and accessibility controls."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

from textual.app import ComposeResult
from textual.containers import Container, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Label, Select, Static

from kin.tui.widgets.lifecycle import LifecycleWidgetMixin


THEME_OPTIONS = [
    ("KIN Graphite (Default)", "kin-graphite"), ("KIN Night", "kin-night"),
    ("Nord", "nord"), ("Dracula", "dracula"),
    ("Catppuccin Mocha", "catppuccin-mocha"),
    ("High Contrast (WCAG AAA)", "high-contrast"),
]

COLOR_DEPTH_OPTIONS = [
    ("Auto (System Default)", "auto"), ("Truecolor (24-bit)", "truecolor"),
    ("256 Colors (8-bit)", "256"), ("16 Colors (4-bit)", "16"),
    ("Monochrome (1-bit)", "monochrome"),
]


def collect_product_settings_state(
    profile_name: str, profile_dir: Path, *, runtime: Any | None = None
) -> dict[str, Any]:
    """Collect a bounded product-state projection with no secrets or raw paths."""
    from kin.identity.storage import credential_backend_status
    from kin.network.config import resolve_network_config
    from kin.onboarding.providers import provider_connected, provider_presets
    from kin.runtime.manager import RuntimeManager
    from kin.version import KIN_VERSION

    state: dict[str, Any] = {
        "version": KIN_VERSION, "profile": profile_name,
        "identity_status": "Not configured", "providers": [],
        "agent_count": 0, "ready_agent_count": 0,
        "network_status": "Offline", "relay_source": "Not configured",
        "pending_outbound_count": 0, "direct_connection": "Optional / not present",
        "runtime_status": "Stopped", "credential_backend": "Secure credential backend unavailable",
        "credential_backend_secure": False, "contact_count": 0, "pending_approval_count": 0,
    }
    db_path = profile_dir / "kin.db"
    if db_path.exists():
        from kin.tui.local_state import ensure_profile_db

        conn = ensure_profile_db(db_path)
        try:
            state["identity_status"] = "Configured" if conn.execute(
                "SELECT 1 FROM identity LIMIT 1"
            ).fetchone() else "Not configured"
            row = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled = 1 AND availability = 'ready' THEN 1 ELSE 0 END), 0) FROM agents"
            ).fetchone()
            state["agent_count"], state["ready_agent_count"] = int(row[0]), int(row[1])
            state["contact_count"] = int(conn.execute(
                "SELECT COUNT(*) FROM contacts WHERE fingerprint_verified_at IS NOT NULL"
            ).fetchone()[0])
            state["pending_approval_count"] = int(conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE decision IS NULL"
            ).fetchone()[0])
        finally:
            conn.close()
    connected: list[str] = []
    for preset in provider_presets():
        try:
            if provider_connected(profile_name, preset.identifier):
                connected.append(preset.display_name)
        except Exception:
            continue
    state["providers"] = connected
    secure, backend_name = credential_backend_status()
    state["credential_backend_secure"], state["credential_backend"] = secure, backend_name

    runtime_state = runtime or RuntimeManager(profile_name, profile_dir).status()
    state["runtime_status"] = "Running" if runtime_state.running else "Stopped"
    state["network_status"] = (
        "Connected" if runtime_state.relay_connected
        else "Reconnecting" if runtime_state.running else "Offline"
    )
    state["pending_outbound_count"] = max(0, int(runtime_state.pending_outbound_count))
    state["direct_connection"] = "Present" if runtime_state.public_direct_endpoint_present else "Optional / not present"
    try:
        source = resolve_network_config().relay_source
        state["relay_source"] = {
            "explicit": "Application override", "environment": "Environment override",
            "profile": "Profile setting", "product_default": "Packaged product default",
            "development_fallback": "Developer default", "offline": "Not configured",
        }.get(source, "Configured")
    except Exception:
        state["relay_source"] = "Configuration needs attention"
    return state


def format_product_settings_state(state: dict[str, Any]) -> str:
    """Format the safe state projection used by redaction/state tests."""
    providers = ", ".join(state["providers"]) if state["providers"] else "None connected"
    return "\n\n".join((
        f"GENERAL\nKIN {state['version']} · Profile: {state['profile']} · Identity: {state['identity_status']}\nLocal data stays in this profile on this device.",
        f"AI / AGENTS\nProviders: {providers} · Agents: {state['ready_agent_count']}/{state['agent_count']} ready\nUse Connect AI in Agents to validate another provider.",
        f"NETWORK\n{state['network_status']} · Relay: {state['relay_source']} · Pending outbound: {state['pending_outbound_count']}\nRuntime: {state['runtime_status']} · Direct connection: {state['direct_connection']}",
        f"PRIVACY / SECURITY\nIdentity keys remain local · Credentials: {state['credential_backend']}\nTrusted contacts: {state['contact_count']} · Local-owner approvals pending: {state['pending_approval_count']}",
    ))


class SettingsScreenWidget(Static, LifecycleWidgetMixin):
    """Inline settings with current state and bounded safe controls."""

    DEFAULT_CSS = """
    SettingsScreenWidget { width: 100%; height: auto; background: $surface-base; color: $text-primary; padding: 1 2; }
    .settings-section { width: 100%; height: auto; margin-bottom: 1; border: solid $border-subtle; padding: 1 2; }
    .settings-title { text-style: bold; color: $accent-primary; margin-bottom: 1; }
    """

    def __init__(
        self, current_theme: str = "kin-graphite", color_depth: str = "auto",
        ascii_fallback: bool = False, reduced_motion: bool = False,
        profile_name: str = "default", profile_dir: Optional[Path] = None,
        on_preference_change: Optional[Callable[[str, object], None]] = None, **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        LifecycleWidgetMixin.__init__(self, **kwargs)
        self.current_theme, self.color_depth = current_theme, color_depth
        self.ascii_fallback, self.reduced_motion = ascii_fallback, reduced_motion
        self.on_preference_change = on_preference_change
        self.profile_name = profile_name
        self.profile_dir = profile_dir or (Path.home() / ".kin" / "profiles" / profile_name)

    def compose(self) -> ComposeResult:
        state = collect_product_settings_state(self.profile_name, self.profile_dir)
        providers = ", ".join(state["providers"]) if state["providers"] else "None connected"
        yield Label("KIN SETTINGS", classes="settings-title")
        with Vertical(classes="settings-section"):
            yield Label(
                f"GENERAL\nKIN {state['version']} · Profile: {state['profile']} · Identity: {state['identity_status']}\n"
                "Local data stays in this profile on this device."
            )
        with Vertical(classes="settings-section"):
            yield Label(f"AI / AGENTS\nProviders: {providers} · Agents: {state['ready_agent_count']}/{state['agent_count']} ready")
            yield Button("Connect AI in Agents", id="btn-connect-ai")
        with Vertical(classes="settings-section"):
            yield Label(
                f"NETWORK\n{state['network_status']} · Relay: {state['relay_source']} · Pending outbound: {state['pending_outbound_count']}\n"
                f"Runtime: {state['runtime_status']} · Direct connection: {state['direct_connection']}"
            )
            yield Button("Restart background runtime", id="btn-restart-runtime", disabled=state["runtime_status"] != "Running")
        with Vertical(classes="settings-section"):
            yield Label(
                f"PRIVACY / SECURITY\nIdentity keys remain local · Credentials: {state['credential_backend']}\n"
                f"Trusted contacts: {state['contact_count']} · Local-owner approvals pending: {state['pending_approval_count']}"
            )
        with Vertical(classes="settings-section"):
            yield Label("ACCESSIBILITY · Theme:")
            yield Select(THEME_OPTIONS, value=self.current_theme, id="select-theme")
        with Vertical(classes="settings-section"):
            yield Label("Color Depth Override:")
            yield Select(COLOR_DEPTH_OPTIONS, value=self.color_depth, id="select-color-depth")
        with Vertical(classes="settings-section"):
            yield Checkbox("ASCII Fallback Mode (ASCII-only glyphs)", value=self.ascii_fallback, id="check-ascii-mode")
            yield Checkbox("Reduced Motion (Disable dynamic transitions/spinners)", value=self.reduced_motion, id="check-reduced-motion")

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "select-theme" and event.value != Select.BLANK:
            self.current_theme = str(event.value)
            if self.on_preference_change:
                self.on_preference_change("theme", self.current_theme)
        elif event.select.id == "select-color-depth" and event.value != Select.BLANK:
            self.color_depth = str(event.value)
            if self.on_preference_change:
                self.on_preference_change("color_depth", self.color_depth)

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "check-ascii-mode":
            self.ascii_fallback = event.value
            if self.on_preference_change:
                self.on_preference_change("ascii_fallback", self.ascii_fallback)
        elif event.checkbox.id == "check-reduced-motion":
            self.reduced_motion = event.value
            if self.on_preference_change:
                self.on_preference_change("reduced_motion", self.reduced_motion)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-connect-ai" and hasattr(self.app, "action_open_agents"):
            getattr(self.app, "action_open_agents")()
        elif event.button.id == "btn-restart-runtime":
            from kin.runtime.manager import RuntimeManager

            RuntimeManager(self.profile_name, self.profile_dir).restart()
            self.refresh(recompose=True)


class SettingsModal(ModalScreen[None]):
    """Modal overlay for product state and preference adjustment."""

    DEFAULT_CSS = """
    SettingsModal { align: center middle; background: rgba(0, 0, 0, 0.6); }
    #settings-container { width: 64; height: 95%; overflow-y: auto; background: $surface-raised; border: thick $border-focus; padding: 1 2; }
    """

    def __init__(
        self, current_theme: str = "kin-graphite", color_depth: str = "auto",
        ascii_fallback: bool = False, reduced_motion: bool = False,
        profile_name: str = "default", profile_dir: Optional[Path] = None,
    ) -> None:
        super().__init__()
        self.current_theme, self.color_depth = current_theme, color_depth
        self.ascii_fallback, self.reduced_motion = ascii_fallback, reduced_motion
        self.profile_name = profile_name
        self.profile_dir = profile_dir or (Path.home() / ".kin" / "profiles" / profile_name)

    def compose(self) -> ComposeResult:
        with Container(id="settings-container"):
            yield SettingsScreenWidget(
                current_theme=self.current_theme, color_depth=self.color_depth,
                ascii_fallback=self.ascii_fallback, reduced_motion=self.reduced_motion,
                profile_name=self.profile_name, profile_dir=self.profile_dir,
                on_preference_change=self._handle_preference_change,
            )
            yield Button("Close", id="btn-close-settings", variant="primary")

    def _handle_preference_change(self, pref_key: str, value: object) -> None:
        if hasattr(self.app, "set_preference"):
            getattr(self.app, "set_preference")(pref_key, value)
        elif pref_key == "theme" and hasattr(self.app, "set_theme"):
            getattr(self.app, "set_theme")(str(value))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-close-settings":
            self.dismiss()
