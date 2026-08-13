"""Network Screen Widget for KIN V1.1 TUI (§14.6 Phase D).

Displays paired contacts, word-based fingerprints, cached reachability recency,
peer-card freshness count navigation trigger, and empty state.
Zero live network calls during render; zero public-discovery/search directory controls.
"""

from pathlib import Path
from typing import List, Optional

from rich.panel import Panel
from rich.table import Table
from textual.widgets import Static
from textual.events import Key

from kin.tui.local_state import (
    get_local_contacts_summaries,
    get_peer_capabilities_recency,
    get_stale_peer_card_count,
)
from kin.tui.redaction import redact_ui_text
from kin.tui.state import ContactSummary
from kin.tui.widgets.empty_state import EmptyStateWidget
from kin.tui.widgets.lifecycle import LifecycleWidgetMixin, WidgetLifecycleState


class NetworkScreenWidget(LifecycleWidgetMixin, Static):
    """Network & Trusted Contacts Screen (§14.6 Phase D).

    Renders paired contacts, fingerprint verification status, reachability recency,
    and peer card freshness alerts.
    """

    DEFAULT_CSS = """
    NetworkScreenWidget {
        width: 100%;
        height: 100%;
        background: $surface;
        color: $text;
        overflow-y: auto;
    }
    """

    def __init__(

        self,
        profile_name: str = "default",
        profile_dir: Optional[Path] = None,
        contacts: Optional[List[ContactSummary]] = None,
        selected_username: Optional[str] = None,
        **kwargs,
    ) -> None:
        super().__init__(id="network-screen-widget", **kwargs)
        self.profile_name = profile_name
        self.profile_dir = profile_dir or (Path.home() / ".kin" / "profiles" / profile_name)
        self._contacts_override = contacts
        self.selected_username = selected_username
        self.recoverable_error = None

        self.set_lifecycle_state(WidgetLifecycleState.NORMAL)

    def get_contacts(self) -> List[ContactSummary]:
        if self._contacts_override is not None:
            return self._contacts_override
        return get_local_contacts_summaries(self.profile_dir, self.profile_name)

    def on_key(self, event: Key) -> None:
        key = event.key.lower()
        if self.lifecycle_state == WidgetLifecycleState.RECOVERABLE_ERROR:
            if key in {"c", "escape"}:
                self.recoverable_error = None
                self.set_lifecycle_state(WidgetLifecycleState.NORMAL)
                self.refresh()
                event.stop()
                return
            if key == "r":
                self.recoverable_error = None
                self.set_lifecycle_state(WidgetLifecycleState.NORMAL)
                key = "a"
        if key not in {"i", "a"}:
            return
        from kin.tui.first_flight import FirstFlightController
        from kin.tui.widgets.first_flight_modal import FirstFlightFieldsModal
        controller = FirstFlightController(self.profile_name, self.profile_dir)
        if key == "i":
            invite = controller.create_pairing_invite()
            self.app.push_screen(FirstFlightFieldsModal(
                "Invite someone", [("invite", "Copy this invite", False, invite)],
                "This is public bootstrap data. Both people still verify the same four words.", "Done"
            ), lambda _: None)
        else:
            def opened(values):
                if not values:
                    return
                prepared, fingerprint, error = controller.prepare_invite_pairing(values["invite"])
                if error or not prepared or not fingerprint:
                    self.recoverable_error = error
                    self.set_lifecycle_state(WidgetLifecycleState.RECOVERABLE_ERROR)
                    self.refresh()
                    return
                def verified(proof):
                    if proof is not None:
                        confirm_error = controller.confirm_contact_pairing(prepared, fingerprint, fingerprint)
                        if confirm_error:
                            self.recoverable_error = confirm_error
                            self.set_lifecycle_state(WidgetLifecycleState.RECOVERABLE_ERROR)
                            self.refresh()
                        else:
                            self.refresh()
                self.app.push_screen(FirstFlightFieldsModal(
                    f"Verify with @{prepared['username']}", [],
                    f"Compare these exact words over a separate channel:\n\n{fingerprint.replace('-', ' · ')}", "They match"
                ), verified)
            self.app.push_screen(FirstFlightFieldsModal("Add someone", [("invite", "KIN invite", False, "")]), opened)
        event.stop()

    def render(self) -> Panel | Table:
        accent = self._c("accent.primary", "#bb9af7")
        ok = self._c("state.live", "#73daca")
        err = self._c("state.error", "#f7768e")
        warn = self._c("state.waiting", "#e0af68")
        accent2 = self._c("accent.secondary", "#9d7cd8")
        hl = self._c("accent.highlight", "#7aa2f7")

        if self.lifecycle_state == WidgetLifecycleState.LOADING:
            return Panel("[dim]Loading Trusted Contacts...[/dim]", title="Network", border_style="cyan")

        if self.lifecycle_state == WidgetLifecycleState.RECOVERABLE_ERROR and self.recoverable_error:
            error = self.recoverable_error
            return Panel(
                f"[bold {err}]{redact_ui_text(error.what_happened)}[/bold {err}]\n\n"
                f"Impact: {redact_ui_text(error.impact)}\n"
                f"Preserved: {redact_ui_text(error.preserved)}\n\n"
                f"Next: {redact_ui_text(error.next_action)}\n\n"
                f"[bold {accent}][R] Retry[/bold {accent}]  [bold {accent}][C] Cancel[/bold {accent}]",
                title="Network needs your attention",
                border_style="red",
            )

        contacts = self.get_contacts()

        # Unpaired State (§14.6 Phase D2.3)
        if len(contacts) == 0:
            return Panel(
                f"[bold {warn}]NO PEOPLE CONNECTED YET[/bold {warn}]\n\n"
                f"[bold {accent}]Press [I] Invite someone[/bold {accent}]\n"
                f"[bold {accent}]Press [A] Add someone[/bold {accent}]\n\n"
                "Messages are encrypted before they leave this device. An invite never creates trust; both people explicitly verify the same four words.",
                title=f"[bold {ok}]Network & Trusted Contacts[/bold {ok}]",
                border_style="yellow",
            )

        table = Table(
            title=f"[bold {ok}]PAIRED TRUSTED CONTACTS ({len(contacts)})[/bold {ok}]",
            expand=True,
            show_edge=True,
        )
        table.add_column("Contact", style="bold white")
        table.add_column("Trust", style=accent)
        table.add_column("Verification words", style=f"bold {warn}")
        table.add_column("Network", style=hl)
        table.add_column("Card sync", style=f"bold {ok}")

        for c in contacts:
            recency = get_peer_capabilities_recency(self.profile_dir, c.username)
            stale_count = get_stale_peer_card_count(self.profile_dir, c.username)

            reach_str = f"Last seen {recency[:16]}" if recency else "Not yet contacted"
            alert_str = f"⚠️ {stale_count} card(s) need review [Press A]" if stale_count > 0 else "Fresh"

            # Redaction & Truncation Invariants (§2.4)
            raw_fp = c.fingerprint or (c.public_key[:12] + "..." if c.public_key else "Unverified")
            safe_fp = redact_ui_text(raw_fp)
            safe_display = redact_ui_text(c.display_name or c.username)

            table.add_row(
                f"{safe_display} (@{c.username})",
                "Verified",
                safe_fp.replace("-", " · "),
                reach_str,
                alert_str,
            )

        return table
