"""First Flight Wizard Widget for KIN V1.1 TUI.

Composes T3 foundation widgets (Panel, ProgressBar, StatusLine, Modal, Toast)
to render the resumable First Flight onboarding experience.

Spec authority: KIN-V1.1-TUI-SYSTEM.md §14.6
"""

import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from rich.console import RenderableType
from rich.panel import Panel
from rich.text import Text
from textual.widgets import Static
from textual.events import Key

from kin.tui.first_flight import FirstFlightController
from kin.onboarding.providers import DEFAULT_MODEL_SELECTION, DEFAULT_PROVIDER_SELECTION
from kin.tui.persistence import UiStatePreferences
from kin.tui.state import RecoverableError
from kin.tui.widgets.lifecycle import LifecycleWidgetMixin, WidgetLifecycleState
from kin.tui.widgets.modal import ModalWidget
from kin.tui.widgets.panel import PanelWidget
from kin.tui.widgets.status_line import StatusLineWidget
from kin.tui.widgets.toast import ToastWidget


class FirstFlightWizardWidget(LifecycleWidgetMixin, Static):
    """Resumable First Flight Onboarding Wizard (§14.6)."""

    DEFAULT_CSS = """
    FirstFlightWizardWidget {
        width: 100%;
        height: 100%;
        content-align: center middle;
    }
    """
    can_focus = True

    STEP_NAMES = {
        "identity": "1. Create Identity",
        "agent": "2. Connect Your AI",
        "relay": "3. Start KIN Network",
        "pairing": "4. Connect a Person",
        "guided_dispatch": "5. Collaborate",
        "complete": "KIN is ready",
    }

    STEP_INDEXES = {
        "identity": 1,
        "agent": 2,
        "relay": 3,
        "pairing": 4,
        "guided_dispatch": 5,
        "complete": 5,
    }

    def __init__(
        self,
        controller: FirstFlightController,
        prefs: UiStatePreferences,
        on_complete: Optional[Callable[[], None]] = None,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self.controller = controller
        self.prefs = prefs
        self.on_complete_callback = on_complete

        # Initial step resolution driven by real durable state + progress preferences
        self.current_step = self.controller.determine_start_step(self.prefs)
        self.recoverable_error: Optional[RecoverableError] = None
        self.active_phrase: Optional[str] = None
        self.verification_indices: List[int] = []
        self.toast_message: Optional[str] = None
        # A validated kin:// URI is process-local only; opening it never writes trust.
        self.pending_invite = os.environ.pop("KIN_PENDING_INVITE", "")

    def advance_step(self, next_step: str) -> None:
        """Advance wizard to specified step and clear errors."""
        self.current_step = next_step
        self.recoverable_error = None
        self.refresh()

    def _prompt(self, title: str, fields, callback, body: str = "", continue_label: str = "Continue") -> None:
        from kin.tui.widgets.first_flight_modal import FirstFlightFieldsModal

        self.app.push_screen(FirstFlightFieldsModal(title, fields, body, continue_label), callback)

    def _create_identity(self) -> None:
        def username_chosen(identity: Optional[dict[str, str]]) -> None:
            if identity is None:
                return
            error = self.controller.check_username_available(identity["username"])
            if error:
                self.set_error(error)
                return
            self.active_phrase, self.verification_indices = self.controller.prepare_identity_creation()
            phrase = self.active_phrase

            def confirmed(values: Optional[dict[str, str]]) -> None:
                if values is None or phrase is None:
                    return
                confirm_error = self.controller.confirm_identity_creation(
                    identity["username"], phrase, self.verification_indices,
                    [values["word1"], values["word2"]],
                )
                if confirm_error:
                    self.set_error(confirm_error)
                    return
                self.active_phrase = None
                self.advance_step("agent")

            self._prompt(
                "Your recovery phrase",
                [
                    ("word1", f"Recovery word #{self.verification_indices[0] + 1}", True, ""),
                    ("word2", f"Recovery word #{self.verification_indices[1] + 1}", True, ""),
                ], confirmed,
                f"Write these words down offline:\n\n{phrase}\n\nKIN never stores this phrase in UI state.",
            )

        self._prompt("Choose your KIN username", [("username", "Username", False, "")], username_chosen)

    def _restore_identity(self) -> None:
        def restored(values: Optional[dict[str, str]]) -> None:
            if values is None:
                return
            error = self.controller.restore_identity_from_mnemonic(values["username"], values["phrase"])
            if error:
                self.set_error(error)
            else:
                self.advance_step("agent")

        self._prompt(
            "Restore identity",
            [
                ("username", "Registered username", False, self.controller.profile_name),
                ("phrase", "12-word recovery phrase", True, ""),
            ],
            restored,
            "The recovery phrase is accepted only in this protected input and is not persisted in UI state.",
        )

    def _connect_ai(self) -> None:
        def connected(values: Optional[dict[str, str]]) -> None:
            if values is None:
                return
            error = self.controller.connect_ai(values["provider"], values["model"], values["api_key"], values["name"], values["description"])
            if error:
                self.set_error(error)
            else:
                self.advance_step("relay")
        self._prompt("Connect your AI", [
            ("provider", "Provider (openrouter, openai, or ollama)", False, DEFAULT_PROVIDER_SELECTION),
            ("model", "Model (use default for the provider preset)", False, DEFAULT_MODEL_SELECTION),
            ("api_key", "API key (enter - for local Ollama)", True, ""),
            ("name", "Agent name", False, "My Agent"),
            ("description", "Description / role", False, "General collaboration"),
        ], connected, "Your credential is stored in the secure OS credential manager and never written to Agent Card YAML.")

    def _pair_contact(self) -> None:
        def opened(values: Optional[dict[str, str]]) -> None:
            if values is None:
                return
            prepared, fingerprint, error = self.controller.prepare_invite_pairing(values["invite"])
            if error or prepared is None or fingerprint is None:
                self.set_error(error)  # type: ignore[arg-type]
                return

            def verified(proof: Optional[dict[str, str]]) -> None:
                if proof is None:
                    return
                confirm_error = self.controller.confirm_contact_pairing(
                    prepared, fingerprint, fingerprint
                )
                if confirm_error:
                    self.set_error(confirm_error)
                else:
                    self.advance_step("guided_dispatch")

            self._prompt(
                f"Verify with @{prepared['username']}",
                [],
                verified,
                f"Ask them whether these exact words match:\n\n{fingerprint.replace('-', ' · ')}\n\nThe invite itself does not establish trust.",
                "They match",
            )
        self._prompt("Enter KIN invite", [("invite", "Invite", False, self.pending_invite)], opened)

    def _show_invite(self) -> None:
        invite = self.controller.create_pairing_invite()
        self._prompt("Invite someone", [("invite", "Copy this invite", False, invite)], lambda _: None,
                     "This bootstrap contains public identity information only. The other person must still verify your fingerprint.", "Done")

    def on_key(self, event: Key) -> None:
        key = event.key.lower()
        if self.recoverable_error is not None:
            self.clear_error()
            self.current_step = self.controller.determine_start_step(self.prefs)
            event.stop()
            return
        if self.current_step == "identity" and key == "c":
            self._create_identity()
        elif self.current_step == "identity" and key == "r":
            self._restore_identity()
        elif self.current_step == "agent" and key == "c":
            self._connect_ai()
        elif self.current_step == "agent" and key == "n":
            if self.controller.check_durable_state()["has_agents"]:
                self.advance_step("relay")
            else:
                self.toast_message = "Connect at least one valid local agent card before continuing."
                self.refresh()
        elif self.current_step == "relay" and key == "v":
            ok, error = self.controller.check_relay_reachability()
            if ok:
                self.prefs = self.controller.mark_progress("relay_checked", True)
                self.advance_step("pairing")
            elif error:
                self.set_error(error)
        elif self.current_step == "relay" and key == "s":
            self.controller.mark_progress("relay_skipped", True)
            self.prefs = self.controller.mark_progress("relay_checked", True)
            self.advance_step("pairing")
        elif self.current_step == "pairing" and key == "a":
            self._pair_contact()
        elif self.current_step == "pairing" and key == "i":
            self._show_invite()
        elif self.current_step == "pairing" and key == "s":
            self.prefs = self.controller.mark_progress("pairing_skipped", True)
            self.advance_step("guided_dispatch")
        elif self.current_step == "guided_dispatch" and key == "d":
            self.app.pop_screen()
            self.app.action_open_dispatch()
        elif self.current_step == "guided_dispatch" and key == "l":
            self.prefs = self.controller.mark_progress("collaboration_deferred", True)
            self.advance_step("complete")
        elif self.current_step == "complete" and key == "enter" and self.on_complete_callback:
            self.on_complete_callback()
        else:
            return
        event.stop()

    def set_error(self, error: RecoverableError) -> None:
        """Set recoverable error state (§14.6)."""
        self.recoverable_error = error
        self.set_lifecycle_state(WidgetLifecycleState.RECOVERABLE_ERROR)
        self.refresh()

    def clear_error(self) -> None:
        """Clear error and resume normal state."""
        self.recoverable_error = None
        self.set_lifecycle_state(WidgetLifecycleState.NORMAL)
        self.refresh()

    def render(self) -> RenderableType:

        # 1. Handle RECOVERABLE_ERROR rendering
        if self.lifecycle_state == WidgetLifecycleState.RECOVERABLE_ERROR and self.recoverable_error:
            err = self.recoverable_error
            modal = ModalWidget(
                title=f"Error: {err.what_happened}",
                body_text=f"Impact: {err.impact}\nPreserved: {err.preserved}\n\nNext Action: {err.next_action}",
            )
            return modal.render()

        # 2. Compute progress percentage
        step_idx = self.STEP_INDEXES.get(self.current_step, 6)
        pct = (step_idx / 5.0) * 100.0

        step_title = self.STEP_NAMES.get(self.current_step, "First Flight Onboarding")
        content = Text()
        content.append("Welcome to KIN\n\n", style="bold cyan")
        content.append(f"Step {step_idx} of 5: {step_title}\n\n", style="bold yellow")

        # 3. Step Specific Body Content
        if self.current_step == "identity":
            content.append("Create a new identity or restore an existing identity from a 12-word recovery phrase.\n\n")
            if self.active_phrase:
                content.append(f"Generated 12-Word Phrase:\n{self.active_phrase}\n\n", style="bold green")
                content.append(f"Verification required for words #{self.verification_indices[0]+1} and #{self.verification_indices[1]+1}.\n")
            else:
                content.append("Press [C] to Create New Identity or [R] to Restore Identity.\n")

        elif self.current_step == "agent":
            durable = self.controller.check_durable_state()
            content.append("Connect a supported AI and create your first agent.\n")
            content.append(f"Agents ready: {durable['agent_count']}\n\n")
            content.append("Press [C] to Connect AI or [N] for the next step.\n")

        elif self.current_step == "relay":
            content.append("KIN Network\nMessages are encrypted before they leave this device.\n\n")
            content.append("Press [V] to connect or [S] to work offline and retry automatically.\n")

        elif self.current_step == "pairing":
            content.append("Connect with someone. An invite never creates trust by itself.\n\n")
            content.append("Press [I] to Invite someone, [A] to Add someone, or [S] to do this later.\n")

        elif self.current_step == "guided_dispatch":
            durable = self.controller.check_durable_state()
            if durable["has_contacts"]:
                content.append("Your agent and trusted contact are ready.\n")
                content.append("Press [D] to open the existing Dispatch flow and create a real collaboration.\n")
            else:
                content.append("Setup is ready. You chose to connect a person later.\n")
                content.append("Invite and verify a contact from Network before collaborating.\n")
            content.append("Consequential actions will always return to you for approval.\n\n")
            content.append("Press [L] to finish setup and collaborate later.\n")

        elif self.current_step == "complete":
            content.append("Your KIN is ready for secure collaboration.\n\n", style="bold green")
            content.append("Press [Enter] to enter the main app workspace.\n")

        if self.toast_message:
            content.append(f"\nSTATUS: {self.toast_message}\n", style="bold yellow")

        # 4. Progress label & Panel Chrome
        content.append(f"\nProgress: {pct:.0f}%\n", style="bold")
        panel = PanelWidget(
            title=f"First Flight — {step_title}",
            content=str(content),
            footer="[C]reate/Connect [R]estore [V] Network [I]nvite [A]dd [S] Later [N]ext",
        )
        return panel.render()
