#!/usr/bin/env python3
"""Qt6 (PySide6) tool for changing the current user's system and Samba passwords."""

from __future__ import annotations

import argparse
import getpass
import grp
import os
import pwd
import shutil
import subprocess
import sys
from typing import Callable


def _ensure_qt_runtime_libs() -> None:
    """Work around missing libgthread-2.0.so.0 on systems that have libglib.

    Some environments have libglib-2.0.so.0 but no libgthread-2.0.so.0 symlink/file.
    PySide6/Qt may fail to load in that case. We create a local shim symlink and
    re-exec once with LD_LIBRARY_PATH pointing at it so Qt can start without
    requiring system package changes.
    """
    if os.environ.get("_PWM_QT_SHIM") == "1":
        return

    # If the library is already loadable, nothing to do.
    try:
        import ctypes.util

        if ctypes.util.find_library("gthread-2.0"):
            return
    except Exception:
        pass

    candidates = [
        "/lib64/libglib-2.0.so.0",
        "/usr/lib64/libglib-2.0.so.0",
        "/lib/libglib-2.0.so.0",
        "/usr/lib/libglib-2.0.so.0",
        "/usr/local/lib64/libglib-2.0.so.0",
        "/usr/local/lib/libglib-2.0.so.0",
    ]
    glib = next((p for p in candidates if os.path.exists(p)), None)
    if not glib:
        # Also try ldconfig-style common names via glob.
        for pattern_dir in ("/lib64", "/usr/lib64", "/lib", "/usr/lib"):
            if not os.path.isdir(pattern_dir):
                continue
            for name in sorted(os.listdir(pattern_dir)):
                if name.startswith("libglib-2.0.so"):
                    glib = os.path.join(pattern_dir, name)
                    break
            if glib:
                break
    if not glib:
        return

    shim_dir = os.path.join(os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "userpwd-ui", "libshim")
    try:
        os.makedirs(shim_dir, exist_ok=True)
        shim = os.path.join(shim_dir, "libgthread-2.0.so.0")
        if not os.path.exists(shim):
            os.symlink(glib, shim)
    except Exception:
        return

    ld = os.environ.get("LD_LIBRARY_PATH", "")
    parts = [p for p in ld.split(":") if p]
    if shim_dir not in parts:
        parts.insert(0, shim_dir)
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = ":".join(parts)
    env["_PWM_QT_SHIM"] = "1"
    os.execvpe(sys.executable, [sys.executable] + sys.argv, env)


# Apply the runtime shim before importing PySide6 when launched as a script.
if __name__ == "__main__":
    _ensure_qt_runtime_libs()
else:
    # Best-effort shim setup for non-entrypoint imports (no re-exec).
    try:
        _shim_dir = os.path.join(os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "userpwd-ui", "libshim")
        _shim = os.path.join(_shim_dir, "libgthread-2.0.so.0")
        _glib_candidates = [
            "/lib64/libglib-2.0.so.0", "/usr/lib64/libglib-2.0.so.0",
            "/lib/libglib-2.0.so.0", "/usr/lib/libglib-2.0.so.0",
        ]
        _glib = next((p for p in _glib_candidates if os.path.exists(p)), None)
        if _glib:
            os.makedirs(_shim_dir, exist_ok=True)
            if not os.path.exists(_shim):
                os.symlink(_glib, _shim)
            _ld = os.environ.get("LD_LIBRARY_PATH", "")
            _parts = [p for p in _ld.split(":") if p]
            if _shim_dir not in _parts:
                os.environ["LD_LIBRARY_PATH"] = ":".join([_shim_dir] + _parts)
    except Exception:
        pass

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)


def _run_with_pty(command: list[str], inputs: list[str]) -> tuple[int, str]:
    """Run a command attached to a PTY and feed it line-based input.

    This is used for programs like `passwd`, `su`, and sudo-wrapped commands that
    read from /dev/tty. It responds to prompts and fails fast when the command
    re-prompts or emits obvious auth failure messages.
    """
    import select
    import time

    master_fd, slave_fd = os.openpty()
    try:
        proc = subprocess.Popen(
            command,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
        )
    finally:
        os.close(slave_fd)

    output = bytearray()
    idx = 0
    deadline = time.time() + 20
    start = time.time()
    last_send_time = 0.0
    try:
        while True:
            if time.time() > deadline:
                proc.kill()
                proc.wait()
                return 1, "The command timed out."

            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    chunk = b""
                if chunk:
                    output.extend(chunk)
                else:
                    if proc.poll() is not None:
                        break
            elif proc.poll() is not None:
                # Drain any remaining output.
                while True:
                    r, _, _ = select.select([master_fd], [], [], 0)
                    if not r:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                break

            text_lower = output.decode(errors="replace").lower()

            # Count password/passphrase prompts seen so far.
            prompt_count = text_lower.count("password:") + text_lower.count("passphrase:")

            # Fail fast on obvious authentication failures (covers sudo with hidden prompt).
            auth_fail_markers = (
                "authentication failure",
                "incorrect password",
                "sorry, try again",
                "no password was provided",
                "not in the sudoers",
                "a password is required",
            )
            if idx > 0 and any(m in text_lower for m in auth_fail_markers):
                # Give a brief moment for the process to exit / emit final message.
                time.sleep(0.2)
                while True:
                    r, _, _ = select.select([master_fd], [], [], 0.1)
                    if not r:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                if proc.poll() is None:
                    # If it is going to re-prompt (sudo), stop it.
                    if "sorry, try again" in text_lower or prompt_count > idx:
                        proc.kill()
                        proc.wait()
                        break
                    # Otherwise let it exit naturally shortly.
                    try:
                        proc.wait(timeout=1)
                    except Exception:
                        proc.kill()
                        proc.wait()
                        break
                break

            # If we've already answered all prompts but the command asks again,
            # the provided input was rejected (e.g. wrong password). Stop early.
            if idx >= len(inputs) and prompt_count > idx:
                # Give a moment for an error message to arrive.
                time.sleep(0.2)
                while True:
                    r, _, _ = select.select([master_fd], [], [], 0.1)
                    if not r:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                proc.kill()
                proc.wait()
                break

            # Send the next input when a new prompt appears, or as a fallback if
            # the command is waiting without showing a recognizable prompt.
            if idx < len(inputs):
                should_send = False
                if prompt_count > idx:
                    should_send = True
                elif not output and (time.time() - start) > 0.4:
                    # No visible prompt yet; send proactively.
                    should_send = True
                elif output and (time.time() - max(last_send_time, start)) > 2.0 and prompt_count == idx:
                    # Fallback for uncommon prompt formats.
                    stripped = text_lower.rstrip()
                    if stripped.endswith(":") or stripped.endswith("?") or (time.time() - start) > 3.0:
                        should_send = True

                if should_send:
                    try:
                        os.write(master_fd, (inputs[idx] + "\n").encode())
                    except OSError:
                        break
                    idx += 1
                    last_send_time = time.time()

            # If all input sent and process exited, drain and finish.
            if idx >= len(inputs) and proc.poll() is not None:
                while True:
                    r, _, _ = select.select([master_fd], [], [], 0)
                    if not r:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                break

    except Exception:
        try:
            proc.kill()
            proc.wait()
        except Exception:
            pass
        return 1, "The command failed."
    finally:
        try:
            if proc.poll() is None:
                proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass

    text = output.decode(errors="replace")
    cleaned = "".join(ch for ch in text if ch == "\n" or ch == "\t" or (32 <= ord(ch) < 127))
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]
    rc = proc.returncode if proc.returncode is not None else 1
    return rc, "\n".join(lines[-12:])


def authenticate_user(username: str, password: str) -> tuple[bool, str]:
    """Verify credentials for the given local user.

    Uses `su` in a PTY so PAM-based authentication is applied. The command
    succeeds only if the password is correct for the specified user.
    """
    if not username:
        return False, "Please enter a user name."
    if not password:
        return False, "Please enter a password."

    su = shutil.which("su")
    if not su:
        return False, "The 'su' command was not found; cannot verify the user password."

    # Run a harmless command that exits 0 only after successful authentication.
    # (Do NOT use /bin/false as the shell: it exits 1 even on auth success.)
    code, output = _run_with_pty([su, "-s", "/bin/sh", "-c", "true", username], [password])
    message = output or "Authentication failed."
    lowered = message.lower()
    auth_failure_markers = (
        "authentication failure",
        "incorrect password",
        "permission denied",
        "sorry",
        "not authorized",
    )
    if code == 0:
        return True, "Authentication successful."
    if any(m in lowered for m in auth_failure_markers):
        return False, "Authentication failed: incorrect user name or password."
    return False, f"Authentication failed: {message}"


def is_wheel_member(username: str) -> bool:
    """Return True if the user is a member of the wheel/admin group."""
    try:
        wheel = grp.getgrnam("wheel")
    except KeyError:
        return False
    if username in wheel.gr_mem:
        return True
    try:
        user_info = pwd.getpwnam(username)
    except KeyError:
        return False
    if user_info.pw_gid == wheel.gr_gid:
        return True
    # Fallback for cases where group membership is not visible via getgrnam alone.
    try:
        return any(username in g.gr_mem and g.gr_gid == wheel.gr_gid for g in grp.getgrall())
    except Exception:
        return False


def list_manageable_users(actor: str) -> list[str]:
    """Users the actor may manage.

    Wheel members may manage non-wheel users (and themselves). Regular users may
    only manage themselves.
    """
    try:
        users = [p.pw_name for p in pwd.getpwall()]
    except Exception:
        return [actor]

    def is_regular(u: str) -> bool:
        try:
            info = pwd.getpwnam(u)
        except KeyError:
            return False
        # Exclude root and obvious system accounts; keep normal login users.
        if u == "root":
            return False
        if info.pw_uid < 1000:
            return False
        shell = (info.pw_shell or "").lower()
        if shell.endswith("nologin") or shell.endswith("false"):
            return False
        return True

    if is_wheel_member(actor):
        # Wheel admins can manage themselves and non-wheel regular users.
        allowed = [u for u in users if is_regular(u) and not is_wheel_member(u)]
        if actor not in allowed:
            allowed.append(actor)
        return sorted(set(allowed), key=lambda n: (0 if n == actor else 1, n.lower()))

    return [actor]


def can_manage_user(actor: str, target: str) -> bool:
    if actor == target:
        return True
    if not is_wheel_member(actor):
        return False
    # Admins (wheel) may manage users with fewer rights (non-wheel, non-root).
    try:
        target_info = pwd.getpwnam(target)
    except KeyError:
        return False
    if target_info.pw_uid == 0 or target == "root":
        return False
    if is_wheel_member(target):
        return False
    return True


def _sudo_needs_password() -> bool:
    """Return True if sudo will require a password for this session."""
    sudo = shutil.which("sudo")
    if not sudo:
        return True
    try:
        proc = subprocess.run(
            [sudo, "-n", "-v"],
            capture_output=True,
            text=True,
            timeout=10,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
        )
        return proc.returncode != 0
    except Exception:
        return True


def _sudo_validate(admin_password: str) -> tuple[bool, str]:
    """Validate sudo credentials for the current (admin) user.

    On success this leaves a sudo timestamp cached so the follow-up command can
    run with `sudo -n` without mixing the admin password and target password on
    the same stream.
    """
    sudo = shutil.which("sudo")
    if not sudo:
        return False, "The 'sudo' command was not found; cannot perform admin password changes."

    if not _sudo_needs_password():
        return True, ""

    try:
        # -k invalidates cached creds, -S reads from stdin, -v validates.
        proc = subprocess.run(
            [sudo, "-S", "-k", "-v"],
            input=admin_password + "\n",
            text=True,
            capture_output=True,
            timeout=20,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
        )
    except subprocess.TimeoutExpired:
        return False, "sudo timed out while validating admin credentials."
    out = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
    lowered = out.lower()
    if proc.returncode == 0:
        return True, ""
    # Clear any partial timestamp on failure.
    try:
        subprocess.run([sudo, "-k"], capture_output=True, text=True, timeout=10)
    except Exception:
        pass
    if "sorry" in lowered or "incorrect" in lowered or "authentication failure" in lowered or "no password was provided" in lowered:
        return False, "Admin authentication failed: incorrect password or sudo access denied."
    if "not in the sudoers" in lowered or "not allowed" in lowered:
        return False, "Admin authentication failed: this account is not allowed to use sudo."
    return False, out or "Admin authentication failed."


def _run_with_stdin(command: list[str], inputs: list[str]) -> tuple[int, str]:
    """Run a command and feed it line-based input on stdin."""
    payload = "".join(value + "\n" for value in inputs)
    try:
        proc = subprocess.run(
            command,
            input=payload,
            text=True,
            capture_output=True,
            timeout=30,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
        )
    except FileNotFoundError:
        return 127, f"Command not found: {command[0]}"
    except subprocess.TimeoutExpired:
        return 1, "The command timed out."

    out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return proc.returncode, "\n".join(lines[-12:])


def change_system_password(current: str, new: str, _confirm: str = "") -> tuple[bool, str]:
    passwd = shutil.which("passwd")
    if not passwd:
        return False, "The 'passwd' command was not found on this system."

    code, output = _run_with_pty([passwd], [current, new, new])
    if code == 0:
        return True, "System password changed successfully."

    message = output or "The system password could not be changed."
    lowered = message.lower()
    if "authentication token manipulation error" in lowered:
        message += "\n\nThis usually means the current password was incorrect or the password policy rejected the new password."
    elif "sorry, passwords do not match" in lowered:
        message += "\n\nThe new password was rejected because it did not match confirmation."
    elif "password unchanged" in lowered:
        message += "\n\nThe new password was not accepted. Try a different password."
    return False, message


def change_samba_password(current: str, new: str, _confirm: str = "") -> tuple[bool, str]:
    username = getpass.getuser()
    smbpasswd = shutil.which("smbpasswd")
    if not smbpasswd:
        return False, (
            "The 'smbpasswd' command was not found. Install Samba client/tools "
            "(for example the 'samba' or 'samba-client' package) and try again."
        )

    code, output = _run_with_stdin([smbpasswd, "-s", "-U", username], [current, new, new])
    if code == 0:
        return True, output or "Samba password changed successfully."

    message = output or "The Samba password could not be changed."
    lowered = message.lower()
    if "failed to find entry for user" in lowered or "no such user" in lowered:
        message += (
            f"\n\nNo Samba account was found for '{username}'. "
            "An administrator may need to create it first (e.g. 'sudo smbpasswd -a <user>')."
        )
    elif "old password" in lowered and ("bad" in lowered or "wrong" in lowered):
        message += "\n\nThe current Samba password was incorrect."
    return False, message


def admin_change_system_password(admin_password: str, target_user: str, new: str, _confirm: str = "") -> tuple[bool, str]:
    """Admin (wheel) changes another user's system password via sudo passwd."""
    passwd = shutil.which("passwd")
    sudo = shutil.which("sudo")
    if not passwd:
        return False, "The 'passwd' command was not found on this system."
    if not sudo:
        return False, "The 'sudo' command was not found; cannot perform admin password changes."

    # Validate sudo credentials first for a clear error message.
    ok, msg = _sudo_validate(admin_password)
    if not ok:
        return False, msg

    # Use non-interactive sudo here; validation above established/confirmed access.
    code, output = _run_with_pty([sudo, "-n", passwd, target_user], [new, new])
    try:
        subprocess.run([sudo, "-k"], capture_output=True, text=True, timeout=10)
    except Exception:
        pass
    if code == 0:
        return True, f"System password changed successfully for '{target_user}'."

    message = output or f"The system password for '{target_user}' could not be changed."
    lowered = message.lower()
    if "authentication failure" in lowered or "sorry, try again" in lowered or "a password is required" in lowered:
        return False, "Admin authentication failed: incorrect password or sudo access denied."
    if "not in the sudoers" in lowered:
        return False, "Admin authentication failed: this account is not allowed to use sudo."
    if "password unchanged" in lowered:
        message += "\n\nThe new password was not accepted. Try a different password."
    return False, message


def admin_change_samba_password(admin_password: str, target_user: str, new: str, _confirm: str = "") -> tuple[bool, str]:
    """Admin (wheel) changes another user's Samba password via sudo smbpasswd."""
    smbpasswd = shutil.which("smbpasswd")
    sudo = shutil.which("sudo")
    if not smbpasswd:
        return False, (
            "The 'smbpasswd' command was not found. Install Samba client/tools "
            "(for example the 'samba' or 'samba-client' package) and try again."
        )
    if not sudo:
        return False, "The 'sudo' command was not found; cannot perform admin password changes."

    ok, msg = _sudo_validate(admin_password)
    if not ok:
        return False, msg

    # Use non-interactive sudo here; validation above established/confirmed access.
    code, output = _run_with_stdin([sudo, "-n", smbpasswd, "-s", target_user], [new, new])
    try:
        subprocess.run([sudo, "-k"], capture_output=True, text=True, timeout=10)
    except Exception:
        pass
    if code == 0:
        return True, output or f"Samba password changed successfully for '{target_user}'."

    message = output or f"The Samba password for '{target_user}' could not be changed."
    lowered = message.lower()
    if "authentication failure" in lowered or "sorry, try again" in lowered or "a password is required" in lowered:
        return False, "Admin authentication failed: incorrect password or sudo access denied."
    if "not in the sudoers" in lowered:
        return False, "Admin authentication failed: this account is not allowed to use sudo."
    if "failed to find entry for user" in lowered or "no such user" in lowered:
        message += (
            f"\n\nNo Samba account was found for '{target_user}'. "
            "An administrator may need to create it first (e.g. 'sudo smbpasswd -a <user>')."
        )
    return False, message


class PasswordForm(QWidget):
    def __init__(
        self,
        title: str,
        description: str,
        handler_self: Callable[[str, str, str], tuple[bool, str]],
        handler_admin: Callable[[str, str, str, str], tuple[bool, str]],
        actor: str,
        target_getter: Callable[[], str],
        kind: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._handler_self = handler_self
        self._handler_admin = handler_admin
        self._actor = actor
        self._target_getter = target_getter
        self._kind = kind  # 'system' or 'samba'

        layout = QVBoxLayout(self)

        self.info = QLabel(description)
        self.info.setWordWrap(True)
        layout.addWidget(self.info)

        box = QGroupBox(title)
        form = QFormLayout(box)

        self.current_edit = QLineEdit()
        self.current_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.current_label = QLabel("Current password:")
        self.new_edit = QLineEdit()
        self.new_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_edit.setPlaceholderText("New password")
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_edit.setPlaceholderText("Confirm new password")

        self.show_check = QPushButton("Show passwords")
        self.show_check.setCheckable(True)
        self.show_check.toggled.connect(self._toggle_visibility)

        form.addRow(self.current_label, self.current_edit)
        form.addRow("New password:", self.new_edit)
        form.addRow("Confirm password:", self.confirm_edit)

        layout.addWidget(box)

        buttons = QHBoxLayout()
        buttons.addWidget(self.show_check)
        buttons.addStretch(1)
        self.change_button = QPushButton("Change password")
        self.change_button.clicked.connect(self._on_change)
        buttons.addWidget(self.change_button)
        layout.addLayout(buttons)

        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.status)
        layout.addStretch(1)

        self.refresh_mode()

    def refresh_mode(self) -> None:
        target = self._target_getter()
        managing_self = target == self._actor
        if managing_self:
            self.current_label.setText("Current password:")
            self.current_edit.setPlaceholderText("Current password")
            self.info.setText(self._self_description())
        else:
            self.current_label.setText("Your admin password:")
            self.current_edit.setPlaceholderText(f"Password for {self._actor} (sudo)")
            self.info.setText(self._admin_description(target))
        self.status.setText("")

    def _self_description(self) -> str:
        if self._kind == "system":
            return ("Updates your Linux login password using the system 'passwd' command. "
                    "You must enter your current password.")
        return ("Updates your Samba password using 'smbpasswd'. "
                "This is the password used for SMB/CIFS file shares.")

    def _admin_description(self, target: str) -> str:
        if self._kind == "system":
            return (f"Admin mode: set a new Linux login password for '{target}' using sudo. "
                    f"Enter YOUR admin password ({self._actor}) to authorize the change. "
                    f"The target user's current password is not required.")
        return (f"Admin mode: set a new Samba password for '{target}' using sudo smbpasswd. "
                f"Enter YOUR admin password ({self._actor}) to authorize the change. "
                f"The target user's current Samba password is not required.")

    def _toggle_visibility(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.current_edit.setEchoMode(mode)
        self.new_edit.setEchoMode(mode)
        self.confirm_edit.setEchoMode(mode)
        self.show_check.setText("Hide passwords" if checked else "Show passwords")

    def _set_busy(self, busy: bool) -> None:
        self.change_button.setDisabled(busy)
        self.change_button.setText("Working..." if busy else "Change password")
        QApplication.processEvents()

    def _on_change(self) -> None:
        target = self._target_getter()
        current = self.current_edit.text()
        new = self.new_edit.text()
        confirm = self.confirm_edit.text()
        managing_self = target == self._actor

        if not target:
            self._show_error("No target user selected.")
            return
        if not can_manage_user(self._actor, target):
            self._show_error(f"You are not allowed to manage user '{target}'.")
            return
        if not current:
            self._show_error("Please enter your admin password." if not managing_self else "Please enter your current password.")
            return
        if not new:
            self._show_error("Please enter a new password.")
            return
        if new != confirm:
            self._show_error("The new passwords do not match.")
            return
        if managing_self and current == new:
            self._show_error("The new password must be different from the current password.")
            return

        self._set_busy(True)
        try:
            if managing_self:
                ok, message = self._handler_self(current, new, confirm)
            else:
                ok, message = self._handler_admin(current, target, new, confirm)
        finally:
            self._set_busy(False)

        if ok:
            self.current_edit.clear()
            self.new_edit.clear()
            self.confirm_edit.clear()
            self.status.setStyleSheet("color: #1a7f37;")
            self.status.setText(message or "Password changed successfully.")
            QMessageBox.information(self, "Success", message or "Password changed successfully.")
        else:
            self.status.setStyleSheet("color: #b42318;")
            self.status.setText(message or "Password change failed.")
            QMessageBox.warning(self, "Password change failed", message or "Password change failed.")

    def _show_error(self, message: str) -> None:
        self.status.setStyleSheet("color: #b42318;")
        self.status.setText(message)
        QMessageBox.warning(self, "Invalid input", message)


class MainWindow(QMainWindow):
    def __init__(self, username: str) -> None:
        super().__init__()
        self.actor = username
        self.username = username
        self.setWindowTitle("Password Manager")
        self.resize(620, 420)

        central = QWidget()
        root = QVBoxLayout(central)

        header = QLabel(f"Signed in as <b>{self.actor}</b>")
        header.setTextFormat(Qt.TextFormat.RichText)
        root.addWidget(header)

        self.subtitle = QLabel("")
        self.subtitle.setWordWrap(True)
        root.addWidget(self.subtitle)

        # User selector (only meaningful for wheel admins).
        user_row = QHBoxLayout()
        user_row.addWidget(QLabel("Manage user:"))
        self.user_combo = QComboBox()
        self.manageable_users = list_manageable_users(self.actor)
        for u in self.manageable_users:
            label = f"{u} (you)" if u == self.actor else u
            self.user_combo.addItem(label, u)
        # default to self
        idx = self.user_combo.findData(self.actor)
        if idx >= 0:
            self.user_combo.setCurrentIndex(idx)
        self.user_combo.currentIndexChanged.connect(self._on_target_changed)
        user_row.addWidget(self.user_combo, 1)
        root.addLayout(user_row)

        self.admin_note = QLabel("")
        self.admin_note.setWordWrap(True)
        self.admin_note.setStyleSheet("color: #555;")
        root.addWidget(self.admin_note)

        self.tabs = QTabWidget()
        self.system_form = PasswordForm(
            title="System password",
            description="",
            handler_self=change_system_password,
            handler_admin=admin_change_system_password,
            actor=self.actor,
            target_getter=self.target_user,
            kind="system",
        )
        self.samba_form = PasswordForm(
            title="Samba password",
            description="",
            handler_self=self._change_samba_self,
            handler_admin=self._change_samba_admin,
            actor=self.actor,
            target_getter=self.target_user,
            kind="samba",
        )
        self.tabs.addTab(self.system_form, "System password")
        self.tabs.addTab(self.samba_form, "Samba password")
        root.addWidget(self.tabs)

        note = QLabel(
            "Tip: If a password change fails, read the message shown below the form. "
            "Some systems require the Samba account to exist before it can be changed."
        )
        note.setWordWrap(True)
        note.setStyleSheet("color: #555;")
        root.addWidget(note)

        self.setCentralWidget(central)
        self._on_target_changed()

    def target_user(self) -> str:
        data = self.user_combo.currentData()
        return str(data) if data else self.actor

    def _on_target_changed(self) -> None:
        target = self.target_user()
        if target == self.actor:
            self.subtitle.setText(
                "Change your local login password and, if configured, your Samba password."
            )
        else:
            self.subtitle.setText(
                f"Admin mode: you can set a new password for '{target}' (non-wheel user). "
                "You will be asked for your own admin password to authorize the change."
            )

        if is_wheel_member(self.actor):
            self.admin_note.setText(
                "Wheel/admin account detected: you may manage your own account and other users with fewer rights (non-wheel)."
            )
        else:
            self.admin_note.setText("You can manage only your own account.")
            self.user_combo.setDisabled(True)

        self.system_form.refresh_mode()
        self.samba_form.refresh_mode()

    def _change_samba_self(self, current: str, new: str, confirm: str) -> tuple[bool, str]:
        return change_samba_password(current, new, confirm)

    def _change_samba_admin(self, admin_password: str, target: str, new: str, confirm: str) -> tuple[bool, str]:
        return admin_change_samba_password(admin_password, target, new, confirm)


class AuthWorker(QObject):
    finished = Signal(bool, str)

    def __init__(self, username: str, password: str) -> None:
        super().__init__()
        self.username = username
        self.password = password

    def run(self) -> None:
        try:
            ok, message = authenticate_user(self.username, self.password)
        except Exception as exc:
            ok, message = False, f"Authentication failed: {exc}"
        self.finished.emit(ok, message)


class LoginDialog(QDialog):
    def __init__(self) -> None:
        super().__init__()
        self.authenticated_user: str | None = None
        self.expected_user = getpass.getuser()
        self._auth_thread: QThread | None = None
        self._auth_worker: AuthWorker | None = None
        self.setWindowTitle("Password Manager - Sign in")
        self.setModal(True)
        self.resize(420, 180)

        layout = QVBoxLayout(self)
        title = QLabel("Sign in to confirm your identity")
        title.setStyleSheet("font-weight: 600; font-size: 14px;")
        layout.addWidget(title)

        info = QLabel("Enter your local user name and password to continue.")
        info.setWordWrap(True)
        layout.addWidget(info)

        box = QGroupBox("User confirmation")
        form = QFormLayout(box)
        self.user_edit = QLineEdit(self.expected_user)
        self.user_edit.setPlaceholderText("User name")
        self.pass_edit = QLineEdit()
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_edit.setPlaceholderText("Password")
        form.addRow("User name:", self.user_edit)
        form.addRow("Password:", self.pass_edit)
        layout.addWidget(box)

        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setStyleSheet("color: #b42318;")
        layout.addWidget(self.status)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.reject)
        self.login_btn = QPushButton("Sign in")
        self.login_btn.setDefault(True)
        self.login_btn.clicked.connect(self._on_login)
        buttons.addWidget(self.cancel_btn)
        buttons.addWidget(self.login_btn)
        layout.addLayout(buttons)

        self.pass_edit.returnPressed.connect(self._on_login)
        self.user_edit.returnPressed.connect(self.pass_edit.setFocus)

    def _on_login(self) -> None:
        username = self.user_edit.text().strip()
        password = self.pass_edit.text()
        if not username:
            self.status.setText("Please enter a user name.")
            return
        if not password:
            self.status.setText("Please enter a password.")
            return
        if username != self.expected_user:
            self.status.setText(f"Please sign in as the current user ({self.expected_user}).")
            self.pass_edit.clear()
            self.pass_edit.setFocus()
            return

        self._set_busy(True)
        self.status.setStyleSheet("color: #555;")
        self.status.setText("Checking credentials...")

        self._auth_thread = QThread(self)
        self._auth_worker = AuthWorker(username, password)
        self._auth_worker.moveToThread(self._auth_thread)
        self._auth_thread.started.connect(self._auth_worker.run)
        self._auth_worker.finished.connect(self._on_auth_finished)
        self._auth_worker.finished.connect(self._auth_thread.quit)
        self._auth_worker.finished.connect(self._auth_worker.deleteLater)
        self._auth_thread.finished.connect(self._auth_thread.deleteLater)
        self._auth_thread.start()

    def _set_busy(self, busy: bool) -> None:
        self.user_edit.setDisabled(busy)
        self.pass_edit.setDisabled(busy)
        self.cancel_btn.setDisabled(busy)
        self.login_btn.setDisabled(busy)
        self.login_btn.setText("Checking..." if busy else "Sign in")

    def _on_auth_finished(self, ok: bool, message: str) -> None:
        self._set_busy(False)
        self.status.setStyleSheet("color: #b42318;")
        if ok:
            self.authenticated_user = self.user_edit.text().strip()
            self.accept()
        else:
            self.status.setText(message or "Authentication failed.")
            self.pass_edit.clear()
            self.pass_edit.setFocus()

    def reject(self) -> None:
        # Ignore cancel while an auth check is in progress.
        if self._auth_thread is not None and self._auth_thread.isRunning():
            return
        super().reject()

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self._auth_thread is not None and self._auth_thread.isRunning():
            event.ignore()
            return
        super().closeEvent(event)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Change the current user's system and Samba password (Qt6 GUI).")
    parser.add_argument("--check", action="store_true", help="Check that the Qt GUI can be imported and exit.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.check:
        print("Qt backend: PySide6 (Qt6)")
        return 0

    app = QApplication(sys.argv)
    app.setApplicationName("Password Manager")

    login = LoginDialog()
    if login.exec() != QDialog.DialogCode.Accepted or not login.authenticated_user:
        return 1

    username = login.authenticated_user

    window = MainWindow(username)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
