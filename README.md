# Password Manager (Qt6 / PySide6)

Small Python Qt6 desktop app for managing Linux and Samba passwords.

- Regular users can change their own password.
- Users in the `wheel` group (admins) can also set passwords for other non-wheel users.

## Requirements

- Python 3.10+
- PySide6 (Qt6)
- System tools:
  - `passwd` (usually preinstalled)
  - `smbpasswd` (optional, for Samba password changes)

### Install dependencies

With pip (user install):

```bash
python3 -m pip install --user PySide6
```

On Debian/Ubuntu:

```bash
sudo apt install python3-pyside6.qtwidgets samba-common-bin
```

On Fedora:

```bash
sudo dnf install python3-pyside6 samba-common-tools
```

## Run

```bash
python3 password_manager.py
```

At startup the app shows a sign-in dialog and asks for the current user's name and password before opening the password management window.

Optional check (verifies Qt imports):

```bash
python3 password_manager.py --check
```

## Notes

- At launch, the app asks for the user name and password and verifies them before showing the main window.
- Regular users can manage only their own account.
- If the signed-in user is in the `wheel` group, the app allows selecting and managing other **non-wheel** users (users with fewer rights). Wheel/root admin accounts are not targetable.
- For your own account, the current password is required (normal `passwd` / `smbpasswd` behavior).
- For admin changes to another user, the app asks for **your** admin password and uses `sudo` to set the new password (the target user's current password is not required). This requires sudo permission to run `passwd`/`smbpasswd`.
- If the Samba account does not exist yet, an administrator may need to create it first, e.g.:

```bash
sudo smbpasswd -a <username>
```

- Passwords are passed to the system tools via process input and are not stored by the app.
- On systems missing `libgthread-2.0.so.0` but providing `libglib-2.0.so.0`, the app creates a local user-cache shim and restarts itself so Qt6/PySide6 can load.

# AI test project
