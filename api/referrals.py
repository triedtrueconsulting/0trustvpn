"""
Invite codes: a free month for both sides once the invited account pays.

The one rule everything here serves is that the link between two accounts is
temporary. This product keeps no record of who knows whom, and an invite
scheme done the ordinary way is exactly that record. So:

  invite_codes   one row per account that asked for a code: the code, and a
                 COUNT of months earned. Never which accounts earned them.
  invite_links   which account signed up with whose code. Exists from signup
                 until the reward is settled, then deleted.

The two rewards land at different times, and the refund window is why. The
friend's month is added the moment they pay, and record_refund takes it back
with the rest. The inviter's month waits until HOLD_DAYS after the payment,
when a refund is no longer possible; otherwise pay, collect both months, ask
for the money back. HOLD_DAYS is the 30-day window in terms.html section 4
plus a few days for a refund asked for on the last of them.

What this cannot stop: somebody inviting themselves. Accounts are anonymous
by design, so a second account of the same person looks like anybody else.
Each invited account still has to pay for at least one month. Operators who
find that too generous can turn the scheme off in the dashboard; links that
already exist are honoured.

Every function takes an open connection inside a write transaction, so a
reward commits together with the payment that earned it.
"""
from __future__ import annotations

import secrets
import sqlite3

import settings_store as settings

DAY = 86400
REWARD_DAYS = 30
HOLD_DAYS = 35
# A code entered at signup and never paid for stops being kept after this.
UNPAID_LINK_DAYS = 60

# The token alphabet, and deliberately not the token's length: nobody should
# be able to mistake the code they share for the credential they must not.
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CODE_LENGTH = 10

SCHEMA = """
CREATE TABLE IF NOT EXISTS invite_codes (
  code          TEXT PRIMARY KEY,
  account_id    INTEGER NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE CASCADE,
  months_earned INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS invite_links (
  account_id  INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  inviter_id  INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created_at  INTEGER NOT NULL,
  invoice_id  TEXT,              -- the payment that earned it; NULL until then
  paid_at     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_invite_links_inviter ON invite_links(inviter_id);
"""


class InviteError(ValueError):
    """The code cannot be used, with a reason fit to show the customer."""


def enabled(conn) -> bool:
    return settings.get_bool(conn, "ZTV_REFERRALS_ENABLED", True)


def normalise(code: str) -> str:
    return "".join(c for c in (code or "").upper() if c.isalnum())


def display(code: str) -> str:
    return f"{code[:5]}-{code[5:]}"


def has_paid(conn, account_id: int) -> bool:
    """Whether money ever arrived for this account, refunded or not."""
    return conn.execute(
        "SELECT 1 FROM invoices WHERE account_id = ? "
        "AND status IN ('settled', 'refunded') LIMIT 1",
        (account_id,)).fetchone() is not None


def code_for(conn, account_id: int) -> sqlite3.Row:
    """This account's code, made the first time it is asked for."""
    conn.execute(
        "INSERT OR IGNORE INTO invite_codes (code, account_id) VALUES (?, ?)",
        ("".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH)),
         account_id))
    return conn.execute("SELECT * FROM invite_codes WHERE account_id = ?",
                        (account_id,)).fetchone()


def pending(conn, account_id: int) -> int:
    """How many paid invitations are waiting out the refund window."""
    return conn.execute(
        "SELECT COUNT(*) FROM invite_links "
        "WHERE inviter_id = ? AND paid_at IS NOT NULL",
        (account_id,)).fetchone()[0]


def attach(conn, account_id: int, code: str, now: int) -> None:
    """Remember that this account came from that code. Raises InviteError."""
    if not enabled(conn):
        raise InviteError("Invite codes are not in use right now")
    row = conn.execute(
        """SELECT c.account_id FROM invite_codes c
             JOIN accounts a ON a.id = c.account_id
            WHERE c.code = ? AND a.status != 'banned'""",
        (normalise(code),)).fetchone()
    if row is None:
        raise InviteError("That invite code does not exist")
    if row["account_id"] == account_id:
        raise InviteError("That is your own invite code")
    if has_paid(conn, account_id):
        raise InviteError("An invite code only works before the first payment")
    # The latest code wins, until a payment has fixed which one earned it.
    conn.execute(
        """INSERT INTO invite_links (account_id, inviter_id, created_at)
           VALUES (?, ?, ?)
           ON CONFLICT(account_id) DO UPDATE
              SET inviter_id = excluded.inviter_id,
                  created_at = excluded.created_at
            WHERE invite_links.paid_at IS NULL""",
        (account_id, row["account_id"], now))


def _extend(conn, account_id: int, now: int) -> int:
    return conn.execute(
        """UPDATE accounts
              SET expires_at = MAX(expires_at, ?) + ?, status = 'active'
            WHERE id = ? AND status != 'banned'""",
        (now, REWARD_DAYS * DAY, account_id)).rowcount


def on_settled(conn, account_id: int, invoice_id: str, now: int) -> bool:
    """
    Add the friend's month. Call after the paid time has been credited, in
    the same transaction. The conditional UPDATE is what makes it once only.
    """
    cur = conn.execute(
        "UPDATE invite_links SET invoice_id = ?, paid_at = ? "
        "WHERE account_id = ? AND paid_at IS NULL",
        (invoice_id, now, account_id))
    return bool(cur.rowcount) and bool(_extend(conn, account_id, now))


def on_refunded(conn, account_id: int, invoice_id: str) -> int:
    """
    Cancel the reward a refunded payment earned. Returns the seconds to take
    off the friend's subscription on top of what the invoice bought.
    """
    cur = conn.execute(
        "DELETE FROM invite_links WHERE account_id = ? AND invoice_id = ?",
        (account_id, invoice_id))
    return REWARD_DAYS * DAY if cur.rowcount else 0


def settle_due(conn, now: int) -> int:
    """Give inviters the months that can no longer be refunded, and forget
    who earned them. Returns how many were given."""
    given = 0
    for link in conn.execute(
            "SELECT account_id, inviter_id FROM invite_links WHERE paid_at < ?",
            (now - HOLD_DAYS * DAY,)).fetchall():
        cur = conn.execute("DELETE FROM invite_links WHERE account_id = ?",
                           (link["account_id"],))
        if cur.rowcount and _extend(conn, link["inviter_id"], now):
            conn.execute("UPDATE invite_codes SET months_earned = months_earned + 1 "
                         "WHERE account_id = ?", (link["inviter_id"],))
            given += 1
    conn.execute(
        "DELETE FROM invite_links WHERE paid_at IS NULL AND created_at < ?",
        (now - UNPAID_LINK_DAYS * DAY,))
    return given
