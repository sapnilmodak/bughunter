"""Enterprise identity: TOTP MFA, SCIM tokens/groups, SAML request and replay state.

Revision ID: 066_identity_mfa_scim
Revises: 065
Create Date: 2026-11-26

New tables only; existing accounts and logins are unaffected until an administrator
turns a feature on or a user enrols. Downgrade drops the tables, discarding MFA
enrolments and SCIM tokens/groups (provisioned user accounts stay).
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "066_identity_mfa_scim"
down_revision = "065"
branch_labels = None
depends_on = None


def _time(name: str, **kwargs) -> sa.Column:
    return sa.Column(name, sa.Float(precision=53), **kwargs)


def _tables():
    text = sa.Text
    return {
        "identity_mfa": [
            sa.Column("user_id", text(), primary_key=True),
            sa.Column("secret_enc", text(), nullable=False),
            sa.Column("enabled", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("last_used_step", sa.BigInteger(), nullable=False, server_default="0"),
            _time("created_at"), _time("enabled_at"),
        ],
        "identity_mfa_recovery": [
            sa.Column("user_id", text(), primary_key=True),
            sa.Column("code_hash", text(), primary_key=True),
            _time("created_at"),
        ],
        "identity_settings": [
            sa.Column("setting_key", text(), primary_key=True),
            sa.Column("setting_value", text(), nullable=False),
            sa.Column("updated_by", text()), _time("updated_at"),
        ],
        "identity_scim_tokens": [
            sa.Column("token_id", text(), primary_key=True),
            sa.Column("name", text(), nullable=False),
            sa.Column("token_hash", text(), nullable=False, unique=True),
            sa.Column("created_by", text()), _time("created_at"), _time("revoked_at"), _time("last_used_at"),
        ],
        "identity_scim_groups": [
            sa.Column("group_id", text(), primary_key=True),
            sa.Column("display_name", text(), nullable=False, unique=True),
            sa.Column("external_id", text()), _time("created_at"), _time("updated_at"),
        ],
        "identity_scim_group_members": [
            sa.Column("group_id", text(), primary_key=True),
            sa.Column("user_id", text(), primary_key=True),
        ],
        "identity_saml_requests": [
            sa.Column("request_id", text(), primary_key=True), _time("expires_at", nullable=False),
        ],
        "identity_saml_assertions": [
            sa.Column("assertion_id", text(), primary_key=True), _time("expires_at", nullable=False),
        ],
    }


def upgrade():
    existing = set(inspect(op.get_bind()).get_table_names())
    for name, columns in _tables().items():
        if name not in existing:
            op.create_table(name, *columns)


def downgrade():
    existing = set(inspect(op.get_bind()).get_table_names())
    for name in reversed(list(_tables())):
        if name in existing:
            op.drop_table(name)
