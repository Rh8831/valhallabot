"""Service layer helpers."""
from .database import init_mysql_pool, with_mysql_cursor, ensure_schema
from .tokens import (
    get_admin_token,
    rotate_admin_token,
    get_agent_record,
    get_agent_token_value,
    rotate_agent_token_value,
)
from .quotas import (
    set_agent_quota,
    set_agent_user_limit,
    set_agent_max_user_bytes,
    renew_agent_days,
    set_agent_active,
    calculate_renewal_expire_at,
)
from .settings import get_setting, get_setting_exact, set_setting, delete_setting
from .panel_tokens import (
    TokenEncryptionError,
    decrypt_panel_password,
    encrypt_panel_password,
    ensure_panel_access_token,
    ensure_panel_tokens,
)
from .backup_service import (
    get_backup_settings,
    set_backup_settings,
    perform_backup,
    start_backup_scheduler,
    stop_backup_scheduler,
)
from .agent_service import delete_agent_with_users
from .ssrf import SSRFError, validate_panel_url, SafeSession

__all__ = [
    "init_mysql_pool",
    "with_mysql_cursor",
    "ensure_schema",
    "get_admin_token",
    "rotate_admin_token",
    "get_agent_record",
    "get_agent_token_value",
    "rotate_agent_token_value",
    "set_agent_quota",
    "set_agent_user_limit",
    "set_agent_max_user_bytes",
    "renew_agent_days",
    "set_agent_active",
    "calculate_renewal_expire_at",
    "get_setting",
    "get_setting_exact",
    "set_setting",
    "delete_setting",
    "TokenEncryptionError",
    "decrypt_panel_password",
    "encrypt_panel_password",
    "ensure_panel_access_token",
    "ensure_panel_tokens",
    "get_backup_settings",
    "set_backup_settings",
    "perform_backup",
    "start_backup_scheduler",
    "stop_backup_scheduler",
    "delete_agent_with_users",
    "SSRFError",
    "validate_panel_url",
    "SafeSession",
]
