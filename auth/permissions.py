"""Central permission catalog and default role grants.

The service keeps its own ``Permission`` enum for call sites, but auth owns the
catalog and the persisted role grants. Names are two-part ``domain.action``;
object-level points keep the ``owner`` infix. Platform accounts use their own
roles (``PLATFORM_ROLES``) and never enter ``KNOWN_ROLES``.
"""

from enum import StrEnum


class Permission(StrEnum):
    """Every permission point known to the platform."""

    # member domain
    comment_create = "member.comment_create"
    avatar_update = "member.avatar_update"
    # content domain
    content_create = "content.create"
    content_comment_create = "content.comment_create"
    content_like = "content.like"
    content_forward = "content.forward"
    interaction_favorite = "interaction.favorite"
    interaction_history = "interaction.history"
    notification_read = "notification.read"
    notification_manage = "notification.manage"
    # boards domain
    boards_create_application = "boards.create_application"
    boards_review_application = "boards.review_application"
    boards_manage = "boards.manage"
    # articles domain
    articles_publish = "articles.publish"
    articles_review = "articles.review"
    articles_category_manage = "articles.category_manage"
    # columns domain
    columns_application_create = "columns.application_create"
    columns_application_review = "columns.application_review"
    columns_publish = "columns.publish"
    # files domain
    files_upload = "files.upload"
    files_download = "files.download"
    files_review = "files.review"
    # projects domain
    projects_application_create = "projects.application_create"
    projects_application_review = "projects.application_review"
    projects_create = "projects.create"
    projects_review = "projects.review"
    # admin domain
    admin_dashboard = "admin.dashboard"
    admin_reports_view = "admin.reports_view"
    admin_users_manage = "admin.users_manage"
    admin_users_review = "admin.users_review"
    admin_content_review = "admin.content_review"
    admin_moderation_manage = "admin.moderation_manage"
    admin_analytics_view = "admin.analytics_view"
    admin_events_manage = "admin.events_manage"
    admin_bot_panel = "admin.bot_panel"
    # object-level points
    article_owner_publish = "article.owner_publish"
    article_owner_comment_delete = "article.owner_comment_delete"
    column_owner_publish = "column.owner_publish"
    board_owner_manage = "board.owner_manage"
    content_owner_delete = "content.owner_delete"
    file_owner_delete = "file.owner_delete"
    file_owner_update = "file.owner_update"
    project_owner_update = "project.owner_update"
    # bot dashboard scopes
    bot_dashboard_bot = "bot.dashboard.bot"
    bot_dashboard_provider = "bot.dashboard.provider"
    bot_dashboard_persona = "bot.dashboard.persona"
    bot_dashboard_im = "bot.dashboard.im"
    bot_dashboard_config = "bot.dashboard.config"
    bot_dashboard_chat = "bot.dashboard.chat"
    bot_dashboard_data = "bot.dashboard.data"
    bot_dashboard_file = "bot.dashboard.file"
    bot_dashboard_plugin = "bot.dashboard.plugin"
    bot_dashboard_mcp = "bot.dashboard.mcp"
    bot_dashboard_skill = "bot.dashboard.skill"
    bot_dashboard_system = "bot.dashboard.system"
    bot_dashboard_tool = "bot.dashboard.tool"
    bot_dashboard_kb = "bot.dashboard.kb"
    bot_dashboard_chat_admin = "bot.dashboard.chat.admin"
    # bot message-side points
    bot_command_member = "bot.command.member"
    bot_command_admin = "bot.command.admin"
    bot_tool_member = "bot.tool.member"
    bot_tool_admin = "bot.tool.admin"
    # platform account management
    platform_account_read = "platform.account.read"
    platform_account_manage = "platform.account.manage"
    # permission administration
    auth_permission_read = "auth.permission.read"
    auth_permission_grant = "auth.permission.grant"


PLATFORM_ROLES = frozenset({"platform:member", "platform:admin"})

ALL_PERMISSIONS = frozenset(item.value for item in Permission)

BOT_DASHBOARD_PERMISSIONS = frozenset(
    point for point in ALL_PERMISSIONS if point.startswith("bot.dashboard.")
)

_BOT_MEMBER_PERMISSIONS = frozenset(
    {
        Permission.bot_command_member.value,
        Permission.bot_tool_member.value,
    }
)

_BOT_MESSAGE_PERMISSIONS = _BOT_MEMBER_PERMISSIONS | frozenset(
    {
        Permission.bot_command_admin.value,
        Permission.bot_tool_admin.value,
    }
)

#: Service-side defaults, moved verbatim from
#: ``LKM-service/app/modules/rbac/permissions.py``.
_SERVICE_DEFAULTS: dict[str, tuple[str, ...]] = {
    "local:member": (Permission.avatar_update.value,),
    "normal:member": (
        Permission.comment_create.value,
        Permission.avatar_update.value,
        Permission.content_create.value,
        Permission.content_comment_create.value,
        Permission.content_like.value,
        Permission.content_forward.value,
        Permission.boards_create_application.value,
        Permission.columns_application_create.value,
        Permission.files_upload.value,
        Permission.files_download.value,
        Permission.interaction_favorite.value,
        Permission.interaction_history.value,
        Permission.notification_read.value,
        Permission.notification_manage.value,
        Permission.projects_application_create.value,
    ),
    "normal:columnist": (
        Permission.comment_create.value,
        Permission.avatar_update.value,
        Permission.content_create.value,
        Permission.content_comment_create.value,
        Permission.content_like.value,
        Permission.content_forward.value,
        Permission.boards_create_application.value,
        Permission.columns_application_create.value,
        Permission.columns_publish.value,
        Permission.files_upload.value,
        Permission.files_download.value,
        Permission.interaction_favorite.value,
        Permission.interaction_history.value,
        Permission.notification_read.value,
        Permission.notification_manage.value,
        Permission.projects_application_create.value,
    ),
    "normal:author": (
        Permission.comment_create.value,
        Permission.avatar_update.value,
        Permission.content_create.value,
        Permission.content_comment_create.value,
        Permission.content_like.value,
        Permission.content_forward.value,
        Permission.boards_create_application.value,
        Permission.columns_application_create.value,
        Permission.columns_publish.value,
        Permission.files_upload.value,
        Permission.files_download.value,
        Permission.projects_application_create.value,
        Permission.projects_create.value,
        Permission.interaction_favorite.value,
        Permission.interaction_history.value,
        Permission.notification_read.value,
        Permission.notification_manage.value,
    ),
    "admin:incubated_member": (
        Permission.comment_create.value,
        Permission.avatar_update.value,
        Permission.content_create.value,
        Permission.content_comment_create.value,
        Permission.content_like.value,
        Permission.content_forward.value,
        Permission.boards_create_application.value,
        Permission.columns_application_create.value,
        Permission.files_upload.value,
        Permission.files_download.value,
        Permission.interaction_favorite.value,
        Permission.interaction_history.value,
        Permission.notification_read.value,
        Permission.notification_manage.value,
        Permission.projects_application_create.value,
    ),
    "admin:org_member": (
        Permission.comment_create.value,
        Permission.avatar_update.value,
        Permission.content_create.value,
        Permission.content_comment_create.value,
        Permission.content_like.value,
        Permission.content_forward.value,
        Permission.boards_create_application.value,
        Permission.columns_application_create.value,
        Permission.files_upload.value,
        Permission.files_download.value,
        Permission.projects_application_create.value,
        Permission.interaction_favorite.value,
        Permission.interaction_history.value,
        Permission.notification_read.value,
        Permission.notification_manage.value,
        Permission.admin_dashboard.value,
        Permission.admin_reports_view.value,
    ),
    "admin:content_reviewer": (Permission.articles_review.value,),
    "admin:content_publisher": (Permission.articles_publish.value,),
}


def _admin_extra() -> tuple[str, ...]:
    return tuple(
        sorted(
            BOT_DASHBOARD_PERMISSIONS
            | {
                Permission.platform_account_read.value,
                Permission.platform_account_manage.value,
            }
        )
    )


def _build_default_grants() -> dict[str, tuple[str, ...]]:
    grants: dict[str, tuple[str, ...]] = {}
    extra = _admin_extra()
    for role, points in _SERVICE_DEFAULTS.items():
        merged = set(points)
        if role.startswith("admin:"):
            merged.update(extra)
        if role == "admin:org_member":
            merged.update(_BOT_MEMBER_PERMISSIONS)
        grants[role] = tuple(sorted(merged))
    grants["admin:super_admin"] = tuple(sorted(ALL_PERMISSIONS))
    grants["platform:member"] = tuple(sorted(_BOT_MEMBER_PERMISSIONS))
    grants["platform:admin"] = tuple(sorted(_BOT_MESSAGE_PERMISSIONS))
    return grants


DEFAULT_GRANTS: dict[str, tuple[str, ...]] = _build_default_grants()
