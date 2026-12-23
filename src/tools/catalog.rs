use std::collections::BTreeSet;

use crate::types::{PresetId, ToolAnnotations, ToolMeta, ToolTier};

/// Total number of tools registered in the gramcp catalog.
pub const TOOL_COUNT: usize = 69;

/// Total number of logical domains in the gramcp catalog.
pub const DOMAIN_COUNT: usize = 13;

/// Ordered list of the 13 catalog domains.
pub const DOMAINS: [&str; DOMAIN_COUNT] = [
    "status_sessions",
    "chats_contacts",
    "reading_media",
    "sending_editing",
    "interactive_bots",
    "organization_folders",
    "forums",
    "groups_moderation",
    "stories",
    "stickers_boosts_calls",
    "profile_privacy",
    "business",
    "stars_gifts",
];

const fn ann(
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool,
) -> ToolAnnotations {
    ToolAnnotations {
        read_only,
        destructive,
        idempotent,
        open_world,
    }
}

#[allow(clippy::too_many_arguments)]
const fn meta(
    name: &'static str,
    domain: &'static str,
    tier: ToolTier,
    high_risk: bool,
    default_enabled: bool,
    annotations: ToolAnnotations,
    description_en: &'static str,
    description_ru: &'static str,
    estimated_tokens: u32,
) -> ToolMeta {
    ToolMeta {
        name,
        domain,
        tier,
        high_risk,
        default_enabled,
        annotations,
        description_en,
        description_ru,
        estimated_tokens,
    }
}

const READ_ANN: ToolAnnotations = ann(true, false, true, true);
const LOCAL_READ_ANN: ToolAnnotations = ann(true, false, true, false);
const ORGANIZE_ANN: ToolAnnotations = ann(false, false, true, true);
const SEND_ANN: ToolAnnotations = ann(false, false, false, true);
const SEND_IDEMP_ANN: ToolAnnotations = ann(false, false, true, true);
const MODERATE_ANN: ToolAnnotations = ann(false, false, false, true);
const MODERATE_IDEMP_ANN: ToolAnnotations = ann(false, false, true, true);
const DESTRUCTIVE_ANN: ToolAnnotations = ann(false, true, false, true);
const DESTRUCTIVE_IDEMP_ANN: ToolAnnotations = ann(false, true, true, true);
const ACCOUNT_READ_ANN: ToolAnnotations = ann(true, false, true, true);
const ACCOUNT_WRITE_ANN: ToolAnnotations = ann(false, false, true, true);
const MONEY_READ_ANN: ToolAnnotations = ann(true, false, true, true);
const MONEY_WRITE_ANN: ToolAnnotations = ann(false, false, false, true);

/// Complete static catalog of all 69 gramcp tools across 13 domains and 7 risk tiers.
pub static TOOL_CATALOG: [ToolMeta; TOOL_COUNT] = [
    // Domain 1: Status & Sessions (5)
    meta(
        "status",
        "status_sessions",
        ToolTier::Read,
        false,
        true,
        LOCAL_READ_ANN,
        "Inspect local server status, connection health, and active security settings.",
        "Проверить локальный статус сервера, состояние подключения и активные настройки безопасности.",
        110,
    ),
    meta(
        "list_accounts",
        "status_sessions",
        ToolTier::Read,
        false,
        true,
        LOCAL_READ_ANN,
        "List configured Telegram accounts, default alias, active policies, and connection status.",
        "Получить список настроенных аккаунтов Telegram, алиас по умолчанию, активные политики и статус подключения.",
        100,
    ),
    meta(
        "get_updates",
        "status_sessions",
        ToolTier::Read,
        false,
        true,
        ann(true, false, false, true),
        "Fetch recent Telegram updates, channel-specific updates (when chat is provided), or raw MTProto sync state (include_state / state_only).",
        "Получить недавние обновления Telegram, обновления канала (при передаче chat) или состояние синхронизации MTProto (include_state / state_only).",
        155,
    ),
    meta(
        "get_sessions",
        "status_sessions",
        ToolTier::Account,
        false,
        false,
        ACCOUNT_READ_ANN,
        "List active Telegram authorization sessions and connected client metadata.",
        "Получить список активных сессий авторизации Telegram и метаданных подключённых клиентов.",
        150,
    ),
    meta(
        "terminate_session",
        "status_sessions",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_IDEMP_ANN,
        "Revoke an active Telegram authorization session by session hash.",
        "Завершить активную сессию авторизации Telegram по хешу сессии.",
        130,
    ),
    // Domain 2: Chats & Contacts (7)
    meta(
        "list_chats",
        "chats_contacts",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "List Telegram dialogs or inspect specialized views by mode: dialogs, unread_summary (with forum topics), saved_dialogs, discussion_groups, or contact_requests.",
        "Получить список диалогов Telegram или специализированные выборки по режиму: dialogs, unread_summary (с темами форумов), saved_dialogs, discussion_groups или contact_requests.",
        200,
    ),
    meta(
        "search_chats",
        "chats_contacts",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Search dialogs, public channels, and contacts by title or @username.",
        "Найти диалоги, публичные каналы и контакты по названию или @username.",
        150,
    ),
    meta(
        "get_chat_info",
        "chats_contacts",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Retrieve detailed metadata, description, and participant count for a chat.",
        "Получить подробную информацию, описание и количество участников чата.",
        150,
    ),
    meta(
        "get_chat_members",
        "chats_contacts",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "List participants and roles in a group or supergroup chat.",
        "Получить список участников и их ролей в группе или супергруппе.",
        170,
    ),
    meta(
        "get_contacts",
        "chats_contacts",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "List saved Telegram contacts with user identifiers and usernames.",
        "Получить список сохранённых контактов Telegram с идентификаторами и юзернеймами.",
        140,
    ),
    meta(
        "get_user",
        "chats_contacts",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Fetch profile details and bio for a specific Telegram user.",
        "Получить данные профиля и описание конкретного пользователя Telegram.",
        130,
    ),
    meta(
        "manage_contact",
        "chats_contacts",
        ToolTier::Moderate,
        false,
        false,
        MODERATE_IDEMP_ANN,
        "Add, update, remove, block, or unblock a Telegram contact.",
        "Добавить, обновить, удалить, заблокировать или разблокировать контакт Telegram.",
        170,
    ),
    // Domain 3: Reading & Media (7)
    meta(
        "read_messages",
        "reading_media",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Read message history, forum topic/reply threads, or unread mentions/reactions with pagination and collapsed AI attribution.",
        "Прочитать историю сообщений, ветку/тему форума или непрочитанные упоминания и реакции с пагинацией и свёрнутой подписью ИИ.",
        235,
    ),
    meta(
        "search_messages",
        "reading_media",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Search messages within a chat or across non-blacklisted dialogs.",
        "Искать сообщения в конкретном чате или по разрешённым диалогам.",
        190,
    ),
    meta(
        "get_message_meta",
        "reading_media",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Inspect message metadata by mode: summary (entities, replies, forwards, reactions, fact_check), link, read_participants, outbox_read_date, reactions, fact_check, or discussion.",
        "Получить метаданные сообщения по режиму: summary, link, read_participants, outbox_read_date, reactions, fact_check или discussion.",
        190,
    ),
    meta(
        "get_media",
        "reading_media",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Fetch message media or a peer profile photo inline as base64 in memory by default, or download it into the configured sandboxed inbox directory when save_path is provided.",
        "Получить медиавложение сообщения или фото профиля в памяти (base64) по умолчанию или скачать его в изолированную директорию inbox_dir при передаче save_path.",
        195,
    ),
    meta(
        "get_web_preview",
        "reading_media",
        ToolTier::Send,
        false,
        false,
        SEND_ANN,
        "Resolve a Telegram web link preview. Telegram's servers fetch the supplied URL, so any data embedded in it leaves the account (Send tier; disabled by default; blocked while sending is paused).",
        "Получить предпросмотр ссылки через Telegram. Серверы Telegram запрашивают переданный URL, поэтому любые данные внутри него покидают аккаунт (уровень Send; отключено по умолчанию; блокируется при приостановленной отправке).",
        140,
    ),
    meta(
        "transcribe_audio",
        "reading_media",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Transcribe a Telegram voice or video note message, poll transcription status, or rate transcription quality.",
        "Расшифровать голосовое сообщение или видеосообщение Telegram, проверить статус расшифровки или оценить её качество.",
        160,
    ),
    meta(
        "translate_message",
        "reading_media",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Translate specific messages in a chat or a raw text string into a target language using Telegram translation.",
        "Перевести указанные сообщения чата или произвольный текст на целевой язык средствами Telegram.",
        155,
    ),
    // Domain 4: Sending & Editing (10)
    meta(
        "send_message",
        "sending_editing",
        ToolTier::Send,
        false,
        true,
        SEND_ANN,
        "Send or schedule a formatted text message to a whitelisted Telegram destination.",
        "Отправить или запланировать форматированное текстовое сообщение в разрешённый чат Telegram.",
        215,
    ),
    meta(
        "send_media",
        "sending_editing",
        ToolTier::Send,
        false,
        true,
        SEND_ANN,
        "Upload and send or schedule media from the sandboxed outbox directory (photo, document, voice, video_note, album) or an existing sticker.",
        "Загрузить и отправить или запланировать медиа из изолированной исходящей директории (photo, document, voice, video_note, album) или существующий стикер.",
        235,
    ),
    meta(
        "create_upload_link",
        "sending_editing",
        ToolTier::Send,
        false,
        true,
        ann(false, false, false, false),
        "Create a short-lived link for uploading files into the outbox over HTTP, so a remote client can send them.",
        "Создать короткоживущую ссылку для загрузки файлов в исходящую директорию по HTTP, чтобы их мог отправить удалённый клиент.",
        90,
    ),
    meta(
        "send_structured",
        "sending_editing",
        ToolTier::Send,
        false,
        true,
        SEND_ANN,
        "Send a poll, dice, location, contact, or venue message to a destination chat.",
        "Отправить опрос, кубик, геолокацию, контакт или место в целевой чат.",
        230,
    ),
    meta(
        "edit_message",
        "sending_editing",
        ToolTier::Send,
        false,
        true,
        SEND_IDEMP_ANN,
        "Edit the text or entities of an existing outgoing message.",
        "Редактировать текст или форматирование существующего исходящего сообщения.",
        180,
    ),
    meta(
        "forward_messages",
        "sending_editing",
        ToolTier::Send,
        false,
        true,
        SEND_ANN,
        "Forward messages from a non-blacklisted source chat to a whitelisted destination chat.",
        "Переслать сообщения из разрешённого исходного чата в разрешённый целевой чат.",
        190,
    ),
    meta(
        "send_typing",
        "sending_editing",
        ToolTier::Send,
        false,
        true,
        SEND_IDEMP_ANN,
        "Broadcast a temporary typing or upload chat action indicator.",
        "Отправить временный индикатор набора текста или загрузки файла в чат.",
        100,
    ),
    meta(
        "get_drafts",
        "sending_editing",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "List saved message drafts across non-blacklisted chats, or fetch scheduled messages for a chat when scheduled=true.",
        "Получить список сохранённых черновиков сообщений по разрешённым чатам или отложенные сообщения чата при scheduled=true.",
        135,
    ),
    meta(
        "manage_draft",
        "sending_editing",
        ToolTier::Send,
        false,
        true,
        SEND_IDEMP_ANN,
        "Save or clear a cloud message draft in a destination chat.",
        "Сохранить или очистить облачный черновик сообщения в целевом чате.",
        140,
    ),
    meta(
        "delete_messages",
        "sending_editing",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_IDEMP_ANN,
        "Delete sent or scheduled messages from a chat, subject to safe_delete_only ownership and TTL window checks.",
        "Удалить отправленные или отложенные сообщения из чата с проверкой принадлежности и окна безопасности safe_delete_only.",
        175,
    ),
    // Domain 5: Interactive & Bots (8)
    meta(
        "send_reaction",
        "interactive_bots",
        ToolTier::Send,
        false,
        true,
        SEND_IDEMP_ANN,
        "Add, update, or clear an emoji reaction on a message.",
        "Поставить, изменить или снять эмодзи-реакцию на сообщении.",
        130,
    ),
    meta(
        "get_reaction_catalog",
        "interactive_bots",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "List available reactions for a chat or account-wide top/recent reactions by mode (available, top, recent).",
        "Получить список доступных реакций чата или популярных/недавних реакций аккаунта по режиму (available, top, recent).",
        150,
    ),
    meta(
        "get_poll",
        "interactive_bots",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Inspect poll options, vote counts, closure state, and optionally individual public poll voters.",
        "Получить варианты ответа, счётчики голосов, статус опроса и опционально список проголосовавших в публичном опросе.",
        160,
    ),
    meta(
        "poll_action",
        "interactive_bots",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_ANN,
        "Vote in, retract a vote from, or stop an active Telegram poll.",
        "Проголосовать, отозвать голос или остановить активный опрос Telegram.",
        150,
    ),
    meta(
        "transform_message",
        "interactive_bots",
        ToolTier::Read,
        false,
        true,
        LOCAL_READ_ANN,
        "Preview Markdown/HTML parsing, UTF-16 entities, or signature layout without sending.",
        "Выполнить предпросмотр разбора Markdown/HTML, UTF-16 сущностей и подписи без отправки.",
        120,
    ),
    meta(
        "inline_query",
        "interactive_bots",
        ToolTier::Send,
        false,
        true,
        SEND_ANN,
        "Query an inline bot and inspect returned result cards. The query text and your user id are sent to the bot's owner, so the bot must be a whitelisted destination (Send tier).",
        "Выполнить запрос к inline-боту и просмотреть карточки результатов. Текст запроса и ваш user id передаются владельцу бота, поэтому бот должен быть в списке разрешённых получателей (уровень Send).",
        160,
    ),
    meta(
        "inline_query_send",
        "interactive_bots",
        ToolTier::Send,
        false,
        true,
        SEND_ANN,
        "Send a selected inline bot query result to a whitelisted destination chat.",
        "Отправить выбранный результат inline-бота в разрешённый целевой чат.",
        180,
    ),
    meta(
        "press_button",
        "interactive_bots",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_ANN,
        "Trigger a bot inline keyboard callback button (high impact; may execute bot state mutations).",
        "Нажать callback-кнопку inline-клавиатуры бота (высокий риск; может менять состояние у бота).",
        150,
    ),
    // Domain 6: Organization & Folders (6)
    meta(
        "organize_chat",
        "organization_folders",
        ToolTier::Organize,
        false,
        true,
        ORGANIZE_ANN,
        "Archive, unarchive, mute, unmute, pin, unpin, or mark a chat as unread.",
        "Архивировать, разархивировать, заглушить, включить уведомления, закрепить, открепить или пометить чат как непрочитанный.",
        155,
    ),
    meta(
        "mark_as_read",
        "organization_folders",
        ToolTier::Send,
        false,
        true,
        SEND_IDEMP_ANN,
        "Send a read acknowledgement up to a message ID (visible as read receipt to peers).",
        "Отправить подтверждение прочтения до указанного ID сообщения (видно собеседникам).",
        120,
    ),
    meta(
        "pin_message",
        "organization_folders",
        ToolTier::Send,
        false,
        true,
        SEND_IDEMP_ANN,
        "Pin or unpin a message in a destination chat, optionally notifying participants.",
        "Закрепить или открепить сообщение в целевом чате с опциональным уведомлением.",
        150,
    ),
    meta(
        "get_folders",
        "organization_folders",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "List configured Telegram chat folders and filter rules, optionally including Telegram's suggested folders.",
        "Получить список настроенных папок чатов Telegram и их правил фильтрации, опционально включая предложенные папки.",
        140,
    ),
    meta(
        "save_folder",
        "organization_folders",
        ToolTier::Organize,
        false,
        true,
        ORGANIZE_ANN,
        "Create or update a Telegram chat folder, reorder folders (action=reorder), or toggle folder tags (action=toggle_tags).",
        "Создать или обновить папку чатов Telegram, изменить порядок папок (action=reorder) или переключить теги папок (action=toggle_tags).",
        180,
    ),
    meta(
        "delete_folder",
        "organization_folders",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_IDEMP_ANN,
        "Delete an existing Telegram chat folder filter by folder ID.",
        "Удалить существующую папку чатов Telegram по её идентификатору.",
        130,
    ),
    // Domain 7: Forums (3)
    meta(
        "list_topics",
        "forums",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "List forum topics inside a supergroup forum chat.",
        "Получить список тем форума в супергруппе с включёнными топиками.",
        150,
    ),
    meta(
        "manage_topic",
        "forums",
        ToolTier::Moderate,
        false,
        false,
        MODERATE_IDEMP_ANN,
        "Create, rename, close, reopen, pin, or unpin a forum topic.",
        "Создать, переименовать, закрыть, переоткрыть, закрепить или открепить тему форума.",
        170,
    ),
    meta(
        "delete_topic",
        "forums",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_IDEMP_ANN,
        "Permanently delete a forum topic and its message history.",
        "Безвозвратно удалить тему форума и всю историю её сообщений.",
        140,
    ),
    // Domain 8: Groups & Moderation (8)
    meta(
        "get_chat_admin",
        "groups_moderation",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Inspect chat administration data by mode: admin_log, invite_links (active or revoked), stats (broadcast/megagroup statistics), or my_role (caller role and rights).",
        "Просмотреть данные администрирования чата по режиму: admin_log (журнал действий), invite_links (активные или отозванные ссылки), stats (статистика чата) или my_role (роль и права аккаунта).",
        180,
    ),
    meta(
        "join_or_create_chat",
        "groups_moderation",
        ToolTier::Moderate,
        false,
        false,
        MODERATE_ANN,
        "Join an existing public/invite chat or create a new group or channel.",
        "Вступить в существующий чат по юзернейму/ссылке или создать новую группу или канал.",
        180,
    ),
    meta(
        "leave_chat",
        "groups_moderation",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_IDEMP_ANN,
        "Leave a group, supergroup, or channel chat.",
        "Покинуть группу, супергруппу или канал.",
        120,
    ),
    meta(
        "edit_chat_settings",
        "groups_moderation",
        ToolTier::Moderate,
        false,
        false,
        MODERATE_IDEMP_ANN,
        "Modify chat title, description, photo, slow mode, or default member permissions.",
        "Изменить название, описание, фото, медленный режим или права участников по умолчанию.",
        200,
    ),
    meta(
        "moderate_member",
        "groups_moderation",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_ANN,
        "Ban, unban, restrict, or promote a member in a group or channel.",
        "Заблокировать, разблокировать, ограничить или повысить участника в группе или канале.",
        200,
    ),
    meta(
        "manage_invite_link",
        "groups_moderation",
        ToolTier::Moderate,
        false,
        false,
        MODERATE_ANN,
        "Create a new chat invite link (with optional expiry, usage_limit, request_needed, and title) or revoke an existing invite link.",
        "Создать новую пригласительную ссылку чата (со сроком действия, лимитом использований, одобрением заявок и названием) или отозвать существующую ссылку.",
        180,
    ),
    meta(
        "manage_fact_check",
        "groups_moderation",
        ToolTier::Moderate,
        false,
        false,
        MODERATE_IDEMP_ANN,
        "Attach, edit, or remove a channel fact-check note on a message.",
        "Добавить, изменить или удалить заметку проверки фактов на сообщении канала.",
        150,
    ),
    meta(
        "report_content",
        "groups_moderation",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_ANN,
        "Submit a spam or abuse report to Telegram moderators for a peer or messages.",
        "Отправить жалобу модераторам Telegram на спам или нарушение для чата или сообщений.",
        150,
    ),
    // Domain 9: Stories (4)
    meta(
        "get_stories",
        "stories",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Read stories by mode: your feed, one user's or channel's stories, specific IDs, the archive, view data, or a story link.",
        "Прочитать истории по режиму: лента, истории пользователя или канала, конкретные ID, архив, данные о просмотрах или ссылка на историю.",
        150,
    ),
    meta(
        "interact_story",
        "stories",
        ToolTier::Send,
        false,
        true,
        SEND_IDEMP_ANN,
        "Mark stories as viewed, react to a story, or turn on stealth mode to hide your views.",
        "Отметить истории как просмотренные, поставить реакцию на историю или включить режим инкогнито, чтобы скрыть просмотры.",
        130,
    ),
    meta(
        "publish_story",
        "stories",
        ToolTier::Send,
        true,
        false,
        SEND_ANN,
        "Publish a new story visible to configured audiences (high-risk broadcast action).",
        "Опубликовать новую историю для выбранной аудитории (действие с высоким риском охвата).",
        190,
    ),
    meta(
        "delete_stories",
        "stories",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_IDEMP_ANN,
        "Delete one or more published stories by story ID.",
        "Удалить одну или несколько опубликованных историй по их идентификаторам.",
        130,
    ),
    // Domain 10: Stickers, Boosts, Calls (3)
    meta(
        "get_stickers",
        "stickers_boosts_calls",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "List installed or recently used stickers, fetch a sticker pack by name, or search sticker packs.",
        "Получить установленные или недавние стикеры, набор стикеров по имени или найти наборы по запросу.",
        140,
    ),
    meta(
        "get_boosts",
        "stickers_boosts_calls",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Inspect your own boosts, a chat's boost level and progress, or the list of a chat's boosters.",
        "Просмотреть свои бусты, уровень и прогресс бустов чата или список тех, кто бустит чат.",
        130,
    ),
    meta(
        "get_group_call",
        "stickers_boosts_calls",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Inspect metadata and participant list for an active group call or voice chat.",
        "Получить метаданные и список участников активного группового звонка или голосового чата.",
        140,
    ),
    // Domain 11: Profile & Privacy (3)
    meta(
        "get_account_settings",
        "profile_privacy",
        ToolTier::Account,
        false,
        false,
        ACCOUNT_READ_ANN,
        "Read account settings or profile music by mode: global_privacy, emoji_statuses (default status list), paid_reaction_privacy, or saved_music.",
        "Прочитать настройки аккаунта или сохранённую музыку профиля по режиму: global_privacy, emoji_statuses (доступные эмодзи-статусы), paid_reaction_privacy или saved_music.",
        160,
    ),
    meta(
        "update_profile",
        "profile_privacy",
        ToolTier::Account,
        true,
        false,
        ACCOUNT_WRITE_ANN,
        "Update account profile and appearance: profile (name/bio), set_photo, delete_photo, birthday, color, personal_channel, emoji_status, clear_emoji_statuses, or default_reaction.",
        "Обновить профиль и оформление аккаунта: profile (имя/био), set_photo, delete_photo, birthday, color, personal_channel, emoji_status, clear_emoji_statuses или default_reaction.",
        170,
    ),
    meta(
        "update_privacy",
        "profile_privacy",
        ToolTier::Account,
        true,
        false,
        ACCOUNT_WRITE_ANN,
        "Update Telegram privacy settings and global notification preferences.",
        "Обновить настройки приватности Telegram и глобальные параметры уведомлений.",
        170,
    ),
    // Domain 12: Business (3)
    meta(
        "get_business",
        "business",
        ToolTier::Read,
        false,
        true,
        READ_ANN,
        "Inspect Telegram Business shortcuts and chat links by mode: quick_replies, quick_reply_messages, chat_links, or resolve_link.",
        "Просмотреть быстрые ответы и бизнес-ссылки Telegram Business по режиму: quick_replies, quick_reply_messages, chat_links или resolve_link.",
        150,
    ),
    meta(
        "manage_business",
        "business",
        ToolTier::Account,
        true,
        false,
        ACCOUNT_WRITE_ANN,
        "Configure Telegram Business greeting/away messages, quick replies, or business links.",
        "Настроить приветственные и автоответы, быстрые ответы или бизнес-ссылки Telegram Business.",
        190,
    ),
    meta(
        "delete_business_link",
        "business",
        ToolTier::Destructive,
        true,
        false,
        DESTRUCTIVE_IDEMP_ANN,
        "Delete an existing Telegram Business chat link.",
        "Удалить существующую ссылку чата Telegram Business.",
        120,
    ),
    // Domain 13: Stars & Gifts (2)
    meta(
        "get_stars",
        "stars_gifts",
        ToolTier::Money,
        false,
        false,
        MONEY_READ_ANN,
        "Read Telegram Stars balance, transaction history, and received gifts.",
        "Проверить баланс Telegram Stars, историю транзакций и полученные подарки.",
        160,
    ),
    meta(
        "stars_action",
        "stars_gifts",
        ToolTier::Money,
        true,
        false,
        MONEY_WRITE_ANN,
        "Send paid Star gifts, convert gifts, or perform Stars financial actions.",
        "Отправлять платные подарки за Stars, конвертировать подарки или выполнять финансовые операции со Stars.",
        190,
    ),
];

/// Returns the complete static slice of all 69 catalog tools.
pub fn all_tools() -> &'static [ToolMeta] {
    &TOOL_CATALOG
}

/// Finds a tool definition by its exact registered name.
pub fn find_tool(name: &str) -> Option<&'static ToolMeta> {
    TOOL_CATALOG.iter().find(|tool| tool.name == name)
}

/// Returns the ordered list of all 13 tool domains.
pub fn domain_names() -> Vec<&'static str> {
    DOMAINS.to_vec()
}

/// Returns all tools belonging to the specified domain.
pub fn tools_in_domain(domain: &str) -> Vec<&'static ToolMeta> {
    TOOL_CATALOG
        .iter()
        .filter(|tool| tool.domain == domain)
        .collect()
}

/// Returns all tools belonging to the specified risk tier.
pub fn tools_in_tier(tier: ToolTier) -> Vec<&'static ToolMeta> {
    TOOL_CATALOG
        .iter()
        .filter(|tool| tool.tier == tier)
        .collect()
}

/// Returns the default set of enabled tool names (`Read`, `Organize`, and `Send` except `get_web_preview` and `publish_story`).
pub fn default_enabled_tools() -> BTreeSet<String> {
    TOOL_CATALOG
        .iter()
        .filter(|tool| tool.default_enabled)
        .map(|tool| tool.name.to_string())
        .collect()
}

const CORE_PRESET_TOOLS: [&str; 16] = [
    "status",
    "list_accounts",
    "list_chats",
    "search_chats",
    "get_chat_info",
    "get_user",
    "read_messages",
    "search_messages",
    "get_media",
    "send_message",
    "send_media",
    "create_upload_link",
    "edit_message",
    "forward_messages",
    "send_reaction",
    "mark_as_read",
];

/// Returns the set of tool names activated by the given capability preset.
pub fn tools_for_preset(preset: PresetId) -> BTreeSet<String> {
    TOOL_CATALOG
        .iter()
        .filter(|tool| match preset {
            PresetId::Core => CORE_PRESET_TOOLS.contains(&tool.name),
            PresetId::ReadOnly => tool.tier == ToolTier::Read && tool.default_enabled,
            PresetId::Daily => {
                matches!(
                    tool.tier,
                    ToolTier::Read | ToolTier::Organize | ToolTier::Send
                ) && tool.default_enabled
                    && !tool.high_risk
            }
            PresetId::Standard => tool.default_enabled,
            PresetId::Admin => matches!(
                tool.tier,
                ToolTier::Read
                    | ToolTier::Organize
                    | ToolTier::Send
                    | ToolTier::Moderate
                    | ToolTier::Destructive
            ),
            PresetId::Full => true,
        })
        .map(|tool| tool.name.to_string())
        .collect()
}

/// Sums the estimated prompt token footprint for the given enabled tool set.
pub fn total_estimated_tokens(tool_names: &BTreeSet<String>) -> u32 {
    TOOL_CATALOG
        .iter()
        .filter(|tool| tool_names.contains(tool.name))
        .map(crate::tools::guidance::estimated_tokens)
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_action_is_destructive_high_risk_and_excluded_from_default_presets() {
        let meta = find_tool("poll_action").expect("poll_action exists");
        assert_eq!(meta.tier, ToolTier::Destructive);
        assert!(meta.high_risk);
        assert!(!meta.default_enabled);
        assert!(meta.annotations.destructive);
        assert!(!meta.annotations.read_only);

        assert!(!default_enabled_tools().contains("poll_action"));
        assert!(!tools_for_preset(PresetId::Core).contains("poll_action"));
        assert!(!tools_for_preset(PresetId::ReadOnly).contains("poll_action"));
        assert!(!tools_for_preset(PresetId::Daily).contains("poll_action"));
        assert!(!tools_for_preset(PresetId::Standard).contains("poll_action"));
        assert!(tools_for_preset(PresetId::Admin).contains("poll_action"));
        assert!(tools_for_preset(PresetId::Full).contains("poll_action"));
    }
}
