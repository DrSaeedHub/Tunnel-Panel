package i18n

// Russian interface language: the Telegram notifications settings, the API base
// URL validation, the interface language setting, and what the notifier says
// when a message is sent or refused.
func init() {
	registerRussian(map[string]string{
		// internal/settings/definition.go: the notifications category
		"Enable Telegram notifications": "Включить уведомления Telegram",
		"Send a Telegram message when a monitored tunnel, a forwarding destination " +
			"or a traffic limit changes state. The panel talks to the Telegram Bot API directly over " +
			"HTTPS; nothing else is contacted.": "Отправлять сообщение в Telegram, когда меняется состояние отслеживаемого туннеля, назначения пересылки или лимита трафика. Панель обращается к API бота Telegram напрямую по HTTPS и ни к чему другому не подключается.",
		"Bot token": "Токен бота",
		"The token BotFather gave for the bot. It is write-only: the panel never " +
			"shows it again after it is saved. Leave the field empty to keep the current token.": "Токен, выданный BotFather для бота. Только для записи: после сохранения панель больше его не показывает. Оставьте поле пустым, чтобы сохранить текущий токен.",
		"Chat id": "ID чата",
		"The chat, channel or group the messages go to. Send one message to the chat " +
			"first so the bot is able to reach it.": "Чат, канал или группа, куда идут сообщения. Сначала отправьте одно сообщение в этот чат, чтобы бот смог до него дотянуться.",
		"API base URL": "Базовый URL API",
		"Base URL of the Telegram Bot API. It must be an https URL on a public host; " +
			"a private or loopback address is refused. Change it only to use a local Bot API server.": "Базовый URL API бота Telegram. Должен быть https-адресом на публичном хосте; приватный или loopback-адрес отклоняется. Меняйте его только для использования локального сервера Bot API.",
		"Message template": "Шаблон сообщения",
		"Plain-text message. Placeholders: {event}, {tunnel}, {interface}, {state}, " +
			"{from}, {to}, {reason}, {detail}, {scope}, {used}, {limit}, {time}.": "Текстовое сообщение. Заполнители: {event}, {tunnel}, {interface}, {state}, {from}, {to}, {reason}, {detail}, {scope}, {used}, {limit}, {time}.",
		"Notify when a tunnel goes Down": "Уведомлять, когда туннель переходит в Down",
		"Send a message when the monitor marks a tunnel Down.": "Отправлять сообщение, когда монитор помечает туннель как Down.",
		"Notify when a tunnel recovers": "Уведомлять о восстановлении туннеля",
		"Send a message when a tunnel that was Down or Degraded returns to Up.": "Отправлять сообщение, когда туннель, бывший Down или Degraded, возвращается в Up.",
		"Notify when a traffic limit is reached": "Уведомлять при достижении лимита трафика",
		"Send a message when the panel stops a tunnel, rule or destination at its traffic limit.": "Отправлять сообщение, когда панель останавливает туннель, правило или назначение при достижении лимита трафика.",
		"Notify when a forwarding destination goes Down": "Уведомлять, когда назначение пересылки переходит в Down",
		"Send a message when the destination monitor marks a forwarding destination Down.": "Отправлять сообщение, когда монитор назначений помечает назначение пересылки как Down.",
		"Notify when a forwarding destination recovers": "Уведомлять о восстановлении назначения пересылки",
		"Send a message when a forwarding destination that was Down answers again.": "Отправлять сообщение, когда назначение пересылки, бывшее Down, снова отвечает.",
		"unknown placeholder %s": "неизвестный заполнитель %s",

		// internal/settings/definition.go: the interface language setting
		"Interface language": "Язык интерфейса",
		"Interface language as a BCP 47 tag, for example en or fa.": "Язык интерфейса как тег BCP 47, например en или fa.",
		"must be a language tag such as en or fa": "должен быть языковым тегом вида en или fa",

		// internal/settings/ssrf.go: API base validation
		"must be a URL such as https://api.telegram.org": "должен быть адресом вида https://api.telegram.org",
		"the scheme must be https": "схема должна быть https",
		"must not contain a user name or password": "не должен содержать имя пользователя или пароль",
		"must name a host": "должен указывать хост",
		"the port must be 443 or omitted": "порт должен быть 443 или опущен",
		"could not resolve the API base host %q": "не удалось разрешить хост базового URL API %q",
		"the API base host %q resolves to a private or reserved address; only a public host may be used": "хост базового URL API %q разрешается в приватный или зарезервированный адрес; допустим только публичный хост",

		// internal/telegram/telegram.go: sending and errors
		"Telegram notifications are not available on this instance": "Уведомления Telegram недоступны на этом экземпляре",
		"this is a test message from the panel": "это тестовое сообщение от панели",
		"Telegram is not configured: a bot token and a chat id are both required": "Telegram не настроен: необходимы и токен бота, и ID чата",
		"encoding the message: %w": "кодирование сообщения: %w",
		"building the request: %w": "создание запроса: %w",
		"calling the Telegram API: %v": "вызов API Telegram: %v",
		"the Telegram API answered with status %d": "API Telegram ответил со статусом %d",
		"the Telegram API refused the message: %s": "API Telegram отклонил сообщение: %s",
		"the Telegram API did not accept the message": "API Telegram не принял сообщение",

		// internal/api/notifications.go: the test endpoint
		"Telegram notifications are not available on this instance.": "Уведомления Telegram недоступны на этом экземпляре.",
		"A test message was just sent. Wait a few seconds before sending another.": "Тестовое сообщение только что отправлено. Подождите несколько секунд перед отправкой следующего.",
		"Telegram is not configured: a bot token and a chat id are both required.": "Telegram не настроен: необходимы и токен бота, и ID чата.",
		"The test message was sent.": "Тестовое сообщение отправлено.",
	})
}