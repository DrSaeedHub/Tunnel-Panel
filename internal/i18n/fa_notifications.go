package i18n

// Telegram notifications: each setting's label and description, the API base
// URL validation, and what the notifier says when a message is sent or refused.
func init() {
	register(map[string]string{
		// internal/settings/definition.go: the notifications category
		"Enable Telegram notifications": "فعال‌سازی اعلان‌های تلگرام",
		"Send a Telegram message when a monitored tunnel, a forwarding destination " +
			"or a traffic limit changes state. The panel talks to the Telegram Bot API directly over " +
			"HTTPS; nothing else is contacted.": "هنگامی که وضعیت یک تونل زیر نظر، یک مقصد فورواردینگ یا یک حد مجاز ترافیک تغییر می‌کند، یک پیام تلگرام بفرست. پنل تنها از طریق HTTPS با API ربات تلگرام گفتگو می‌کند و به هیچ چیز دیگری متصل نمی‌شود.",
		"Bot token": "توکن ربات",
		"The token BotFather gave for the bot. It is write-only: the panel never " +
			"shows it again after it is saved. Leave the field empty to keep the current token.": "توکنی که BotFather برای ربات داده است. فقط نوشتنی است: پنل پس از ذخیره دیگر آن را نشان نمی‌دهد. برای نگه‌داشتن توکن فعلی، این فیلد را خالی بگذارید.",
		"Chat id": "شناسه گفتگو",
		"The chat, channel or group the messages go to. Send one message to the chat " +
			"first so the bot is able to reach it.": "گفتگو، کانال یا گروهی که پیام‌ها به آن می‌روند. نخست یک پیام به آن گفتگو بفرستید تا ربات بتواند به آن دسترسی پیدا کند.",
		"API base URL": "نشانی پایهٔ API",
		"Base URL of the Telegram Bot API. It must be an https URL on a public host; " +
			"a private or loopback address is refused. Change it only to use a local Bot API server.": "نشانی پایهٔ API ربات تلگرام. باید یک نشانی https روی یک میزبان عمومی باشد؛ نشانی خصوصی یا loopback پذیرفته نمی‌شود. آن را تنها برای استفاده از یک سرور محلی Bot API تغییر دهید.",
		"Message template": "قالب پیام",
		"Plain-text message. Placeholders: {event}, {tunnel}, {interface}, {state}, " +
			"{from}, {to}, {reason}, {detail}, {scope}, {used}, {limit}, {time}.": "پیام متنی ساده. جای‌نگهدارها: {event}، {tunnel}، {interface}، {state}، {from}، {to}، {reason}، {detail}، {scope}، {used}، {limit}، {time}.",
		"Notify when a tunnel goes Down": "اعلان هنگام Down شدن تونل",
		"Send a message when the monitor marks a tunnel Down.": "هنگامی که پایشگر وضعیت تونل را Down علامت می‌زند، یک پیام بفرست.",
		"Notify when a tunnel recovers": "اعلان هنگام بازیابی تونل",
		"Send a message when a tunnel that was Down or Degraded returns to Up.": "هنگامی که تونلی که Down یا Degraded بود به Up بازمی‌گردد، یک پیام بفرست.",
		"Notify when a traffic limit is reached": "اعلان هنگام رسیدن به حد مجاز ترافیک",
		"Send a message when the panel stops a tunnel, rule or destination at its traffic limit.": "هنگامی که پنل یک تونل، قاعده یا مقصد را در حد مجاز ترافیک متوقف می‌کند، یک پیام بفرست.",
		"Notify when a forwarding destination goes Down": "اعلان هنگام Down شدن مقصد فورواردینگ",
		"Send a message when the destination monitor marks a forwarding destination Down.": "هنگامی که پایشگر مقصدها وضعیت یک مقصد فورواردینگ را Down علامت می‌زند، یک پیام بفرست.",
		"Notify when a forwarding destination recovers": "اعلان هنگام بازیابی مقصد فورواردینگ",
		"Send a message when a forwarding destination that was Down answers again.": "هنگامی که مقصد فورواردینگی که Down بود دوباره پاسخ می‌دهد، یک پیام بفرست.",
		"unknown placeholder %s": "جای‌نگهدار ناشناختهٔ %s",

		// internal/settings/ssrf.go: API base validation
		"must be a URL such as https://api.telegram.org": "باید یک نشانی مانند https://api.telegram.org باشد",
		"the scheme must be https": "طرح (scheme) باید https باشد",
		"must not contain a user name or password": "نباید نام کاربری یا گذرواژه داشته باشد",
		"must name a host": "باید نام یک میزبان داشته باشد",
		"the port must be 443 or omitted": "پورت باید 443 باشد یا ذکر نشود",
		"could not resolve the API base host %q": "میزبان نشانی پایهٔ API %q تجزیه نشد",
		"the API base host %q resolves to a private or reserved address; only a public host may be used": "میزبان نشانی پایهٔ API %q به یک نشانی خصوصی یا رزروشده تجزیه می‌شود؛ تنها میزبان عمومی مجاز است",

		// internal/telegram/telegram.go: sending and errors
		"Telegram notifications are not available on this instance": "اعلان‌های تلگرام روی این نمونه در دسترس نیست",
		"this is a test message from the panel": "این یک پیام آزمایشی از پنل است",
		"Telegram is not configured: a bot token and a chat id are both required": "تلگرام پیکربندی نشده است: هم توکن ربات و هم شناسه گفتگو لازم است",
		"encoding the message: %w": "رمزگذاری پیام: %w",
		"building the request: %w": "ساخت درخواست: %w",
		"calling the Telegram API: %v": "فراخوانی API تلگرام: %v",
		"the Telegram API answered with status %d": "API تلگرام با وضعیت %d پاسخ داد",
		"the Telegram API refused the message: %s": "API تلگرام پیام را نپذیرفت: %s",
		"the Telegram API did not accept the message": "API تلگرام پیام را نپذیرفت",

		// internal/api/notifications.go: the test endpoint
		"Telegram notifications are not available on this instance.": "اعلان‌های تلگرام روی این نمونه در دسترس نیست.",
		"A test message was just sent. Wait a few seconds before sending another.": "یک پیام آزمایشی همین حالا فرستاده شد. پیش از فرستادن پیام دیگر چند ثانیه صبر کنید.",
		"Telegram is not configured: a bot token and a chat id are both required.": "تلگرام پیکربندی نشده است: هم توکن ربات و هم شناسه گفتگو لازم است.",
		"The test message was sent.": "پیام آزمایشی فرستاده شد.",
	})
}