package i18n

// Russian: the API core -- the error envelope, sign-in and sessions, the panel's
// address, health, capabilities, tunnels' side information and pairing notes,
// address pools, reconcile, monitoring, diagnostics and metrics.
func init() {
	registerRussian(map[string]string{
		// internal/api/errors.go
		"The response could not be encoded.":                       "Не удалось закодировать ответ.",
		"The request body is not valid JSON for this endpoint: %s": "Тело запроса не является корректным JSON для этой конечной точки: %s",

		// internal/api/middleware.go
		"The request could not be completed.":                                                           "Не удалось выполнить запрос.",
		"HTTPS is required for panel API requests. Configure TLS or use a trusted HTTPS proxy.":         "Для запросов к API панели требуется HTTPS. Настройте TLS или используйте доверенный HTTPS-прокси.",
		"This origin is not allowed to call the API. Add it to security.allowed_origins.":               "Этому источнику не разрешено вызывать API. Добавьте его в security.allowed_origins.",
		"The panel could not read its database.":                                                        "Панель не смогла прочитать свою базу данных.",
		"No operator account exists yet. Create the first account before using the panel.":              "Учётной записи оператора ещё нет. Создайте первую запись, прежде чем пользоваться панелью.",
		"Authentication is required.":                                                                   "Требуется аутентификация.",
		"This session ended when the password was changed. Sign in again.":                              "Этот сеанс завершился при смене пароля. Войдите снова.",
		"This account is not active.":                                                                   "Эта учётная запись неактивна.",
		"The session is not valid. Sign in again.":                                                      "Сеанс недействителен. Войдите снова.",
		"The session could not be verified.":                                                            "Не удалось проверить сеанс.",
		"This request is missing a valid CSRF token. Send the value of the %s cookie in the %s header.": "В этом запросе отсутствует действительный CSRF-токен. Отправьте значение cookie %s в заголовке %s.",

		// internal/api/router.go, static.go, sse.go
		"No such endpoint.":                                    "Такой конечной точки нет.",
		"That method is not allowed on this endpoint.":         "Этот метод не разрешён на этой конечной точке.",
		"Tunnel management is not available on this instance.": "Управление туннелями недоступно на этом экземпляре.",
		"Interface listing is not available on this instance.": "Перечисление интерфейсов недоступно на этом экземпляре.",
		"Route listing is not available on this instance.":     "Перечисление маршрутов недоступно на этом экземпляре.",
		"That method is not allowed here.":                     "Этот метод здесь не разрешён.",
		"This connection cannot carry a live stream.":          "Это соединение не может нести живой поток.",

		// internal/api/domain_errors.go
		"This change cannot be made to the running interface. Confirm that it may be deleted and rebuilt, which briefly interrupts the tunnel.": "Это изменение нельзя внести в работающий интерфейс. Подтвердите, что его можно удалить и пересоздать — это кратко прервёт туннель.",
		"The operation could not be completed.": "Не удалось выполнить операцию.",
		"No netfilter backend is available on this host, so forwarding rules cannot be applied here. Install nftables or iptables.": "На этом хосте нет доступного бэкенда netfilter, поэтому правила пересылки здесь применить нельзя. Установите nftables или iptables.",

		// internal/api/auth.go
		"An operator account already exists. Sign in instead.": "Учётная запись оператора уже существует. Войдите.",
		"Too many failed sign-in attempts. Try again later.":   "Слишком много неудачных попыток входа. Попробуйте позже.",
		"Too many sign-in attempts. Try again in a minute.":    "Слишком много попыток входа. Попробуйте через минуту.",
		"Invalid username or password.":                        "Неверное имя пользователя или пароль.",
		"The sign-in could not be completed.":                  "Не удалось выполнить вход.",
		"account is locked until %s":                           "учётная запись заблокирована до %s",
		"No refresh token was supplied.":                       "Токен обновления не передан.",
		"The refresh token is not valid. Sign in again.":       "Токен обновления недействителен. Войдите снова.",
		"The session could not be refreshed.":                  "Не удалось обновить сеанс.",
		"Supply a new username, a new password, or both.":      "Укажите новое имя пользователя, новый пароль или оба.",
		"The change could not be completed.":                   "Не удалось выполнить изменение.",
		"The current password is not correct.":                 "Текущий пароль неверен.",
		"The session could not be created.":                    "Не удалось создать сеанс.",
		"Password must be at least %d characters.":             "Пароль должен быть не короче %d символов.",
		"Password must be at most %d characters.":              "Пароль должен быть не длиннее %d символов.",
		"That username is already in use.":                     "Это имя пользователя уже занято.",

		// internal/auth
		"password is too easy to guess":                                                            "пароль слишком легко угадать",
		"password is too easy to guess: it is one character repeated":                              "пароль слишком легко угадать: это один повторяющийся символ",
		"password is too easy to guess: it is a straight run of consecutive characters":            "пароль слишком легко угадать: это прямой ряд последовательных символов",
		"password is too easy to guess: it is only whitespace":                                     "пароль слишком легко угадать: это только пробелы",
		"invalid username or password":                                                             "неверное имя пользователя или пароль",
		"too many login attempts":                                                                  "слишком много попыток входа",
		"account is not active":                                                                    "учётная запись неактивна",
		"username must be 4-64 characters from A-Z a-z 0-9 . _ - and start with a letter or digit": "имя пользователя должно содержать 4–64 символа из A-Z a-z 0-9 . _ - и начинаться с буквы или цифры",
		`verifying password for "%s": %w`:                                                          "проверка пароля для «%s»: %w",
		"locking account: %w":                                                                      "блокировка учётной записи: %w",
		"recording failed login: %w":                                                               "запись неудачного входа: %w",
		"recording successful login: %w":                                                           "запись успешного входа: %w",
		"reading user: %w":                                                                         "чтение пользователя: %w",

		// internal/api/audit.go
		"That is not a known audit action.": "Это не известное действие аудита.",
		"The audit log could not be read.":  "Не удалось прочитать журнал аудита.",

		// internal/api/address.go
		"This panel was not started by systemd, so it cannot restart itself. A change made here is stored and takes effect the next time the panel starts.": "Эта панель запущена не systemd, поэтому не может перезапуститься сама. Изменение сохраняется и вступает в силу при следующем запуске панели.",
		"Give a port, a web path, TLS certificate paths, or an HTTP access setting.":                                                                        "Укажите порт, веб-путь, пути к сертификату TLS или настройку доступа по HTTP.",
		"Give both the TLS certificate and private key paths.":                                                                                              "Укажите пути и к сертификату TLS, и к закрытому ключу.",
		"HTTP cannot be disabled unless HTTPS is enabled.":                                                                                                  "Нельзя отключить HTTP, пока не включен HTTPS.",
		"The panel already has these settings, so there is nothing to change.":                                                                              "Эти настройки панели уже применены, поэтому менять нечего.",
		"The panel settings could not be saved: %v":                                                                                                         "Не удалось сохранить настройки панели: %v",
		"The panel settings could not be saved (%v), and the panel address could not be rolled back (%v).":                                                  "Не удалось сохранить настройки панели (%v), а адрес панели не удалось восстановить (%v).",
		"The TLS certificate path is required when HTTPS is enabled.":                                                                                       "При включённом HTTPS необходимо указать путь к сертификату TLS.",
		"The TLS private key path is required when HTTPS is enabled.":                                                                                       "При включённом HTTPS необходимо указать путь к закрытому ключу TLS.",
		"The TLS %s path must be absolute.":                                                                                                                 "Путь TLS (%s) должен быть абсолютным.",
		"The TLS %s path contains a character that cannot be stored safely.":                                                                                "Путь TLS (%s) содержит символ, который нельзя безопасно сохранить.",
		"The TLS certificate and private key could not be loaded: %v":                                                                                       "Не удалось загрузить сертификат TLS и закрытый ключ: %v",
		"The panel is restarting and will answer at the new address.":                                                                                       "Панель перезапускается и будет отвечать по новому адресу.",
		"The new address was stored. This panel was not started by systemd, so it cannot restart itself; restart it to apply the change.":                   "Новый адрес сохранён. Эта панель запущена не systemd, поэтому не может перезапуститься сама; перезапустите её, чтобы применить изменение.",
		"A port must be between 1 and 65535; %d is not.":                                                                                                    "Порт должен быть от 1 до 65535; %d не подходит.",
		"Port %d cannot be used: %s.":                                                                                                                       "Порт %d нельзя использовать: %s.",
		"Port %d cannot be bound on %s, so the panel would not come back on it: %s.":                                                                        "Порт %d нельзя привязать на %s, поэтому панель не вернулась бы на нём: %s.",

		// internal/config
		`path traversal is not allowed in "%s"`:                     "обход пути не разрешён в «%s»",
		"character %q is not allowed; use only A-Z a-z 0-9 . _ ~ -": "символ %q не разрешён; используйте только A-Z a-z 0-9 . _ ~ -",
		"web path is %d characters; the maximum is 128":             "веб-путь — %d символов; максимум 128",

		// internal/api/health.go
		"no database is configured": "база данных не настроена",
		"port %d could not be bound, so the panel is serving on %d instead: %s": "порт %d не удалось привязать, поэтому панель обслуживает на %d: %s",
		"netlink is not usable, so tunnels cannot be configured: %s":            "netlink непригоден, поэтому туннели нельзя настроить: %s",
		"loaded": "загружен",
		"not loaded; it autoloads when the first tunnel is created": "не загружен; автоматически загрузится при создании первого туннеля",
		"the monitor supervisor is not running":                     "надзиратель мониторинга не работает",
		"%d prober(s) running":                                      "работает %d проберов",
		"the metrics sampler is not running":                        "сэмплер метрик не работает",
		"no reading has been taken yet":                             "показаний ещё не было",
		"the last reading was %s ago":                               "последнее показание было %s назад",
		"the last reading was %s ago, so sampling has stalled":      "последнее показание было %s назад, поэтому сэмплирование застопорилось",

		// internal/api/system.go
		"tunnel management is not available on this instance":                                 "управление туннелями недоступно на этом экземпляре",
		"systemd-networkd is running, so networkd persistence can be offered":                 "systemd-networkd работает, поэтому можно предложить сохранение через networkd",
		"systemd-networkd is not active on this host, so networkd persistence is not offered": "systemd-networkd неактивен на этом хосте, поэтому сохранение через networkd не предлагается",
		"Systemd":  "Юнит systemd",
		"Networkd": "Файлы systemd-networkd",
		"Runtime":  "Только до следующей загрузки",
		"renders a systemd unit; the tunnel returns after a reboot":        "создаёт юнит systemd; туннель возвращается после перезагрузки",
		"configures the running kernel only and does not survive a reboot": "настраивает только работающее ядро и не переживает перезагрузку",
		"forwarding rules are not available on this instance":              "правила пересылки недоступны на этом экземпляре",

		// internal/api/tunnels.go
		"This code is configuration, not a credential. It carries the GRE key, which is not a security boundary, but it describes a specific pair of hosts and should not be posted publicly.": "Этот код — конфигурация, а не учётные данные. Он несёт ключ GRE, который не является границей безопасности, но описывает конкретную пару хостов и не должен публиковаться.",
		"Nothing has been created. Review these values and submit them to create the tunnel on this server.":                                                                                   "Ничего не создано. Проверьте эти значения и отправьте, чтобы создать туннель на этом сервере.",
		"A and B are simply the two ends of one tunnel. The choice is arbitrary and neither end has a special role — GRE has no client, server, initiator, or responder. Use A on the first server you set up and B on the second. The only differences are that A takes the first address in the tunnel subnet and B takes the second, and that the local and remote endpoints are mirrored between them. Every other setting — key, MTU, TTL — must match exactly on both servers, or the tunnel will appear up while carrying no traffic.": "A и B — просто два конца одного туннеля. Выбор произволен, и ни один конец не имеет особой роли — у GRE нет клиента, сервера, инициатора или ответчика. Используйте A на первом настроенном сервере и B на втором. Единственные различия: A берёт первый адрес в подсети туннеля, B — второй, а локальные и удалённые конечные точки зеркальны. Любая другая настройка — ключ, MTU, TTL — должна точно совпадать на обоих серверах, иначе туннель будет выглядеть поднятым, но не нести трафик.",
		"this server is the local endpoint and the peer is the remote one": "этот сервер — локальная конечная точка, а пир — удалённая",
		"the first usable address":    "первый пригодный адрес",
		"the label for slot a":        "метка для слота a",
		"mirrored relative to slot a": "зеркально относительно слота a",
		"the second usable address":   "второй пригодный адрес",
		"the label for slot b":        "метка для слота b",
		"tunnel type":                 "тип туннеля",
		"inbound key":                 "входящий ключ",
		"outbound key":                "исходящий ключ",
		"checksum flags":              "флаги checksum",
		"sequence flags":              "флаги sequence",
		"The tunnel identifier in the path is not a number.": "Идентификатор туннеля в пути не является числом.",

		// internal/api/patch.go
		"must be a whole number or null": "должно быть целым числом или null",
		"must be a number or null":       "должно быть числом или null",

		// internal/api/pools.go
		"A pool needs a name.": "Пулу нужно имя.",
		"The range must be written in CIDR form, such as 172.17.0.0/16.": "Диапазон должен быть записан в форме CIDR, например 172.17.0.0/16.",
		"The pool identifier in the path is not a number.":               "Идентификатор пула в пути не является числом.",

		// internal/db: the seeded address pools
		"Private 172.17.0.0/16": "Частный 172.17.0.0/16",
		"Private 10.10.0.0/16":  "Частный 10.10.0.0/16",
		"Legacy 109.194.0.0/16": "Устаревший 109.194.0.0/16",
		"Legacy 87.107.0.0/16":  "Устаревший 87.107.0.0/16",
		"Default RFC 1918 range. Matches the range the legacy install script used by default.": "Диапазон RFC 1918 по умолчанию. Совпадает с диапазоном, который старый установочный скрипт использовал по умолчанию.",
		"Alternative RFC 1918 range, for installations where 172.17.0.0/16 is already in use.": "Альтернативный диапазон RFC 1918 для установок, где 172.17.0.0/16 уже используется.",
		"Compatibility only. This is a globally routable block: assigning it to a tunnel squats on someone else's address space and blackholes those destinations from this server. Enable only to adopt tunnels that already use it.": "Только для совместимости. Это глобально маршрутизируемый блок: назначение его туннелю занимает чужое адресное пространство и делает эти назначения недостижимыми с этого сервера. Включайте только для принятия туннелей, которые уже его используют.",

		// internal/api/reconcile.go
		"The record has been dropped. The interface %s was not touched and is still on this host.":                                           "Запись удалена. Интерфейс %s не тронут и всё ещё на этом хосте.",
		"Ignoring an interface only stops it being reported. The panel never changes or removes an interface it does not manage either way.": "Игнорирование интерфейса лишь прекращает его показ. Панель в любом случае никогда не изменяет и не удаляет интерфейс, которым не управляет.",

		// internal/api/monitor.go
		"Monitoring is not available on this instance.":  "Мониторинг недоступен на этом экземпляре.",
		"monitoring has not reported on this tunnel yet": "мониторинг ещё не сообщал об этом туннеле",
		"The from parameter is not a time: %s":           "Параметр from не является временем: %s",
		"The to parameter is not a time: %s":             "Параметр to не является временем: %s",

		// internal/api/diagnostics.go
		"Diagnostics are not available on this instance.": "Диагностика недоступна на этом экземпляре.",
		"The run identifier in the path is not a number.": "Идентификатор прогона в пути не является числом.",

		// internal/api/metrics.go
		"System metrics are not available on this instance.": "Системные метрики недоступны на этом экземпляре.",
	})
}
