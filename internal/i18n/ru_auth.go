package i18n

func init() {
	registerRussian(map[string]string{
		"Failed login attempts per address": "Неудачных попыток входа с одного адреса",
		"Failed sign-in attempts allowed from one client address in the configured window. Further attempts from that address are refused even with valid credentials.": "Допустимое число неудачных попыток входа с одного адреса за заданный период. После превышения новые попытки с этого адреса отклоняются даже при верных учётных данных.",
		"Failed login counting window": "Период подсчёта неудачных попыток входа",
		"Time window used to count failed sign-in attempts from one client address.":                            "Период, за который подсчитываются неудачные попытки входа с одного адреса.",
		"Client address block duration":                                                                         "Длительность блокировки адреса клиента",
		"How long an address is refused after exceeding the failed sign-in limit or using a HoneyPot username.": "Как долго адрес блокируется после превышения лимита неудачных входов или попытки входа с приманочным именем пользователя.",
		"HoneyPot usernames": "Приманочные имена пользователей",
		"Comma-free list of decoy usernames. A sign-in attempt using one immediately blocks only that client address.": "Список фиктивных имён пользователей. Попытка входа с таким именем немедленно блокирует только адрес этого клиента.",
		"a HoneyPot username was used":     "использовано приманочное имя пользователя",
		"account lockout state is invalid": "состояние блокировки учётной записи недействительно",
		"Trusted reverse proxies":          "Доверенные обратные прокси",
		"IP addresses or CIDR ranges of reverse proxies allowed to set X-Forwarded-Proto. Empty means forwarded headers are ignored.": "IP-адреса или CIDR-диапазоны обратных прокси, которым разрешено задавать X-Forwarded-Proto. Пустое значение игнорирует forwarded-заголовки.",
		"must be a list of IP addresses or CIDR ranges":    "должен быть список IP-адресов или CIDR-диапазонов",
		"entry %d must be an IP address or CIDR range":     "элемент %d должен быть IP-адресом или CIDR-диапазоном",
		"entry %d duplicates a proxy address":              "элемент %d дублирует адрес прокси",
		"Restart the panel to load the restored database.": "Перезапустите панель, чтобы загрузить восстановленную базу данных.",
		"The restored database is in place, but this panel is still serving the old one. Restart the panel to load it; until then the restore has not taken effect.": "Восстановленная база данных установлена, но панель всё ещё использует старую. Перезапустите панель, чтобы загрузить её; до этого восстановление не применено.",
	})
}
