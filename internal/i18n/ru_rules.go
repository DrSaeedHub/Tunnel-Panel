package i18n

// Russian: the nftables and iptables backends and the ruleset renderer.
func init() {
	registerRussian(map[string]string{
		// internal/rules
		"the table name %q is not one the panel may use": "имя таблицы %q не разрешено использовать панели",
		"the chain name %q is not one the panel may use": "имя цепочки %q не разрешено использовать панели",
		"creating %s: %w": "создание %s: %w",
		"reading %s: %w": "чтение %s: %w",
		"writing %s: %w": "запись %s: %w",
		"removing %s: %w": "удаление %s: %w",
		"installing %s: %w": "установка %s: %w",
		"reading %s back to verify it: %w": "обратное чтение %s для проверки: %w",
		"the ruleset did not come back as it was applied: the last rule read back was %s": "набор правил не вернулся таким, каким был применён: последней прочитанной была строка %s",

		// internal/rules/verify.go
		"checking %s: %w": "проверка %s: %w",
		"the kernel has no %s table, so this backend cannot be used": "в ядре нет таблицы %s, поэтому этот бэкенд нельзя использовать",
		"the %s table holds %d chain(s), none of them the panel's": "таблица %s содержит %d цепочек, ни одна из которых не принадлежит панели",
		"the panel's %s table holds no chain of its own": "в таблице %s панели нет ни одной своей цепочки",
		"the %s table holds %d chain(s), %d of them the panel's": "таблица %s содержит %d цепочек, %d из них принадлежат панели",
		"the panel's %s table holds %d chain(s), all of them the panel's": "в таблице %s панели %d цепочек, все принадлежат панели",
		"the panel's chain %s holds %d rule(s)": "цепочка %s панели содержит %d правил",
		"the panel's chain %s holds no rule": "цепочка %s панели не содержит правил",
		"%s is missing, and the panel cannot add it": "%s отсутствует, и панель не может его добавить",
		"the chain %s holds %d rule(s), and the panel expects none": "цепочка %s содержит %d правил, а панель не ожидает ни одного",
		"the chain %s holds no rule, and the panel expects %d": "цепочка %s не содержит правил, а панель ожидает %d",
		"the chain %s holds %d rule(s), and the panel expects %d": "цепочка %s содержит %d правил, а панель ожидает %d",
		"the first rule of chain %s is %s, and the panel expected %s first": "первое правило цепочки %s — %s, а панель ожидала первым %s",
		"the first rule of chain %s is %s, and the panel expected no rule there": "первое правило цепочки %s — %s, а панель не ожидала там правила",
		"rule %d of chain %s is %s, and the panel expected %s": "правило %d цепочки %s — %s, а панель ожидала %s",
		"rule %d of chain %s is %s, and the panel expected nothing there": "правило %d цепочки %s — %s, а панель ничего там не ожидала",

		// internal/rules/render.go
		"rendering the ruleset: %w": "формирование набора правил: %w",
		"rendering the ruleset with the kernel's route_localnet set to %d: %w": "формирование набора правил с route_localnet ядра, установленным в %d: %w",
		"the forwarding rule %d is missing a source list identifier": "у правила пересылки %d отсутствует идентификатор списка источников",
		"expansion": "подстановка",
	})
}