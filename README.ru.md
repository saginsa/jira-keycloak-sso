# Keycloak SSO для Jira и Jira Service Management

Вход в Jira Server / Data Center и на клиентский портал Jira Service Management через Keycloak
(OpenID Connect, authorization code + PKCE).

| Jira | Jira Service Management | Java | Проверено |
|---|---|---|---|
| 8.13 | 4.13 | 8 | да |
| 8.20 | 4.20 | 11 | да |
| 9.4 | 5.4 | 11 / 17 | да |

## Что умеет

- **Три режима**, переключаются в любой момент:
  - **Выключено** — только обычная форма входа Jira;
  - **Кнопка** — кнопка «Войти через Keycloak» над обычной формой (страница входа Jira, гаджет входа на панели, портал JSM);
  - **Автопереход** — страница входа сразу уводит в Keycloak. Так же для анонимных посетителей — панель и поиск задач
    (`/issues/?jql=...`: сама Jira войти не просит, а показывает пустой результат); у каждого своя галочка.
- **Обычная форма доступна всегда**: добавить `?direct=1` к адресу входа
  (`/login.jsp?direct=1`, `/servicedesk/customer/user/login?direct=1`); запоминается на 15 минут.
  После неудачного входа через Keycloak обычная форма показывается один раз — петли нет.
- **После входа у Jira своя обычная сессия.** Плагин не опрашивает Keycloak, не использует скрытые iframe
  и не выкидывает пользователя, когда истекает токен: сессия живёт по правилам Jira
  (таймаут сессии, по желанию — cookie «Запомнить меня»).
- **Возврат туда, куда шёл пользователь**: `os_destination` страницы входа Jira и `destination` портала.
- **Портал JSM**: клиенты без доступа к Jira тоже входят через Keycloak.
- **Выход** из Jira завершает и сессию Keycloak (RP-initiated logout), по желанию.
- **Выход по сигналу Keycloak** (back-channel logout): завершилась сессия Keycloak (выход в другом приложении, администратор) — завершается и сессия Jira.
- **Кого пускать**: правила «пускать / не пускать» по claims ID-токена, например `groups = contractors`
  или `resource_access.jira.roles = jira-users`.
- REST API с Basic или персональными токенами не затрагивается.
- Пользователей плагин не создаёт: логин из Keycloak (по умолчанию claim `preferred_username`) уже должен
  быть в Jira (обычно оба берут учётки из одного LDAP / Active Directory).
- **Keycloak недоступен**: перед уходом в Keycloak плагин проверяет, что он отвечает (3 с, ответ помнится 30 с);
  если нет — сразу обычная форма входа, люди входят паролем.
- **Ссылки из Excel, Word, Outlook** открывают нужную страницу: адрес возврата передаётся внутри state.
- **Аварийное выключение** без входа в Jira: параметр JVM `-Dkeycloak.sso.disabled=true`
  или пустой файл `keycloak-sso.disabled` в домашнем каталоге Jira.

## Клиент в Keycloak

OpenID Connect-клиент:

- Client authentication: **вкл.** (конфиденциальный), Standard flow: вкл., остальные потоки — выкл.
- Valid redirect URIs: `https://jira.example.com/*`
- Valid post logout redirect URIs: `+` (как redirect URIs).
- Backchannel logout URL: `https://jira.example.com/plugins/servlet/keycloak/backchannel-logout`, «Backchannel logout session required» включено, «Front channel logout» выключено (иначе выход, сделанный в браузере, Keycloak в Jira не передаёт).
- По желанию — маппер групп или ролей, если они нужны в правилах входа.

## Настройка в Jira

*Администрирование → Система → Безопасность → Keycloak SSO* (`/plugins/servlet/keycloak/admin`):

| Поле | Пример |
|---|---|
| Адрес realm (issuer) | `https://sso.example.com/realms/example` |
| Client ID / секрет | из клиента Keycloak |
| Claim с логином Jira | `preferred_username` |

Сначала сохранить в режиме **Выключено** и проверить вход в приватном окне:
`https://jira.example.com/plugins/servlet/keycloak/login` работает в любом режиме, как только плагин настроен.
Потом включить **Кнопку** или **Автопереход**.

## Data Center

Настройки хранятся в БД и общие для всех узлов. Незавершённый вход хранится в HTTP-сессии — балансировщику
нужны «липкие» сессии (Jira Data Center их и так требует).

## Сборка

```
mvn -s build/settings.xml package          # с юнит-тестами; JDK 17 (байткод — под Java 8)
mvn -s build/settings.xml spotbugs:check   # после package; разобранные замечания — в build/spotbugs-exclude.xml
```

`build/mvn.sh` делает то же и умеет ходить через SOCKS-прокси (`SOCKS=host:port build/mvn.sh`).
Готовый файл — `target/jira-keycloak-sso-<версия>.jar`, ставится через *Управление приложениями → Загрузить приложение*. В Jira 9 загрузка по умолчанию выключена: запустите Jira с `-Dupm.plugin.upload.enabled=true` или положите jar в `<jira-home>/plugins/installed-plugins` и перезапустите.

## Стенд

В `stand/` — docker compose с тестовым realm Keycloak и Jira Service Management 8.13 / 8.20 / 9.4,
скрипт прохождения мастера установки Jira (`setup_jira.py`, нужна
[timebomb-лицензия для тестов](https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/)),
`install.sh` и сквозные проверки `e2e.py` (режимы, возврат на страницу, клиенты портала, отказы,
`?direct=1`, вход по паролю и через REST, выход).

Проверки атак: `attack.py` вместе с `evil_idp.py` — поддельным провайдером, который выдаёт токены без подписи,
с чужой подписью, для другого клиента, просроченные и повторные; плюс подмена адреса возврата, внедрение заголовков,
подделка входа (login CSRF), повтор кода, фиксация сессии, XSS и страница настроек. `zap.sh` — сканирование страниц
плагина OWASP ZAP.

Всё это GitHub Actions запускает сам (`stand/ci.sh`, workflow *Stand*) на Jira 8.13, 8.20 и 9.4: перед каждым выпуском,
раз в неделю и в pull request'ах, которые меняют стенд; вручную — кнопкой *Run workflow*.

## Безопасность

[SECURITY.md](SECURITY.md): как сообщить об уязвимости и что проверяется на каждом push и перед выпуском.

## Как пользователь попадает в Jira

После проверки ID-токена (подпись по JWKS realm, issuer, audience, срок, nonce) плагин вызывает метод Seraph
`authoriseUserAndEstablishSession` — тот же, что форма входа после проверки пароля. Поэтому работают правила самой Jira
(отключённые пользователи, доступ к приложениям, новый id сессии при входе), а `seraph-config.xml` и другие файлы Jira
править не нужно.

## Лицензия

Apache License 2.0.
