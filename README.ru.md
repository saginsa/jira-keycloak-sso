# Keycloak SSO для Jira и Jira Service Management

Вход в Jira Server / Data Center и на клиентский портал Jira Service Management через Keycloak
(OpenID Connect, authorization code + PKCE).

| Jira | Jira Service Management | Java | Проверено |
|---|---|---|---|
| 8.13 | 4.13 | 8 | да |
| 8.20 | 4.20 | 11 | да |
| 9.4 | 5.4 | 11 / 17 | да |
| 9.12 | 5.12 | 11 / 17 | да |
| 10.3 | 10.3 | 17 | да |

Это выпуски с долгой поддержкой (LTS). На Jira 11 плагин не работает: она перешла с `javax.servlet` на
`jakarta.servlet`, нужна отдельная сборка.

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

**Секрет клиента в файле.** Настройки хранятся в базе Jira, и секрет, введённый на странице, тоже: он попадает в каждый
бэкап, реплику и тестовую копию базы. Чтобы его там не было, положите его в файл `keycloak-sso.secret` в домашнем каталоге
Jira (в кластере — в общем), с доступом только для пользователя Jira:

```
install -m 600 -o jira -g jira /dev/null <jira-home>/keycloak-sso.secret    # затем записать в него секрет
```

или укажите другой файл: `-Dkeycloak.sso.secret.file=/путь`. Файл читается без перезапуска и важнее сохранённого секрета;
сохраните настройки один раз — копия из базы удалится.

**Адрес realm** — только https (http — для localhost или с `-Dkeycloak.sso.allow.http=true` в закрытой тестовой сети).
При смене адреса секрет нужно ввести заново. Каждое изменение настроек попадает в журнал аудита Jira.

Сначала сохранить в режиме **Выключено** и проверить вход в приватном окне:
`https://jira.example.com/plugins/servlet/keycloak/login` работает в любом режиме, как только плагин настроен.
Потом включить **Кнопку** или **Автопереход**.

## Data Center

Настройки хранятся в БД и общие для всех узлов. Незавершённый вход хранится в cookie браузера
и может закончиться на любом узле. Выход с портала ждёт следующей страницы входа, чтобы закончить сеанс Keycloak, в памяти
узла (2 минуты) — балансировщику нужны «липкие» сессии (Jira Data Center их и так требует).

Выход, начатый в Keycloak, заканчивает сессию Jira на том узле, где она открыта. Keycloak обращается к Jira со своего
сервера, без cookie пользователя, и балансировщик отдаёт запрос любому узлу; этот узел сообщает остальным через
встроенные сообщения кластера Jira — это занимает несколько секунд.

Стенд проверяет это на двух узлах Jira 9.12 за балансировщиком (`stand/cluster.py`).

## Сборка

```
mvn -s build/settings.xml package          # с юнит-тестами; JDK 17 (байткод — под Java 8)
mvn -s build/settings.xml spotbugs:check   # после package; разобранные замечания — в build/spotbugs-exclude.xml
```

`build/mvn.sh` делает то же и умеет ходить через SOCKS-прокси (`SOCKS=host:port build/mvn.sh`).
Готовый файл — `target/jira-keycloak-sso-<версия>.jar`, ставится через *Управление приложениями → Загрузить приложение*. В Jira 9 и новее загрузка по умолчанию выключена: запустите Jira с `-Dupm.plugin.upload.enabled=true` (Jira 10 ещё и не принимает приложения без подписи Atlassian, пока не задано `-Datlassian.upm.signature.check.disabled=true`) или положите jar в `<jira-home>/plugins/installed-plugins` и перезапустите.

## Стенд

В `stand/` — docker compose с тестовым realm Keycloak и Jira Service Management 8.13 / 8.20 / 9.4 / 9.12 / 10.3,
скрипт прохождения мастера установки Jira (`setup_jira.py`, нужна
[timebomb-лицензия для тестов](https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/)),
`install.sh` и сквозные проверки `e2e.py` (режимы, возврат на страницу, клиенты портала, отказы,
`?direct=1`, вход по паролю и через REST, выход).

Проверки атак: `attack.py` вместе с `evil_idp.py` — поддельным провайдером, который выдаёт токены без подписи,
с чужой подписью, для другого клиента, просроченные и повторные; плюс подмена адреса возврата, внедрение заголовков,
подделка входа (login CSRF), повтор кода, фиксация сессии, XSS и страница настроек. `zap.sh` — сканирование страниц
плагина OWASP ZAP.

Всё это GitHub Actions запускает сам (`stand/ci.sh`, workflow *Stand*) на Jira 8.13, 8.20, 9.4, 9.12 и 10.3 и на кластере 9.12 из двух узлов: перед каждым выпуском,
два раза в неделю и в pull request'ах, которые меняют плагин или стенд (перед выпуском — без ZAP, он уже был в pull request); вручную — кнопкой *Run workflow*.

## Безопасность

[SECURITY.md](SECURITY.md): как сообщить об уязвимости и что проверяется на каждом push и перед выпуском.

## Как пользователь попадает в Jira

После проверки ID-токена (подпись по JWKS realm, issuer, audience, срок, nonce) плагин вызывает метод Seraph
`authoriseUserAndEstablishSession` — тот же, что форма входа после проверки пароля. Поэтому работают правила самой Jira
(отключённые пользователи, доступ к приложениям, новый id сессии при входе), а `seraph-config.xml` и другие файлы Jira
править не нужно.

## Лицензия

Apache License 2.0.
