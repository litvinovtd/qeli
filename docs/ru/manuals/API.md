# HTTP API Qeli

[English](../../eng/manuals/API.md)

Справочник собирается из [OpenAPI](../../api/openapi.yaml). В браузере доступны поиск по методам, фильтры, примеры запросов и ответов, правила авторизации и модели данных. Спецификация охватывает API интеграций `/api/v1` и служебные маршруты панели `/api`. Серверные и клиентские конфигурации Qeli хранятся в INI.

## API интеграций в dev

Токен администратора подходит для настроек и резервного копирования, токен оператора VPN — для пользователей, квот и сессий, токен мониторинга — для готовности и метрик. Права действующих токенов администратора сохраняются.

`GET /api/v1/ready` возвращает HTTP 200, когда включён хотя бы один профиль и все включённые профили готовы принимать подключения. HTTP 503 различает недоступного обработчика и профили, которые ещё запускаются или восстанавливаются.

`GET /api/v1/users` и `GET /api/v1/clients` поддерживают необязательные параметры `page` и `per_page`. Для защиты от параллельных изменений получите `revision` через GET и передайте её как `expected_revision` в PUT или `X-Qeli-Revision` в DELETE. При `user_revision_conflict` прочитайте актуальную запись перед повтором.

В [русском справочнике](https://litvinovtd.github.io/qeli/api/ru/) приведены примеры запросов и ответов для всех методов.

## Локальная сборка

Из корня репозитория, с Python 3.11 или новее.

```bash
python -m pip install -r docs/api/requirements.txt
python -B scripts/build_api_docs.py --out .local-audit/api-docs
```

Русский справочник открывается из `.local-audit/api-docs/api/ru/index.html`, английский — из `.local-audit/api-docs/api/index.html`. В каждой версии есть скачиваемая локализованная спецификация `openapi.yaml`. Страницы работают с локальными CSS и JavaScript.

## GitHub Pages

Чтобы открыть справочник офлайн, скачайте артефакт **qeli-api-reference** из [запуска CI для `dev`](https://github.com/litvinovtd/qeli/actions/workflows/ci.yml?query=branch%3Adev), распакуйте весь архив и откройте его `index.html`. При этом ничего не публикуется в Pages.

Workflow **API documentation** появится в меню ручного запуска после попадания в ветку по умолчанию. По умолчанию он создаёт офлайн-артефакт. Для публикации администратор репозитория выбирает GitHub Actions в **Settings → Pages** и запускает workflow с `publish=true`. Деплой заменяет весь сайт Pages, а не только каталог `/api/`, но не меняет ветку `blog`. При стандартном адресе проекта справочник будет доступен в `/qeli/api/`, русская версия — в `/qeli/api/ru/`. [Настройка источника публикации](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site)

## Обновление документации

Описание маршрутов, схемы, два перевода и примеры редактируются в [openapi.yaml](../../api/openapi.yaml). Дополнительные поля `x-qeli-ru` и `x-qeli-examples` используются при сборке HTML. Скачиваемые спецификации имеют стандартную структуру OpenAPI. Команда `python -B scripts/build_api_docs.py --check` сверяет методы и пути с Rust-роутером.

Настройка самого сервера и панели описана в [руководстве веб-панели](PANEL.md) и [справочнике INI](CONFIG.md).
