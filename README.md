# Todo API

REST API для управления задачами с JWT-аутентификацией, ролями пользователей, контейнеризацией в Docker и автотестами на pytest.

## Стек

- FastAPI
- PostgreSQL
- JWT (access и refresh token)
- Docker и Docker Compose
- pytest
- GitHub Actions

## Функциональность

- Регистрация и авторизация пользователей по JWT
- Разделение ролей (`admin` / `user`)
- Обновление сессии через `refresh token`
- CRUD-операции для работы с задачами
- Запуск сервисов в контейнерах Docker
- Автоматическое тестирование на `pytest`

## Быстрый запуск

    docker-compose up --build -d

После запуска документация Swagger доступна по адресу `http://localhost:8000/docs`.

## Скриншоты

### Swagger-документация
![Swagger-документация](swagger.png.png)

### Фронтенд с задачами
![Фронтенд с задачами](frontend.png.png)

### Docker-контейнеры
![Docker-контейнеры](docker.png.png)
