# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

COMPOSE_DEV = docker compose -f docker-compose.yml -f docker-compose.dev.yml

.PHONY: up down logs build migrate shell seed reset ps dev dev-down dev-logs dev-shell dev-seed

# Prod
up:      ; docker compose up -d
down:    ; docker compose down
logs:    ; docker compose logs -f --tail=200
build:   ; docker compose build
migrate: ; docker compose run --rm web python manage.py migrate
shell:   ; docker compose run --rm web python manage.py shell
seed:    ; docker compose run --rm web python manage.py seed_demo --org acme --seed 42
reset:   ; docker compose down -v
ps:      ; docker compose ps

# Dev
dev:       ; $(COMPOSE_DEV) up -d
dev-down:  ; $(COMPOSE_DEV) down
dev-logs:  ; $(COMPOSE_DEV) logs -f --tail=200
dev-shell: ; $(COMPOSE_DEV) run --rm web python manage.py shell
dev-seed:  ; $(COMPOSE_DEV) run --rm web python manage.py seed_demo --org acme --seed 42
