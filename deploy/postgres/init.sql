-- Выполняется при первом запуске postgres. Создает нужные расширения.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS btree_gin;
