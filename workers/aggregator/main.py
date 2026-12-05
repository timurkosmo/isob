# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Воркер aggregator. Заглушка: читает свой топик, логирует, спит.
Заменяется реальной логикой постепенно."""
import os
import time

NAME = "aggregator"

def main():
    print(f"[{NAME}] запущен; KAFKA_BOOTSTRAP={os.environ.get('KAFKA_BOOTSTRAP')}",
          flush=True)
    while True:
        time.sleep(30)
        print(f"[{NAME}] жив", flush=True)

if __name__ == "__main__":
    main()
