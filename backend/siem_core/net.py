# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Определение IP клиента за обратным прокси.

X-Forwarded-For клиент может подделать, поэтому верим заголовку
только если запрос пришёл от нашего прокси. Идём по цепочке с конца:
последние адреса дописали наши прокси, первый «чужой» и есть клиент.
"""
import ipaddress
import os

_DEFAULT = "127.0.0.1/32,::1/128,172.16.0.0/12"
TRUSTED = [ipaddress.ip_network(x.strip(), strict=False)
           for x in os.environ.get("TRUSTED_PROXIES", _DEFAULT).split(",")
           if x.strip()]


def _is_trusted(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in TRUSTED)


def client_ip(request):
    remote = request.META.get("REMOTE_ADDR", "") or "0.0.0.0"
    if not _is_trusted(remote):
        return remote
    hops = [h.strip() for h in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")
            if h.strip()]
    for hop in reversed(hops):
        if not _is_trusted(hop):
            return hop
    return remote
