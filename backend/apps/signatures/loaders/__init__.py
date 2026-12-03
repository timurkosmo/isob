"""Реестр загрузчиков. Ключ - SignatureFeed.kind."""
from .sigma_github import SigmaHQWebLoader, SigmaHQAppLoader
from .modsec_crs import ModSecCRSLoader


LOADERS = {
    "sigmahq_web": SigmaHQWebLoader,
    "sigmahq_app": SigmaHQAppLoader,
    "modsec_crs":  ModSecCRSLoader,
}


def get_loader(feed_kind):
    return LOADERS.get(feed_kind)
