import logging
from volatility3.framework import interfaces, deprecation
from volatility3.plugins.linux.malware import netfilter

vollog = logging.getLogger(__name__)


class Netfilter(
    interfaces.plugins.PluginInterface,
    deprecation.PluginRenameClass,
    replacement_class=netfilter.Netfilter,
    removal_date="2026-06-07",
):
    """Lists Netfilter hooks (deprecated)."""

    _version = (2, 0, 0)
    _required_framework_version = (2, 22, 0)
