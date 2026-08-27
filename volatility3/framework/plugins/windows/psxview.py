import logging
from volatility3.framework import interfaces, deprecation
from volatility3.plugins.windows.malware import psxview

vollog = logging.getLogger(__name__)


class PsXView(
    interfaces.plugins.PluginInterface,
    deprecation.PluginRenameClass,
    replacement_class=psxview.PsXView,
    removal_date="2026-06-07",
):
    """Lists all processes found via four of the methods described in \"The Art of Memory Forensics\" which may help \
    identify processes that are trying to hide themselves.

    We recommend using -r pretty if you are looking at this plugin's output in a terminal.
    deprecated."""




    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)
