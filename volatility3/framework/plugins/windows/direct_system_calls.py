import logging
from volatility3.framework import interfaces, deprecation
from collections import namedtuple
from volatility3.plugins.windows.malware import direct_system_calls

vollog = logging.getLogger(__name__)


syscall_finder_type = namedtuple(
    "syscall_finder_type",
    [
        "get_syscall_target_address",
        "wants_syscall_inst",
        "rule_str",
        "invalid_ops",
        "termination_ops",
    ],
)


class DirectSystemCalls(
    interfaces.plugins.PluginInterface,
    deprecation.PluginRenameClass,
    replacement_class=direct_system_calls.DirectSystemCalls,
    removal_date="2026-06-07",
):
    """Detects the Direct System Call technique used to bypass EDRs (deprecated)."""

    _required_framework_version = (2, 4, 0)

    _version = (2, 0, 0)

    valid_syscall_handlers = ("ntdll.dll", "win32u.dll")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.syscall_finder = syscall_finder_type(
            None,
            True,
            "/\\x0f\\x05[^\\xc3]{,24}\\xc3/",
            ["jmp", "call", "leave", "int3"],
            ["ret"],
        )
