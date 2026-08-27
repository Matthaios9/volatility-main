
import logging
import struct
from typing import List, Set

from volatility3.framework import exceptions, constants
from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.framework.symbols import linux
from volatility3.framework import symbols
from volatility3.plugins.linux import lsof, pslist, sockstat
from volatility3.framework.layers import scanners
from volatility3.framework.symbols.linux import network

vollog = logging.getLogger(__name__)


class Sockscan(plugins.PluginInterface):
    """Scans for network connections found in memory layer."""

    _required_framework_version = (2, 6, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="SockHandlers", component=sockstat.SockHandlers, version=(4, 0, 0)
            ),
            requirements.VersionRequirement(
                name="lsof", component=lsof.Lsof, version=(2, 0, 0)
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 1, 0)
            ),
            requirements.VersionRequirement(
                name="linuxutils", component=linux.LinuxUtilities, version=(2, 1, 0)
            ),
            requirements.VersionRequirement(
                name="linux_net", component=network.NetSymbols, version=(1, 0, 0)
            ),
            requirements.VersionRequirement(
                name="multi_string_scanner",
                component=scanners.MultiStringScanner,
                version=(1, 0, 0),
            ),
        ]

    def _canonicalize_symbol_addrs(
        self, kernel_module_name: str, symbol_names: List[str]
    ) -> Set[bytes]:
        """Takes a list of symbol names and converts the address of each to the bytes
        as they would appear in memory so that they can be scanned for.

        Symbols that cannot be found are ignored and not included in the results.

        Args:
            kernel_module_name: The name of the kernel module on which to operate
            symbol_names: A list of symbol names to be looked up

        Returns:
            A set of bytes which are the packed addresses.
        """
        vmlinux = self.context.modules[kernel_module_name]

        kernel_layer = self.context.layers[vmlinux.layer_name]

        if symbols.symbol_table_is_64bit(self.context, vmlinux.symbol_table_name):
            pack_format = "Q"
        else:
            pack_format = "I"

        packed_needles = set()
        for symbol_name in symbol_names:
            try:
                needle_addr = vmlinux.object_from_symbol(symbol_name).vol.offset
            except exceptions.SymbolError:
                vollog.log(
                    constants.LOGLEVEL_VVVV,
                    f"Unable to find symbol {symbol_name} this will not be scanned for.",
                )
                continue
            addr = kernel_layer.canonicalize(needle_addr)
            packed_addr = struct.pack(pack_format, addr)
            packed_needles.add(packed_addr)
            vollog.log(
                constants.LOGLEVEL_VVVV,
                f"Will scan for {symbol_name} using the bytes: {packed_addr.hex()}",
            )

        if not packed_needles:
            vollog.warning(
                "_canonicalize_symbol_addrs was unable to resolve any symbols, use -vvvv for more information."
            )

        return packed_needles

    def _find_memory_layer_name(self, kernel_module_name: str):
        """Find the memory layer below the kernel. Only returns a single layer,
        and will warn the user if multiple layers are found.

        Args:
            kernel_module_name: The name of the kernel module on which to operate.

        Returns:
            memory_layer_name: The name of the layer below the kernel to be scanned.
        """

        vmlinux = self.context.modules[kernel_module_name]

        kernel_layer = self.context.layers[vmlinux.layer_name]


        if len(kernel_layer.dependencies) > 1:
            vollog.warning(
                f"Kernel layer depends on multiple layers however only {kernel_layer.dependencies[0]} will be scanned by this plugin."
            )
        elif len(kernel_layer.dependencies) == 0:
            vollog.error(
                "Kernel layer has no dependencies, meaning there is no memory layer for this plugin to scan."
            )
            raise exceptions.LayerException(
                vmlinux.layer_name, f"Layer {vmlinux.layer_name} has no dependencies"
            )

        memory_layer_name = kernel_layer.dependencies[0]

        return memory_layer_name

    def _find_file_ops_needles(self, kernel_module_name: str):
        """Retrieves socket file symbols and the offset to the 'f_op' pointer.

        Args:
            kernel_module_name (str): The name of the kernel module to search.

        Returns:
            Tuple[List[int], int]: A list of file symbol addresses and,
            the offset to the 'f_op' pointer.
        """

        vmlinux = self.context.modules[kernel_module_name]

        file_ops_symbol_names = [
            "socket_file_ops",
            "sockfs_dentry_operations",
        ]
        file_ops_needles = self._canonicalize_symbol_addrs(
            kernel_module_name, file_ops_symbol_names
        )
        f_op_offset = vmlinux.get_type("file").relative_child_offset("f_op")

        return (file_ops_needles, f_op_offset)

    def _find_sk_destruct_needles(self, kernel_module_name: str):
        vmlinux = self.context.modules[kernel_module_name]

        socket_destructor_symbol_names = [
            "sock_def_destruct",
            "packet_sock_destruct",
            "unix_sock_destructor",
            "netlink_sock_destruct",
            "inet_sock_destruct",
        ]
        socket_destructor_needles = self._canonicalize_symbol_addrs(
            kernel_module_name, socket_destructor_symbol_names
        )
        sk_destruct_offset = vmlinux.get_type("sock").relative_child_offset(
            "sk_destruct"
        )
        return (socket_destructor_needles, sk_destruct_offset)

    def _walk_file_ops_needles(
        self,
        kernel_module_name: str,
        physical_memory_layer_name: str,
        needle_addr: int,
        f_op_offset: int,
    ):
        """
        This method attempts to walk from the f_op member of files to the
        corresponding socket. If sucessful the socket object is created on the
        memory layer and returned.

        Args:
            kernel_module_name (str): The name of the kernel module from which,
            to retrieve the file operations.
            physical_memory_layer_name (str): The name of the physical memory layer that was scanned
            needle_addr: The address of the needle that was found during the scanning
            f_op_offset: The offset to the f_op member of the file type

        Returns:
            psock: The sock object that was built on the memory layer
        """

        vmlinux = self.context.modules[kernel_module_name]
        try:
            sock_physical_addr = needle_addr - f_op_offset
            pfile = self.context.object(
                vmlinux.symbol_table_name + constants.BANG + "file",
                offset=sock_physical_addr,
                layer_name=physical_memory_layer_name,
                native_layer_name=vmlinux.layer_name,
            )
            dentry = pfile.get_dentry()
            if not dentry:
                vollog.log(
                    constants.LOGLEVEL_VVVV,
                    f"Skipping file at {hex(needle_addr)} as unable to locate dentry",
                )
                return None

            d_inode = dentry.d_inode
            if not d_inode:
                vollog.log(
                    constants.LOGLEVEL_VVVV,
                    f"Skipping file at {hex(needle_addr)} as unable to locate inode for dentry",
                )
                return None

            socket_alloc = linux.LinuxUtilities.container_of(
                d_inode, "socket_alloc", "vfs_inode", vmlinux
            )
            socket = socket_alloc.socket
            if not (socket and socket.sk):
                vollog.log(
                    constants.LOGLEVEL_VVVV,
                    f"Skipping file at {hex(needle_addr)} as socket created by LinuxUtilities.container_of is invalid",
                )
                return None

            vsock = socket.sk.dereference()

            virtual_sock_offset = vsock.vol.offset

            native_layer = self.context.layers[vmlinux.layer_name]
            physical_sock_offset, _physical_layer_name = native_layer.translate(
                virtual_sock_offset
            )

            psock = self.context.object(
                vmlinux.symbol_table_name + constants.BANG + "sock",
                offset=physical_sock_offset,
                layer_name=physical_memory_layer_name,
                native_layer_name=vmlinux.layer_name,
            )

            return psock

        except exceptions.InvalidAddressException as error:
            vollog.log(
                constants.LOGLEVEL_VVVV,
                f"Unable to follow file at {hex(needle_addr)} to socket due to invalid address: {error}",
            )
        return None

    def _extract_sock_fields(self, psock, sock_handler):
        try:
            sock_physical_addr = psock.vol.offset
            sock_type = psock.get_type()

            family = psock.get_family()
            if family is None:
                vollog.log(
                    constants.LOGLEVEL_VVVV,
                    f"Skipping socket at {hex(sock_physical_addr)} as unable to determin family.",
                )
                return None

            sock_fields = sock_handler.process_sock(psock)
            if not sock_fields:
                vollog.log(
                    constants.LOGLEVEL_VVVV,
                    f"Skipping socket at {hex(sock_physical_addr)} as unable to process with SockHandlers.",
                )
                return None

            sock, sock_stat, extended = sock_fields
            src, src_port, dst, dst_port, state = sock_stat
            protocol = sock.get_protocol()

            src = renderers.NotAvailableValue() if src is None else str(src)
            src_port = (
                renderers.NotAvailableValue() if src_port is None else str(src_port)
            )
            dst = renderers.NotAvailableValue() if dst is None else str(dst)
            dst_port = (
                renderers.NotAvailableValue() if dst_port is None else str(dst_port)
            )
            state = renderers.NotAvailableValue() if state is None else str(state)
            protocol = (
                renderers.NotAvailableValue() if protocol is None else str(protocol)
            )
            socket_filter_str = (
                ",".join(f"{k}={v}" for k, v in extended.items())
                if extended
                else renderers.NotAvailableValue()
            )

            if (src == "0.0.0.0" or isinstance(src, renderers.NotAvailableValue)) and (
                dst == "0.0.0.0" or isinstance(src, renderers.NotAvailableValue)
            ):
                if state == "UNCONNECTED":
                    return None
                elif src_port == "0" and dst_port == "0":
                    return None
            return (
                format_hints.Hex(sock_physical_addr),
                family,
                sock_type,
                protocol,
                src,
                src_port,
                dst,
                dst_port,
                state,
                socket_filter_str,
            )

        except exceptions.InvalidAddressException as error:
            vollog.log(
                constants.LOGLEVEL_VVVV,
                f"Unable create results for socket at {hex(sock_physical_addr)} due to invalid address: {error}",
            )
        return None

    def _generator(self, kernel_module_name: str):
        """Scans for sockets. Each row represents a kernel socket.

        Args:
            kernel_module_name: The name of the kernel module on which to operate

        Yields:
            addr: Physical offset
            family: Socket family string (AF_UNIX, AF_INET, etc)
            sock_type: Socket type string (STREAM, DGRAM, etc)
            protocol: Protocol string (UDP, TCP, etc)
            source addr: Source address string
            source port: Source port string (not all of them are int)
            destination addr: Destination address string
            destination port: Destination port (not all of them are int)
            state: State strings (LISTEN, CONNECTED, etc)
        """

        vmlinux = self.context.modules[kernel_module_name]

        memory_layer_name = self._find_memory_layer_name(kernel_module_name)
        memory_layer = self.context.layers[memory_layer_name]

        init_task = vmlinux.object_from_symbol(symbol_name="init_task")
        sock_handler = sockstat.SockHandlers(
            self.context, kernel_module_name, init_task
        )

        progress_callback = self._progress_callback

        file_ops_needles, f_op_offset = self._find_file_ops_needles(kernel_module_name)

        socket_destructor_needles, sk_destruct_offset = self._find_sk_destruct_needles(
            kernel_module_name
        )


        seen_sock_physical_addr = set()

        for needle_addr, match in memory_layer.scan(
            self.context,
            scanners.MultiStringScanner(socket_destructor_needles | file_ops_needles),
            progress_callback,
        ):
            psock = None
            sock_physical_addr = None

            if match in socket_destructor_needles:
                sock_physical_addr = needle_addr - sk_destruct_offset
                psock = self.context.object(
                    vmlinux.symbol_table_name + constants.BANG + "sock",
                    offset=sock_physical_addr,
                    layer_name=memory_layer_name,
                    native_layer_name=vmlinux.layer_name,
                )

            if match in file_ops_needles:
                psock = self._walk_file_ops_needles(
                    kernel_module_name, memory_layer_name, needle_addr, f_op_offset
                )

            if psock is not None and sock_physical_addr not in seen_sock_physical_addr:
                seen_sock_physical_addr.add(sock_physical_addr)

                fields = self._extract_sock_fields(psock, sock_handler)
                if fields:
                    yield (0, fields)

    def run(self):

        tree_grid_args = [
            ("Sock Offset", format_hints.Hex),
            ("Family", str),
            ("Type", str),
            ("Proto", str),
            ("Source Addr", str),
            ("Source Port", str),
            ("Destination Addr", str),
            ("Destination Port", str),
            ("State", str),
            ("Filter", str),
        ]

        return renderers.TreeGrid(
            tree_grid_args,
            self._generator(self.config["kernel"]),
        )
