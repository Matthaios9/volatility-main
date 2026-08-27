
import random
import string
from typing import Optional, Union

from volatility3.framework import objects, interfaces


class GenericIntelProcess(objects.StructType):
    def _add_process_layer(
        self,
        context: interfaces.context.ContextInterface,
        dtb: Union[int, interfaces.objects.ObjectInterface],
        config_prefix: Optional[str] = None,
        preferred_name: Optional[str] = None,
    ) -> str:
        """Constructs a new layer based on the process's DirectoryTableBase."""

        if config_prefix is None:
            random_prefix = "".join(
                random.SystemRandom().choice(string.ascii_uppercase + string.digits)
                for _ in range(8)
            )
            config_prefix = interfaces.configuration.path_join(
                "temporary", "_" + random_prefix
            )

        if preferred_name is None:
            preferred_name = context.layers.free_layer_name(
                prefix=self.vol.layer_name + "_Process"
            )
        else:
            if preferred_name in context.layers:
                preferred_name = context.layers.free_layer_name(prefix=preferred_name)

        parent_layer = context.layers[self.vol.layer_name]
        parent_config = parent_layer.build_configuration()
        parent_config["memory_layer"] = parent_layer.config["memory_layer"]
        parent_config["page_map_offset"] = dtb

        config_path = interfaces.configuration.path_join(config_prefix, preferred_name)
        context.config.splice(config_path, parent_config)
        new_layer = parent_layer.__class__(
            context, config_path=config_path, name=preferred_name
        )

        context.layers.add_layer(new_layer)
        return preferred_name
